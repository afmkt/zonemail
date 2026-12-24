use tracing::{error, info};
use zonemail::config::Config;
use zonemail::runtime::Daemon;
use zonemail::send::{OutboundWorkerConfig, run_outbound_worker};

/// Resolve once a graceful-shutdown signal arrives: SIGINT (Ctrl-C) on every
/// platform, plus SIGTERM on Unix — the signal `docker stop` / `systemctl stop`
/// send. Handling SIGTERM lets a container stop shut the listeners down cleanly
/// instead of being hard-killed mid-session.
async fn shutdown_signal() {
    let ctrl_c = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    _ = ctrl_c => {}
                    _ = sigterm.recv() => {}
                }
            }
            Err(e) => {
                // SIGTERM handler unavailable; degrade to Ctrl-C only.
                tracing::warn!("could not install SIGTERM handler ({e}); using Ctrl-C only");
                let _ = ctrl_c.await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = ctrl_c.await;
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Load configuration FIRST: `protocol_debug` shapes the log filter,
    //    and the subscriber is installed exactly once, globally.
    let cfg = Config::load()?;

    // 2. Initialize Tracing: RUST_LOG base + the curated `protocol_debug`
    //    overlay (see `zonemail::telemetry`).
    zonemail::telemetry::init_tracing(cfg.protocol_debug);
    info!("Starting Zonemail daemon...");
    info!("Configuration loaded successfully. Database URL: {}", cfg.database_url);

    // 3. Build the control plane: database init + seed, and the service manager.
    //    No listener binds yet.
    let boot_mode = cfg.resolved_mode();
    // Capture the outbound transport posture (TLS + optional relay) before `cfg`
    // is moved into `Daemon::build`, so the delivery worker reflects it.
    // `submission_port` (0 = unset) resolves to 25; a relay's own `port`
    // still takes precedence inside the worker.
    let outbound_transport = cfg.outbound.clone();
    let outbound_submission_port = outbound_transport.resolved_submission_port();
    let daemon = Daemon::build(cfg).await?;
    info!("Database initialized and seeded successfully.");

    // 4. Bring up the controllable listeners named by the boot mode. The API,
    //    inbound SMTP, and DNS are all services here; the mode decides which
    //    come up (`full` = all three, the historical default).
    info!("Booting services for mode {:?}", boot_mode);
    daemon.boot(boot_mode);

    // 5. The outbound delivery worker is *not* a controllable service — it drains
    //    the in-database queue on a timer. It runs under a lightweight supervisor
    //    so that a panic or unexpected exit no longer takes the whole daemon down:
    //    the API, SMTP, and DNS listeners stay up and the worker is restarted after
    //    a short pause. Each attempt runs as its own task and is awaited via its
    //    `JoinHandle`, so a panic is captured here as `Err` rather than unwinding
    //    (and killing) the supervisor loop itself.
    let db = daemon.app().db.clone();
    // The DKIM signer for the delivery worker (`None` ⇒ mail flows unsigned).
    let dkim = daemon.app().dkim.clone();
    let outbound = tokio::spawn(async move {
        loop {
            let outcome = tokio::spawn(run_outbound_worker(
                db.clone(),
                OutboundWorkerConfig {
                    transport: outbound_transport.clone(),
                    submission_port: outbound_submission_port,
                    dkim: dkim.clone(),
                    ..Default::default()
                },
            ))
            .await;
            if let Err(e) = outcome {
                error!("Outbound delivery worker stopped unexpectedly; restarting in 5s: {e}");
            }
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        }
    });

    // 6. Block until a shutdown signal, then bring the listeners down and stop the
    //    supervised worker. The worker's own exit no longer ends the process (it is
    //    restarted above), so this waits purely on the signal.
    shutdown_signal().await;
    info!("Received shutdown signal, shutting down gracefully.");
    daemon.shutdown();
    outbound.abort();

    Ok(())
}