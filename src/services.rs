//! Optional server lifecycle: the API, inbound SMTP, and DNS listeners can be
//! started and stopped, individually or as a named mode, both from config (at
//! boot) and from the HTTP API (at runtime). The outbound delivery worker is
//! *not* a controllable service — it is a background poll loop that the runtime
//! that owns a [`Daemon`](crate::runtime::Daemon) drives on its own, never
//! through the manager.
//!
//! ## Design
//!
//! Each controllable service ([`Service`]) is driven by a [`ServiceManager`], a
//! lock-guarded control plane that owns the running task's [`tokio::task::JoinHandle`].
//! A "stop" is a `JoinHandle::abort()`: the task and its bound socket are dropped
//! together, which releases the port. `smtpd` exposes no clean shutdown hook (its
//! listener loop is a bare `loop { accept }`), so abort-on-drop is the practical
//! mechanism — the socket is freed deterministically when the task is dropped.
//!
//! The manager spawns listeners through a pluggable [`SpawnFn`] so tests can
//! inject a fake that never binds a real port. Production uses
//! [`ServiceManager::new`] (which spawns the API / SMTP / DNS runners); tests use
//! [`ServiceManager::for_test`].
//!
//! The API spawn is special: its router must be affixed with the *live*
//! `Arc<ServiceManager>` (the `/services` control handlers pull it out of the
//! depot as `Arc<ServiceManager>`), yet the spawn closure lives *inside* that
//! very manager. The cycle is broken with a `Weak` handoff: the manager creates
//! a `Weak` placeholder, hands it to the spawn closure, and fills it in with its
//! own `Arc` once constructed. By the time any listener starts, the `Weak`
//! upgrades to the live manager.
use crate::api::api_with_doc;
use crate::app::AppState;
use crate::config::Config;
use crate::dns::{run_dns_server_with_options, DnsOptions};
use crate::email::{build_smtp_config, build_smtps_config, run_mail_server};
use salvo::oapi::ToSchema;
use salvo::{affix_state, prelude::*};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, Weak};
use tokio::task::JoinHandle;
use tracing::warn;

// ===========================================================================
// Service identity and status
// ===========================================================================

/// A controllable listener that can be started or stopped. The outbound delivery
/// worker is *not* a member — it is a background poll loop, not a listener, and
/// the runtime that owns a [`Daemon`](crate::runtime::Daemon) drives it
/// independently.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Service {
    /// The HTTP API (`:8081` by default) listener.
    Api,
    /// The inbound SMTP (`:25` by default) listener.
    Smtp,
    Smtps,
    /// The DNS (`:53` by default) listener.
    Dns,
}

impl Service {
    /// Every controllable service, in a stable order.
    pub fn all() -> [Service; 4] {
         [Service::Api, Service::Smtp, Service::Smtps, Service::Dns]
    }

    /// Parse a service name from the wire (path param / API body), case-insensitive.
    pub fn parse(s: &str) -> Option<Service> {
        match s.trim().to_ascii_lowercase().as_str() {
            "api" => Some(Service::Api),
            "smtp" => Some(Service::Smtp),
            "smtps" => Some(Service::Smtps),
            "dns" => Some(Service::Dns),
            _ => None,
        }
    }

    /// The human-facing name used in messages and responses.
    pub fn as_str(&self) -> &'static str {
        match self {
            Service::Api => "api",
            Service::Smtp => "smtp",
            Service::Smtps => "smtps",
            Service::Dns => "dns",
        }
    }
}

/// Whether a service is currently listening. Purely a control-plane intent:
/// `Running` means a task was spawned and not yet stopped; a task that dies on its
/// own is logged by the task itself but is not reflected in this field.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Status {
    /// No listener task is running for this service.
    Idle,
    /// A listener task is running.
    Running,
}

/// The set of services to bring up at boot. A named *preset* that resolves to
/// per-service on/off flags — the manager's real state is always the individual
/// service statuses, and `mode` is only the shortcut used at startup (and by
/// `POST /services/mode`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "kebab-case")]
pub enum BootMode {
    /// All listeners: API + inbound SMTP (+SMTPS when configured) + DNS. The
    /// default when `mode` is unset — the historical always-on behaviour.
    #[default]
    Full,
    /// API + the inbound email listeners: SMTP, plus SMTPS when configured.
    /// (`smtp` is accepted as a legacy alias — the old SMTP-only mode no longer
    /// exists; the API listener rides along in every mode except `Off`.)
    #[serde(alias = "smtp")]
    Email,
    /// API + the authoritative DNS listener.
    Dns,
    /// No controllable listener (the API off too) — the embedding shape: mount the
    /// routes via [`Daemon::routes`](crate::runtime::Daemon::routes) and/or leave
    /// services idle. The outbound worker is unaffected by a mode.
    Off,
}

impl BootMode {
    /// The services this mode brings up.
    pub fn services(&self) -> HashSet<Service> {
        let mut set = HashSet::new();
        match self {
            BootMode::Full => {
                set.insert(Service::Api);
                set.insert(Service::Smtp);
                set.insert(Service::Dns);
            }
            // Every mode except Off carries the API listener; the mode names
            // pick the email/DNS group.
            BootMode::Email => {
                set.insert(Service::Api);
                set.insert(Service::Smtp);
            }
            BootMode::Dns => {
                set.insert(Service::Api);
                set.insert(Service::Dns);
            }
            BootMode::Off => {}
        }
        set
    }
}

// ===========================================================================
// Result / report DTOs
// ===========================================================================

/// The status of one service, returned by `GET /services`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ServiceReport {
    pub service: Service,
    pub status: Status,
}

/// The outcome of a start/stop command. `changed` is `false` when the command was
/// a no-op (start of an already-running service, stop of an already-idle one), so
/// callers can tell idempotent repetition from a real transition.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct ServiceResult {
    pub service: Service,
    pub status: Status,
    pub changed: bool,
}

// ===========================================================================
// Service manager
// ===========================================================================

/// The spawn seam. Returns an already-spawned task for the given service; the
/// production implementation wraps the real API / SMTP / DNS runners, tests wrap a
/// fake. Kept *synchronous* so the manager never awaits while holding its lock.
type SpawnFn = dyn Fn(Service, SocketAddr) -> Result<JoinHandle<()>, String> + Send + Sync;

struct Slot {
    status: Status,
    handle: Option<JoinHandle<()>>,
}

struct Inner {
    api: Slot,
    dns: Slot,
    smtp: Slot,
    smtps: Slot,
    api_addr: SocketAddr,
    dns_addr: SocketAddr,
    smtp_addr: SocketAddr,
    smtps_addr: Option<SocketAddr>,
}

/// A lock-guarded control plane over the controllable API / SMTP / DNS listeners.
///
/// Shares a single [`Mutex`] so concurrent start/stop requests are serialized and
/// can never double-spawn a service. Cloning is cheap (`Arc`); the clone reaches
/// the same underlying state.
#[derive(Clone)]
pub struct ServiceManager {
    inner: Arc<Mutex<Inner>>,
    spawn: Arc<SpawnFn>,
}

impl Inner {
    /// The slot for a service, mutably.
    fn slot_mut(&mut self, svc: Service) -> &mut Slot {
        match svc {
            Service::Api => &mut self.api,
            Service::Dns => &mut self.dns,
            Service::Smtp => &mut self.smtp,
            Service::Smtps => &mut self.smtps,
        }
    }

    /// The bind address a service listens on, from config.
    fn addr(&self, svc: Service) -> Option<SocketAddr> {
        match svc {
            Service::Api => Some(self.api_addr),
            Service::Dns => Some(self.dns_addr),
            Service::Smtp => Some(self.smtp_addr),
            Service::Smtps => self.smtps_addr,
        }
    }

    fn status_of(&self, svc: Service) -> Status {
        match svc {
            Service::Api => self.api.status,
            Service::Dns => self.dns.status,
            Service::Smtp => self.smtp.status,
            Service::Smtps => self.smtps.status,
        }
    }
}

impl ServiceManager {
    /// Production manager: spawns the real API / `run_mail_server` /
    /// `run_dns_server` for each service, bound to the addresses in `cfg`. Does
    /// not spawn anything at construction time — boot the services with
    /// [`ServiceManager::boot`].
    ///
    /// Returns `Arc<Self>` so the manager can be injected into the API router by
    /// its own shared identity; the API spawn upgrades the internal `Weak` back to
    /// this same `Arc`.
    pub fn new(
        cfg: &Config,
        app: Arc<AppState>,
        identity: Option<native_tls::Identity>,
        dns_dot_identity: Option<native_tls::Identity>,
        dnssec: Option<Arc<crate::dnssec::DnssecSigner>>,
    ) -> Arc<Self> {
        let dns_addr = cfg
            .dns_addr()
            .expect("config dns address must be valid; validated at load");
        let smtp_addr = cfg
            .smtp_addr()
            .expect("config smtp address must be valid; validated at load");
        let api_addr = cfg
            .api_addr()
            .expect("config api address must be valid; validated at load");

        let smtps_addr = cfg.smtp_tls.smtps_addr(&cfg.host);
        let inner = Arc::new(Mutex::new(Inner {
            api: Slot { status: Status::Idle, handle: None },
            dns: Slot { status: Status::Idle, handle: None },
            smtp: Slot { status: Status::Idle, handle: None },
             smtps: Slot { status: Status::Idle, handle: None },
            api_addr,
            dns_addr,
            smtp_addr,
            smtps_addr,
        }));

        // A `Weak` to the manager itself, filled in below once the `Arc` exists.
        // The API spawn upgrades it so the API router can be affixed with the live
        // manager (the `/services` handlers read it out of the depot).
        let weak: Arc<Mutex<Weak<ServiceManager>>> = Arc::new(Mutex::new(Weak::new()));
        let weak_for_spawn = weak.clone();
        let app_for_spawn = app.clone();
        // Shared STARTTLS/TLS material for the SMTP + SMTPS listeners: the
        // STARTTLS policy from config and the (optional) built identity. Wrapped in
        // `Arc` so the per-service `Fn` spawn can reuse them per call.
        let smtp_tls = Arc::new(cfg.smtp_tls.clone());
        let smtps_identity = Arc::new(identity);
        let dns_options = Arc::new(DnsOptions {
            dns: cfg.dns_config.clone(),
            dot_identity: dns_dot_identity,
            dot_addr: cfg.dns_tls.dot_addr(&cfg.host),
            dnssec,
        });

        let spawn: Arc<SpawnFn> = Arc::new(move |svc, addr| match svc {
            Service::Api => {
                let app = app_for_spawn.clone();
                let mgr = weak_for_spawn
                    .lock()
                        .expect("service-manager weak poisoned")
                        .upgrade()
                    .expect("ServiceManager must outlive its spawned API task");
                let handle = tokio::spawn(async move {
                    // Affixed, exactly as the daemon wires it elsewhere: `AppState`
                    // *by value* (keyed by its `TypeId`), then the live
                    // `Arc<ServiceManager>` as a second depot value.
                    let router = api_with_doc()
                        .hoop(affix_state::inject((*app).clone()))
                        .hoop(affix_state::inject(mgr))
                        .hoop(crate::rate_limit::RateLimitGuard::new(app.rate_limit.clone()))
                        .hoop(crate::auth::AuthGuard::new(app.auth.clone()));
                    let acceptor = TcpListener::new(addr).bind().await;
                    Server::new(acceptor).serve(router).await;
                });
                Ok(handle)
            }
Service::Smtp => {
                let app = app_for_spawn.clone();
                let tls = smtp_tls.clone();
                let id = smtps_identity.clone();
                let handle = tokio::spawn(async move {
                     // `build_smtp_config` maps the STARTTLS policy +
                   // identity onto `SmtpConfig.tls_mode` (Disabled /
                    // Explicit / Required) for the plain listener.
                    let config = build_smtp_config(addr, tls.as_ref(), id.as_ref().as_ref());
                    if let Err(e) = run_mail_server(addr, app, config.tls_mode).await {
                        warn!("SMTP server stopped: {e}");
                      }
                  });
                Ok(handle)
              }
Service::Smtps => {
                let app = app_for_spawn.clone();
                let id = smtps_identity.clone();
                let handle = tokio::spawn(async move {
                    match build_smtps_config(addr, id.as_ref().as_ref()) {
                        Some(config) => {
                            if let Err(e) = run_mail_server(addr, app, config.tls_mode).await {
                                 warn!("SMTPS server stopped: {e}");
                               }
                            },
                         None => warn!("SMTPS requested but no TLS identity available; listener down"),
                          }
                   });
                Ok(handle)
              }
            Service::Dns => {
                let app = app_for_spawn.clone();
                let opts = (*dns_options).clone();
                let handle = tokio::spawn(async move {
                    if let Err(e) = run_dns_server_with_options(addr, app, opts).await {
                        warn!("DNS server stopped: {e}");
                    }
                });
                Ok(handle)
            }
        });

        let arc = Arc::new(ServiceManager { inner, spawn });
        *weak.lock().expect("service-manager weak poisoned") = Arc::downgrade(&arc);
        arc
    }

    /// A test manager: a fake spawner that creates a task which lives until it is
    /// aborted (so no real port is ever bound, even for the API). Bind addresses
    /// are inert.
    #[cfg(any(test, feature = "test-support"))]
    pub fn for_test() -> Arc<Self> {
        let spawn: Arc<SpawnFn> =
            Arc::new(|_svc, _addr| Ok(tokio::spawn(std::future::pending::<()>())));
        Arc::new(ServiceManager {
            inner: Arc::new(Mutex::new(Inner {
                api: Slot { status: Status::Idle, handle: None },
                dns: Slot { status: Status::Idle, handle: None },
                smtp: Slot { status: Status::Idle, handle: None },
                smtps: Slot { status: Status::Idle, handle: None },
                api_addr: "127.0.0.1:0".parse().unwrap(),
                dns_addr: "127.0.0.1:0".parse().unwrap(),
                smtp_addr: "127.0.0.1:0".parse().unwrap(),
                // No SMTPS listener configured in the test harness.
                smtps_addr: None,
            })),
            spawn,
        })
    }

    /// Start one service. Idempotent: starting an already-running service is a
    /// no-op that reports `changed: false`. A bind/spawn failure surfaces as
    /// `Err` and leaves the service idle.
    pub fn start(&self, svc: Service) -> Result<ServiceResult, String> {
        let mut guard = self.inner.lock().expect("service manager poisoned");
        let addr = guard.addr(svc)
                .ok_or_else(|| format!("service '{}' is not configured", svc.as_str()))?;
        let slot = guard.slot_mut(svc);

        if matches!(slot.status, Status::Running) {
            return Ok(ServiceResult { service: svc, status: Status::Running, changed: false });
        }

        let handle = (self.spawn)(svc, addr)?;
        slot.handle = Some(handle);
        slot.status = Status::Running;
        Ok(ServiceResult { service: svc, status: Status::Running, changed: true })
    }

    /// Stop one service. Idempotent: stopping an already-idle service is a no-op
    /// that reports `changed: false`. Aborts the task, which drops its bound
    /// socket and releases the port.
    pub fn stop(&self, svc: Service) -> Result<ServiceResult, String> {
        let mut guard = self.inner.lock().expect("service manager poisoned");
        let slot = guard.slot_mut(svc);

        if let Some(handle) = slot.handle.take() {
            handle.abort();
            slot.status = Status::Idle;
            return Ok(ServiceResult { service: svc, status: Status::Idle, changed: true });
        }

        Ok(ServiceResult { service: svc, status: Status::Idle, changed: false })
    }

    /// The current status of one service.
    pub fn status_of(&self, svc: Service) -> Status {
        self.inner.lock().expect("service manager poisoned").status_of(svc)
    }

    /// A status report for every controllable service, in a stable order.
    pub fn list(&self) -> Vec<ServiceReport> {
        let guard = self.inner.lock().expect("service manager poisoned");
        Service::all()
            .into_iter()
            .map(|svc| ServiceReport { service: svc, status: guard.status_of(svc) })
            .collect()
    }

    /// Bring up a named mode: start every service the mode wants, stop the rest.
    /// Returns the resulting list of statuses.
 pub fn apply_mode(&self, mode: BootMode) -> Vec<ServiceReport> {
     let wanted = mode.services();
// A configured SMTPS listener follows plain SMTP in a mode, like any
// other service a mode starts; an unconfigured SMTPS stays idle.
     let smtps_wanted = self.smtps_configured() && wanted.contains(&Service::Smtp);
     for svc in Service::all() {
         let want = match svc {
             Service::Smtps => smtps_wanted,
                  _ => wanted.contains(&svc),
             };
         if want {
             if let Err(e) = self.start(svc) {
                 warn!("Failed to start {svc:?} for mode {mode:?}: {e}");
               }
         } else {
             let _ = self.stop(svc);
             }
     }
    self.list()
}

    /// Boot the services named by a mode (used at startup). Best-effort: a service
    /// that fails to spawn is logged but does not prevent the others from starting.
 pub fn boot(&self, mode: BootMode) {
     for svc in mode.services() {
         if let Err(e) = self.start(svc) {
             warn!("Failed to boot {svc:?} from mode {mode:?}: {e}");
          }
      }
// When a SMTPS listener is configured, bring it up alongside the plain
// SMTP service: "start SMTP" means "start its TLS sibling" too. Skipped
// for modes that omit Smtp; SMTPS is not itself a mode preset.
     if self.smtps_configured() && mode.services().contains(&Service::Smtp) {
          let _ = self.start(Service::Smtps);
         }
 }

         /// Whether a SMTPS (implicit-TLS) listener is configured, i.e.
      /// `smtp_tls.smtps_port` is non-zero. Used to auto-follow the plain SMTP
      /// service in `boot`/`apply_mode` without exposing the raw slot.
    pub fn smtps_configured(&self) -> bool {
        self.inner.lock().expect("service manager poisoned").smtps_addr.is_some()
        }

/// Stop every controllable service.
    pub fn stop_all(&self) {
        for svc in Service::all() {
            let _ = self.stop(svc);
        }
    }
}

// ===========================================================================
// Tests
// ===========================================================================
//
// Exercises the control-plane logic through a fake spawner (`for_test`), so no
// real socket is ever bound — start/stop/apply_mode transitions are deterministic
// and parallel-safe.

#[cfg(test)]
mod tests {
    use super::*;

     #[tokio::test]
    async fn smtps_starts_only_when_configured() {
         // `for_test()` configures no SMTPS listener (`smtps_addr` is `None`), so a
          // start must report "not configured" rather than quietly binding :465.
        let mgr = ServiceManager::for_test();
        let err = mgr.start(Service::Smtps);
        assert!(err.is_err());
        assert_eq!(mgr.status_of(Service::Smtps), Status::Idle);

         // Stopping an idle SMTPS is a no-op.
        let stopped = mgr.stop(Service::Smtps).unwrap();
        assert!(!stopped.changed);
        assert_eq!(mgr.status_of(Service::Smtps), Status::Idle);
      }
    

    #[test]
    fn boot_mode_services_map_correctly() {
        assert_eq!(
            BootMode::Full.services(),
            HashSet::from([Service::Api, Service::Smtp, Service::Dns])
        );
        // Every mode except Off carries the API listener; the mode names pick
        // the email/DNS group.
        assert_eq!(
            BootMode::Email.services(),
            HashSet::from([Service::Api, Service::Smtp])
        );
        assert_eq!(
            BootMode::Dns.services(),
            HashSet::from([Service::Api, Service::Dns])
        );
        assert!(BootMode::Off.services().is_empty());
        assert_eq!(BootMode::default(), BootMode::Full);
    }

    #[test]
    fn boot_mode_serde_names_and_legacy_alias() {
        assert_eq!(serde_json::from_str::<BootMode>("\"email\"").unwrap(), BootMode::Email);
        // The legacy single-listener name resolves to the email group.
        assert_eq!(serde_json::from_str::<BootMode>("\"smtp\"").unwrap(), BootMode::Email);
        assert_eq!(serde_json::from_str::<BootMode>("\"dns\"").unwrap(), BootMode::Dns);
        assert_eq!(serde_json::from_str::<BootMode>("\"full\"").unwrap(), BootMode::Full);
        assert_eq!(serde_json::from_str::<BootMode>("\"off\"").unwrap(), BootMode::Off);
        // The API-only mode is gone — a config saying `api` fails loudly at boot.
        assert!(serde_json::from_str::<BootMode>("\"api\"").is_err());
    }

    #[test]
    fn service_parse_is_case_insensitive_and_rejects_unknown() {
        assert_eq!(Service::parse("api"), Some(Service::Api));
        assert_eq!(Service::parse("dns"), Some(Service::Dns));
        assert_eq!(Service::parse(" SMTP "), Some(Service::Smtp));
        assert_eq!(Service::parse("smtps"), Some(Service::Smtps));
        assert_eq!(Service::parse("bogus"), None);
    }

    #[tokio::test]
    async fn start_is_idempotent_and_reflects_status() {
        let mgr = ServiceManager::for_test();
        assert_eq!(mgr.status_of(Service::Smtp), Status::Idle);

        let first = mgr.start(Service::Smtp).unwrap();
        assert!(first.changed);
        assert_eq!(first.status, Status::Running);
        assert_eq!(mgr.status_of(Service::Smtp), Status::Running);

        // Second start is a no-op; the service stays running.
        let second = mgr.start(Service::Smtp).unwrap();
        assert!(!second.changed);
        assert_eq!(mgr.status_of(Service::Smtp), Status::Running);
    }

    #[tokio::test]
    async fn stop_is_idempotent() {
        let mgr = ServiceManager::for_test();
        mgr.start(Service::Dns).unwrap();

        let first = mgr.stop(Service::Dns).unwrap();
        assert!(first.changed);
        assert_eq!(first.status, Status::Idle);
        assert_eq!(mgr.status_of(Service::Dns), Status::Idle);

        // Stopping an idle service is a no-op.
        let second = mgr.stop(Service::Dns).unwrap();
        assert!(!second.changed);
    }

    #[tokio::test]
    async fn apply_mode_starts_wanted_and_stops_rest() {
        let mgr = ServiceManager::for_test();
        mgr.boot(BootMode::Full);
        assert_eq!(mgr.status_of(Service::Api), Status::Running);
        assert_eq!(mgr.status_of(Service::Smtp), Status::Running);
        assert_eq!(mgr.status_of(Service::Dns), Status::Running);

        let reports = mgr.apply_mode(BootMode::Dns);
        // Dns mode = API + DNS: the API listener stays up, SMTP is stopped.
        assert_eq!(mgr.status_of(Service::Api), Status::Running);
        assert_eq!(mgr.status_of(Service::Smtp), Status::Idle);
        assert_eq!(mgr.status_of(Service::Dns), Status::Running);
        assert_eq!(reports.len(), 4);
    }

    #[tokio::test]
    async fn list_reports_all_services() {
        let mgr = ServiceManager::for_test();
        mgr.start(Service::Smtp).unwrap();
        let reports = mgr.list();
        assert_eq!(reports.len(), 4);
        assert!(reports.iter().any(|r| r.service == Service::Smtp && r.status == Status::Running));
        assert!(reports.iter().any(|r| r.service == Service::Dns && r.status == Status::Idle));
        assert!(reports.iter().any(|r| r.service == Service::Api && r.status == Status::Idle));
        // SMTPS is a controllable peer too; unconfigured in this fake spawner -> idle.
        assert!(reports.iter().any(|r| r.service == Service::Smtps && r.status == Status::Idle));
    }
}
