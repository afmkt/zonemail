//! Outbound delivery subsystem.
//!
//! Outbound traffic is **decoupled** by an in-database queue so that accepting a
//! message is fast, non-blocking, and durable: the producer ([`enqueue_outbound`])
//! only writes a `Message` plus a `Queued` `Outbound` row and returns; a separate
//! background task ([`run_outbound_worker`]) later drains the queue, looks up MX
//! records, performs the SMTP handoff, and resolves each job to a terminal status.
//!
//! The `Outbound` row *is* the queue entry, so no extra table is needed. Every
//! MX attempt appends a `DeliveryStatus` row (audit trail), and transient
//! failures re-queue the job with an exponential backoff until it succeeds or
//! exhausts its attempt cap.

use crate::config::{OutboundTlsMode, OutboundTransport};
use crate::db::{DeliveryStatus, Message, Outbound, OutboundStatus};
// `TransactionMode` is not re-exported by `toasty`, so name it from the core.
use toasty_core::driver::operation::TransactionMode;

use hickory_resolver::TokioAsyncResolver;
use jiff::Timestamp;
use lettre::{
    address::{Address as LettreAddress, Envelope},
    transport::smtp::{
        authentication::Credentials,
        client::{Tls, TlsParameters},
        AsyncSmtpTransport,
     },
    AsyncTransport, Message as LettreMessage, Tokio1Executor,
};
use mail_parser::{Address as ParsedAddress, MessageParser};
use tracing::{info, warn};

// Standard inbound port for an MX-to-MX handoff. `builder_dangerous` is used
// deliberately: we send as ourselves to the recipient's own MX on port 25, the
// classic relay path, not an authenticated upstream submission relay.
const SUBMISSION_PORT: u16 = 25;

// First address of a parsed header value (used for the `From:` header field).
fn first_address(addr: &ParsedAddress) -> String {
    match addr {
        ParsedAddress::List(list) => list
            .first()
            .and_then(|a| a.address.as_deref())
            .map(String::from)
            .unwrap_or_default(),
        ParsedAddress::Group(groups) => groups
            .iter()
            .find_map(|g| g.addresses.first().and_then(|a| a.address.as_deref()))
            .map(String::from)
            .unwrap_or_default(),
    }
}

// Every address carried by a `To:`/`Cc:`/`Bcc:` header value.
fn addrs_to_strings(addr: &ParsedAddress) -> Vec<String> {
    match addr {
        ParsedAddress::List(list) => list
            .iter()
            .filter_map(|a| a.address.as_deref().map(String::from))
            .collect(),
        ParsedAddress::Group(groups) => groups
            .iter()
            .flat_map(|g| g.addresses.iter())
            .filter_map(|a| a.address.as_deref().map(String::from))
            .collect(),
    }

}
/// Box a `Display` error with a context prefix, pinned to `Send + Sync`.
///
/// Pinning the target to a single concrete `Box<dyn Error + Send + Sync>` both
/// makes the worker futures `Send` and sidesteps the multiple-`From` ambiguity
/// (`E0283`) that a bare `Box<dyn Error>` + `.into()` produces.
fn err<E: std::fmt::Display + Send + Sync + 'static>(
    prefix: &str,
    e: E,
) -> Box<dyn std::error::Error + Send + Sync> {
    Box::from(format!("{prefix}: {e}"))
}

// ---------------------------------------------------------------------------
// Queue configuration
// ---------------------------------------------------------------------------

/// Tunable parameters for the outbound worker.
#[derive(Debug, Clone)]
pub struct OutboundWorkerConfig {
    /// How often the worker polls the queue for due work.
    pub poll_interval: std::time::Duration,
    /// After this many total attempts a job is marked `Failed` (terminal).
    pub max_attempts: u64,
    /// Backoff for the first retry; each subsequent retry doubles it.
    pub base_backoff: std::time::Duration,
    /// Upper bound on the retry backoff.
    pub max_backoff: std::time::Duration,
      /// Outbound transport + security posture: TLS posture, an optional fixed
      /// submission relay, and credentials. The default is clear-text,
      /// unauthenticated MX-to-MX on `:25` — the historical behaviour.
      pub transport: OutboundTransport,
      /// Port dialed on a recipient MX host (default 25; override for a relay/sink).
      pub submission_port: u16,
      /// How long a job may stay `InProgress` before another worker may reclaim
      /// it as crash-orphaned. A claim younger than this lease is assumed to be
      /// in flight on a live worker and is left alone, so two workers sharing one
      /// database never double-send the same message. Should comfortably exceed
      /// the worst-case duration of a single delivery attempt (MX lookups plus
      /// the SMTP handoff); default 5 minutes.
      pub reclaim_lease: std::time::Duration,
    /// DKIM signer applied to every message before handoff (wired from
    /// `config.dkim` in `main`). `None` ⇒ mail flows unsigned — the historical
    /// behaviour.
    pub dkim: Option<std::sync::Arc<crate::dkim::DkimSigner>>,
}

impl OutboundWorkerConfig {
        /// Override the outgoing SMTP port dialed on a recipient MX host.
        /// A relay/Mailpit endpoint (e.g. 1025) lets outbound be redirected for
        /// testing without touching the global default.
      pub fn with_submission_port(mut self, port: u16) -> Self {
            self.submission_port = port;
            self
            }
           /// The outgoing SMTP port the worker dials on a recipient MX host.
        pub fn submission_port(&self) -> u16 { self.submission_port }

        /// Attach the DKIM signer to the worker (signs every delivery).
        pub fn with_dkim(
            mut self,
            dkim: Option<std::sync::Arc<crate::dkim::DkimSigner>>,
        ) -> Self {
            self.dkim = dkim;
            self
        }
          }

impl Default for OutboundWorkerConfig {
    fn default() -> Self {
        Self {
            poll_interval: std::time::Duration::from_secs(5),
            max_attempts: 8,
            base_backoff: std::time::Duration::from_secs(60),
            max_backoff: std::time::Duration::from_secs(3_600),
                transport: OutboundTransport::default(),
            submission_port: SUBMISSION_PORT,
            reclaim_lease: std::time::Duration::from_secs(300),
            dkim: None,
        }
    }
}

// ---------------------------------------------------------------------------
// Producer
// ---------------------------------------------------------------------------

/// Persist a message and enqueue one delivery job for a single recipient. Returns
/// `(message_id, outbound_id)` — the stored [`Message`] id and the queued
/// [`Outbound`] job id. Performs **no** network I/O.
///
/// `sender` must be a provisioned mailbox because `Outbound.sender_id` is a
/// non-nullable foreign key.
///
/// `bcc` carries the blind-carbon-copy recipients as *metadata only*. `lettre`
/// strips the `Bcc` header from the wire message so BCCs are never leaked to
/// the other recipients, so they cannot be recovered by parsing `raw`; recording
/// what the caller passed preserves them for the sender's own sent-mail view
/// without putting them on the wire.
pub async fn enqueue_outbound(
    db: &mut toasty::Db,
    sender: &str,
    recipient: &str,
    message: LettreMessage,
    bcc: &[String],
) -> Result<(u64, u64), Box<dyn std::error::Error + Send + Sync>> {
    // 1. Envelope sender (MAIL FROM) and the lossless raw bytes that will be
    // transmitted later, exactly as built.
    let mail_from = message
        .envelope()
        .from()
        .map(|a| a.to_string())
        .unwrap_or_default();
    let raw = message.formatted();

    // 2. Best-effort header extraction (same parser as the inbound path).
    let parsed = MessageParser::default().parse(&raw);
    let subject = parsed.as_ref().and_then(|e| e.subject()).map(|s| s.to_string());
    let content_type = parsed
        .as_ref()
        .and_then(|e| e.header_raw("content-type"))
        .map(|s| s.to_string());
    let message_id_header = parsed
        .as_ref()
        .and_then(|e| e.message_id())
        .map(|s| s.to_string());
    let from_address = parsed.as_ref().and_then(|e| e.from()).map(first_address);
    let to = parsed
        .as_ref()
        .and_then(|e| e.to())
        .map_or_else(Vec::new, addrs_to_strings);
    let cc = parsed
        .as_ref()
        .and_then(|e| e.cc())
        .map_or_else(Vec::new, addrs_to_strings);
    // Bcc is caller-supplied metadata: `lettre` strips the `Bcc` header from the
    // wire message (so BCCs are not leaked to other recipients), so it cannot be
    // recovered by parsing `raw`. Record what the caller passed instead.
    let bcc = bcc.to_vec();

    // 3. Store the shared message content exactly once.
    let created = toasty::create! {
        Message {
            mail_from,
            raw,
            subject,
            message_id_header,
            content_type,
            from_address,
            to,
            cc,
            bcc,
        }
    }
    .exec(db)
    .await
    .map_err(|e| err("failed to store outbound Message", e))?;
    info!("Stored outbound message {}", created.id);

    // 4. Enqueue the delivery job as `Queued`, with no backoff yet.
    let job = toasty::create! {
        Outbound {
            message_id: created.id,
            rcpt_to: recipient.to_string(),
            sender_id: sender.to_string(),
            status: OutboundStatus::Queued,
            attempts: 0,
            next_attempt_at: None,
            last_error: None,
         }
     }
     .exec(db)
    .await
    .map_err(|e| err("failed to enqueue Outbound", e))?;
    info!("Enqueued outbound job {} for {sender} -> {recipient}", job.id);

    Ok((created.id, job.id))
}

// ---------------------------------------------------------------------------
// Forward
// ---------------------------------------------------------------------------

/// Enqueue delivery of an existing `Message` to a new recipient address.
///
/// This is the *forward* path: the `Message` row already exists (stored by the
/// inbound handler), so only a new `Outbound` job is created — no duplicate
/// `Message` row. The job is `Queued` with zero attempts and no backoff, so the
/// worker picks it up on its next tick.
///
/// `sender_id` must be a provisioned `Mailbox.id` because it is the non-nullable
/// FK `Outbound.sender_id` — the provisioned address that received and forwarded
/// the mail (e.g. `user@zonemail.net`), not the original external `From:`.
///
/// `forward_to` is the external recipient address (e.g. the user's personal inbox).
///
pub async fn enqueue_forward(
    db: &mut toasty::Db,
    message_id: u64,
    sender_id: &str,
    forward_to: &str,
) -> Result<u64, Box<dyn std::error::Error + Send + Sync>> {
    let job = toasty::create! {
        Outbound {
            message_id,
            rcpt_to: forward_to.to_string(),
            sender_id: sender_id.to_string(),
            status: OutboundStatus::Queued,
            attempts: 0,
            next_attempt_at: None,
            last_error: None,
         }
     }
     .exec(db)
    .await
    .map_err(|e| err("failed to enqueue forward Outbound", e))?;
    info!(
        "Enqueued forward job {} for {sender_id} -> {forward_to} (message {message_id})",
        job.id
    );
    Ok(job.id)
}

// ---------------------------------------------------------------------------
// Worker
// ---------------------------------------------------------------------------

/// Background task that drains the outbound queue. Runs until cancelled; on every
/// `config.poll_interval` tick it first reclaims any job a previous cycle left
/// `InProgress` (so no message is orphaned), then delivers every due `Queued` job
/// in FIFO order.
pub async fn run_outbound_worker(mut db: toasty::Db, config: OutboundWorkerConfig) {
    // A long-running poll loop. Nothing to signal from inside, so the task lives
    // until the surrounding `tokio::select!` (in `main`) cancels it.
    let mut ticker = tokio::time::interval(config.poll_interval);
    loop {
        // The first `interval` tick fires immediately; later ticks pace the loop.
        ticker.tick().await;
        reclaim_in_progress(&mut db, config.reclaim_lease).await;
        if let Err(e) = drain_once(&mut db, &config).await {
            warn!("Outbound worker tick failed (will retry next tick): {e}");
        }
    }
}

// Reset any job left mid-flight by a previous cycle (e.g. a crash) back to
// `Queued` so it is retried.
//
// A claim is only reclaimed once it is *older than `lease`*. `updated_at` is
// refreshed by the claim flip (toasty's `#[auto]` on `updated_at` expands to
// `#[update(now())]`, applied on every update), so it doubles as the claim
// timestamp. A job claimed within the lease is still being delivered by a live
// worker; requeuing it now would let a second worker pick it up and double-send.
// Only genuinely stale (crash-orphaned) claims are recovered.
async fn reclaim_in_progress(db: &mut toasty::Db, lease: std::time::Duration) {
    let status = OutboundStatus::InProgress;
    let rows = match toasty::query!(Outbound filter .status == #status).exec(db).await {
        Ok(rows) => rows,
        Err(e) => {
            warn!("Could not scan InProgress Outbound rows: {e}");
            return;
        }
    };
    let now = Timestamp::now();
    for mut job in rows {
        let id = job.id;
        let claimed_age_secs = now.as_second().saturating_sub(job.updated_at.as_second());
        if claimed_age_secs < lease.as_secs() as i64 {
            // Claimed recently: a live worker is still on it. Leave it in flight.
            continue;
        }
        if let Err(e) = toasty::update! {
            job {
                status: OutboundStatus::Queued,
                next_attempt_at: None,
                last_error: None,
            }
        }
        .exec(db)
        .await
        {
            warn!("Failed to recover Outbound {id}: {e}");
        } else {
            info!(
                "Recovered stuck Outbound {id} (InProgress {claimed_age_secs}s, past the {:?} lease)",
                lease
            );
        }
    }
}

// Deliver every `Queued` job that is due right now (`next_attempt_at` is `None` or
// already in the past). Each job is first *claimed* under a write-locked
// transaction so two workers can never both pick up the same one.
async fn drain_once(
    db: &mut toasty::Db,
    config: &OutboundWorkerConfig,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let now = Timestamp::now();
    let status = OutboundStatus::Queued;
    let mut rows = toasty::query!(Outbound filter .status == #status).exec(db).await
        .map_err(|e| err("failed to fetch queued Outbound rows", e))?;
    // Deterministic FIFO: claim the oldest job (lowest id) first. The query has
    // no ORDER BY, so sort explicitly to keep the claim order stable across ticks.
    rows.sort_by_key(|r| r.id);

    for job in rows {
        if let Some(next) = job.next_attempt_at {
            if next > now {
                // Not due yet: leave it queued until its backoff elapses.
                continue;
            }
        }
        // Atomically claim this job before any network I/O, so only one worker
        // (across processes) proceeds with it. A peer that reached the job first
        // has moved it off `Queued`, so `claim` returns `None` and we skip it.
        let claimed = match claim(db, job.id).await {
            Ok(c) => c,
            Err(e) => {
                // A claim failure (e.g. a transient DB error opening the claim
                // transaction) must not abort the whole tick — log it and move on
                // to the next job. This one stays `Queued` and is retried later.
                warn!("Failed to claim Outbound {}; skipping this tick: {e}", job.id);
                continue;
            }
        };
        if let Some(job) = claimed {
            let id = job.id;
            if let Err(e) = deliver_one(db, job, config, now).await {
                warn!("Delivery cycle for Outbound {id} failed; it will be reclaimed: {e}");
                // The job may still be `InProgress`; `reclaim_in_progress` re-queues it
                // on the next tick so it is not lost.
            }
        }
    }
    Ok(())
}

// Atomically claim one job and hand it back to the caller, or `None` if a peer
// already claimed it.
//
// The claim runs inside an `Immediate`/write-locked transaction: only one such
// transaction at a time can hold the write lock, so a second worker claiming the
// same row blocks in `begin()` until the first commits. When it resumes it
// re-reads the row *after* the first flip and observes `InProgress`, so the
// `status == Queued` guard below rejects it. Across any number of processes
// sharing the database this guarantees exactly one worker owns each claim.
async fn claim(
    db: &mut toasty::Db,
    id: u64,
) -> Result<Option<Outbound>, Box<dyn std::error::Error + Send + Sync>> {
    let mut tx = db
        .transaction_builder()
        .mode(TransactionMode::Immediate)
        .begin()
        .await
        .map_err(|e| err("failed to begin claim transaction", e))?;

    // Re-read inside the transaction so we observe the state after any committed
    // peer's work.
    let job = toasty::query!(Outbound filter .id == #id)
        .first()
        .exec(&mut tx)
        .await
        .map_err(|e| err("failed to load job for claim", e))?;

    let Some(mut job) = job else {
        // The row vanished between the fetch and the claim; nothing to do.
        tx.commit()
            .await
            .map_err(|e| err("failed to commit empty claim", e))?;
        return Ok(None);
    };

    // Only the winner flips it. A loser sees a status other than `Queued` and
    // declines to take ownership.
    if job.status != OutboundStatus::Queued {
        tx.commit()
            .await
            .map_err(|e| err("failed to commit discarded claim", e))?;
        return Ok(None);
    }

    toasty::update! {
        job {
            status: OutboundStatus::InProgress,
        }
    }
    .exec(&mut tx)
    .await
    .map_err(|e| err("failed to flip Outbound InProgress", e))?;
    tx.commit()
        .await
        .map_err(|e| err("failed to commit claim", e))?;

    Ok(Some(job))
}

// One delivery attempt on an already-claimed job: try each MX host in priority
// order, then mark it `Delivered`, or re-queue / fail it. The caller has
// already flipped this job to `InProgress`, so this worker owns it exclusively
// and only resolves the terminal / re-queued state below.
//
// Every step *before* the SMTP handoff (loading the message, building the
// envelope, resolving MX) can fail — transiently (a DB blip, a DNS timeout) or
// permanently (a malformed address, a domain with no MX). All of those are routed
// through `fail_or_requeue` so the job is retried with backoff and eventually
// fails terminally. Returning `Err` instead would leave the job `InProgress` for
// an unlimited reclaim/retry loop with no attempt counting (a job that can never
// be delivered would spin forever).
async fn deliver_one(
    db: &mut toasty::Db,
    mut outbound: Outbound,
    config: &OutboundWorkerConfig,
    now: Timestamp,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // Load the message content to transmit, exactly as stored.
    let message = match Message::get_by_id(db, &outbound.message_id).await {
        Ok(m) => m,
        Err(e) => {
            return fail_or_requeue(
                db,
                &mut outbound,
                config,
                now,
                &format!("failed to load Message: {e}"),
            )
            .await;
        }
    };

    // Build the envelope from the stored MAIL FROM and the job's RCPT TO.
    let envelope = match build_envelope(&message.mail_from, &outbound.rcpt_to) {
        Ok(e) => e,
        Err(e) => {
            return fail_or_requeue(
                db,
                &mut outbound,
                config,
                now,
                &format!("invalid envelope: {e}"),
            )
            .await;
        }
    };

    // Resolve MX hosts (highest priority first) — but only when no fixed relay is
    // configured. With a relay, delivery is handed to the relay host and the
    // recipient's own MX records are irrelevant, so a failing or absent MX lookup
    // must not block the send.
    let hosts = if config.transport.relay_configured() {
        Vec::new()
    } else {
        match lookup_mx_hosts(&outbound.rcpt_to).await {
            Ok(h) => h,
            Err(e) => {
                return fail_or_requeue(
                    db,
                    &mut outbound,
                    config,
                    now,
                    &format!("MX lookup failed: {e}"),
                )
                .await;
            }
        }
    };

    deliver_hosts(db, outbound, &message, &envelope, config, now, &hosts).await
}

/// Map the configured [`OutboundTransport`] to `lettre`'s `Tls` selection for a
/// peer `domain`, honouring `insecure` (a dev/localhost self-signed relay).
///
/// `Plain` yields `Tls::None` and never touches the TLS stack, so the default
/// path (no TLS) stays zero-cost. Credentials are applied separately by the
/// caller when a relay user is set.
fn build_outbound_tls(
    transport: &OutboundTransport,
    domain: &str,
) -> Result<Tls, Box<dyn std::error::Error + Send + Sync>> {
    if !transport.tls_enabled() {
        return Ok(Tls::None);
     }
     // `dangerous_accept_invalid_{certs,hostnames}` is the seam for a dev/localhost
      // relay that presents a self-signed CA or a localhost name. Off by default;
      // turning it on is a conscious, local-only choice.
    let mut params = TlsParameters::builder(domain.to_string());
    if transport.insecure {
        params = params
               .dangerous_accept_invalid_hostnames(true)
               .dangerous_accept_invalid_certs(true);
        }
    let params = params.build_native()?;
    Ok(match transport.tls {
        OutboundTlsMode::Opportunistic => Tls::Opportunistic(params),
        OutboundTlsMode::Required => Tls::Required(params),
        OutboundTlsMode::Implicit => Tls::Wrapper(params),
        // `Plain` is unreachable: the `tls_enabled()` guard above handles it.
        OutboundTlsMode::Plain => Tls::None,
      })
    }

/// Transport-level core of [`deliver_one`]: attempt delivery of one `Outbound`
/// job to an explicit list of SMTP hosts (highest priority first). Each attempt
/// appends a `DeliveryStatus` row; the first `250` resolves the job to
/// `Delivered`, otherwise it finishes via [`fail_or_requeue`].
///
/// Split out from [`deliver_one`] so it can be exercised in isolation against a
/// local in-process SMTP sink with **no** DNS resolution: pass `127.0.0.1` as the
/// host and point [`OutboundWorkerConfig::with_submission_port`] at the sink. This
/// keeps the SMTP handoff testable and free of external dependencies.
///
/// # Panics
///
/// None by design — every fallible step is returned as a boxed, `Send + Sync`
/// error rather than unwrapping.
pub async fn deliver_hosts(
    db: &mut toasty::Db,
    mut outbound: Outbound,
    message: &Message,
    envelope: &Envelope,
    config: &OutboundWorkerConfig,
    now: Timestamp,
    hosts: &[String],
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        // Choose the target host(s): a fixed submission relay when one is
     // configured, else the recipient's per-recipient MX hosts in priority
      // order. A relay is the production norm (one upstream, usually
      // authenticated on :587); MX-to-MX is the zero-config default.
    let targets: Vec<String> = if config.transport.relay_configured() {
        let host = config
               .transport
               .relay
               .as_ref()
               .and_then(|r| r.host.clone())
               .ok_or("outbound relay is configured but has no `host`")?;
        info!("Outbound {} using fixed submission relay {host}", outbound.id);
        vec![host]
      } else {
    hosts.to_vec()
      };

    if targets.is_empty() {
        warn!("No MX records for recipient of Outbound {}; requeueing for retry", outbound.id);
        return fail_or_requeue(db, &mut outbound, config, now, "no MX records for domain").await;
      }

        // DKIM (RFC 6376): sign once per delivery attempt — the signature does
        // not depend on the target host, and the stored `Message.raw` stays
        // unsigned so retries re-sign with the current key (rotation-safe).
        // Without a usable key for the From domain the message goes unsigned
        // (counted + WARN-once inside the signer).
        let payload: Vec<u8> = config
            .dkim
            .as_ref()
            .and_then(|s| s.sign(&message.raw))
            .unwrap_or_else(|| message.raw.clone());

        // Try each target in priority order, recording one DeliveryStatus per
        // attempt. With a relay the target list is the single relay host.
    let mut last_error: Option<String> = None;
    for host in &targets {
       let port = config.transport.relay.as_ref().map_or(config.submission_port(),
            |r| if r.port == 0 { config.submission_port() } else { r.port });
        info!("Outbound {} attempting {host} on port {port}", outbound.id);
         // Build the per-target transport: the TLS posture mapped from
     // `transport.tls` (Plain => no TLS, the default and zero-cost), the
     // configured port, and AUTH credentials when a relay user is set.
        let tls = build_outbound_tls(&config.transport, host)?;
        let mut builder =
            AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(host.clone())
                       .port(port)
                       .tls(tls);
        if let Some((user, pass)) =
            config.transport.relay.as_ref().and_then(|r| r.credentials())
        {
        builder = builder.credentials(Credentials::new(user, pass));
      }
        let transport = builder.build();

        match transport.send_raw(&envelope, &payload).await {
            Ok(response) => {
                record_delivery(
                    db,
                    outbound.id,
                    host.clone(),
                    Some(u16::from(response.code()) as u64),
                    Some(format!("{response:?}")),
                    )
                    .await?;
                    // Pre-compute the counter so the update does not read a field it
                    // is simultaneously mutating.
                let attempts = outbound.attempts + 1;
                toasty::update! {
                    outbound {
                        status: OutboundStatus::Delivered,
                        attempts,
                        next_attempt_at: None,
                        last_error: None,
                        }
                    }
                    .exec(db)
                    .await
                    .map_err(|e| err("failed to mark Outbound Delivered", e))?;
                info!("Delivered Outbound {} -> {} via {host}", outbound.id, outbound.rcpt_to);
                return Ok(());
                 }
            Err(e) => {
                warn!("Outbound {} failed via {host}: {e}", outbound.id);
                // Record the peer's actual reply code when the failure came
                // from an SMTP response (None for network/TLS/timeout errors).
                let code = e.status().map(|c| u16::from(c) as u64);
                record_delivery(db, outbound.id, host.clone(), code, Some(e.to_string()))
                        .await?;
                if e.is_permanent() {
                    // 5xx = permanent failure (e.g. "550 no such user"). A
                    // retry cannot succeed, so settle the job as terminally
                    // `Failed` now instead of burning the whole retry budget
                    // (and hours of backoff) on a guaranteed-failed delivery.
                    let reason = format!("permanent failure via {host}: {e}");
                    return fail_permanent(db, &mut outbound, &reason).await;
                }
                // 4xx (transient) or a network/TLS/timeout error: remember it
                // and try the next target; `fail_or_requeue` below schedules
                // the retry with backoff.
                last_error = Some(format!("via {host}: {e}"));
                 }
             }
        }

        // Every MX attempt failed: bump the counter and re-queue or fail terminally.
    fail_or_requeue(
        db,
            &mut outbound,
        config,
        now,
        last_error.as_deref().unwrap_or("all MX attempts failed"),
        )
        .await
}


// Append a per-attempt audit row.
async fn record_delivery(
    db: &mut toasty::Db,
    outbound_id: u64,
    peer_host: String,
    code: Option<u64>,
    message: Option<String>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    toasty::create! {
        DeliveryStatus {
            outbound_id,
            peer_host,
            code,
            message,
        }
    }
    .exec(db)
    .await
    .map_err(|e| err("failed to record DeliveryStatus", e))?;
    Ok(())
}

// After all MX attempts for a job fail: increment the attempt counter and either
// re-queue with an exponential backoff (retryable) or mark the job terminally
// `Failed` once the cap is exceeded.
async fn fail_or_requeue(
    db: &mut toasty::Db,
    outbound: &mut Outbound,
    config: &OutboundWorkerConfig,
    now: Timestamp,
    reason: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let attempts = outbound.attempts + 1;
    let reason = reason.to_string();

    if attempts > config.max_attempts {
        // Exceeded the retry cap: give up.
        toasty::update! {
            outbound {
                status: OutboundStatus::Failed,
                attempts,
                next_attempt_at: None,
                last_error: Some(reason.clone()),
            }
        }
        .exec(db)
        .await
        .map_err(|e| err("failed to mark Outbound Failed", e))?;
        warn!("Outbound {} permanently failed after {attempts} attempts", outbound.id);
    } else {
        let delay = backoff_delay(config, attempts);
        // `Span::new().seconds(n)` is jiff's builder form; `Timestamp + Span`
        // yields the next due instant.
        let next = now + jiff::Span::new().seconds(delay.as_secs() as i64);
        toasty::update! {
            outbound {
                status: OutboundStatus::Queued,
                attempts,
                next_attempt_at: Some(next),
                last_error: Some(reason.clone()),
            }
        }
        .exec(db)
        .await
        .map_err(|e| err("failed to requeue Outbound", e))?;
        warn!(
            "Outbound {} failed attempt {attempts}; retry in {}s: {reason}",
            outbound.id,
            delay.as_secs()
        );
    }

    Ok(())
}

// Settle a job as terminally `Failed` for a *permanent* (non-retryable) delivery
// failure — e.g. an SMTP 5xx reply such as "550 no such user". Unlike
// `fail_or_requeue` this never re-queues: a permanent failure will not succeed on
// retry, so we stop here instead of burning the retry budget and hours of backoff
// on a delivery that is guaranteed to fail again.
async fn fail_permanent(
    db: &mut toasty::Db,
    outbound: &mut Outbound,
    reason: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let attempts = outbound.attempts + 1;
    toasty::update! {
        outbound {
            status: OutboundStatus::Failed,
            attempts,
            next_attempt_at: None,
            last_error: Some(reason.to_string()),
        }
    }
    .exec(db)
    .await
    .map_err(|e| err("failed to mark Outbound Failed", e))?;
    warn!("Outbound {} permanently failed (non-retryable): {reason}", outbound.id);
    Ok(())
}


// Exponential backoff: `base_backoff * 2^(attempts-1)`, capped at `max_backoff`.
fn backoff_delay(config: &OutboundWorkerConfig, attempts: u64) -> std::time::Duration {
    // Capped at 2^62 so the shift can't overflow a u64 even for a huge max_attempts.
    let shift = attempts.saturating_sub(1).min(62);
    let multiplier = 1u64 << shift;
    let seconds = config.base_backoff.as_secs().saturating_mul(multiplier);
    let capped = seconds.min(config.max_backoff.as_secs());
    std::time::Duration::from_secs(capped)
}

// ---------------------------------------------------------------------------
// SMTP + DNS plumbing
// ---------------------------------------------------------------------------

// Build the SMTP envelope: the stored `mail_from` as the reverse path and the
// job's `rcpt_to` as the single forward path.
fn build_envelope(
    mail_from: &str,
    recipient: &str,
) -> Result<Envelope, Box<dyn std::error::Error + Send + Sync>> {
    let from: Option<LettreAddress> = if mail_from.trim().is_empty() {
        None
    } else {
        Some(mail_from.parse().map_err(|e| err("invalid MAIL FROM", e))?)
    };
    let to = vec![recipient.parse().map_err(|e| err("invalid RCPT TO", e))?];
    Ok(Envelope::new(from, to).map_err(|e| err("failed to build envelope", e))?)
}

// Resolve a recipient's domain to MX hosts, highest priority (lowest number) first.
async fn lookup_mx_hosts(
    recipient: &str,
) -> Result<Vec<String>, Box<dyn std::error::Error + Send + Sync>> {
    let domain = recipient
        .split('@')
        .last()
        .ok_or_else(|| err("invalid RCPT TO: no domain part", "recipient"))?;

    let resolver = TokioAsyncResolver::tokio_from_system_conf()
        .map_err(|e| err("failed to build DNS resolver", e))?;
    let response = resolver
        .mx_lookup(domain)
        .await
        .map_err(|e| err("MX lookup failed", e))?;

    let mut records: Vec<_> = response.iter().collect();
    // Sort by preference ascending; ties keep resolver order.
    records.sort_by_key(|mx| mx.preference());

    let mut hosts = Vec::new();
    for mx in records {
        let host = mx.exchange().to_string();
        // Normalise the trailing DNS root dot for the SMTP target.
        let host = host.trim_end_matches('.');
        if !host.is_empty() {
            hosts.push(host.to_string());
        }
    }
    Ok(hosts)
}


#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::{split, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;

        // Write one CRLF-terminated reply through the connection's write half.
        // `split()` gives independent read/write halves, so the sink can interleave
        // reads and writes on one socket with no shared-mutable-borrow problem.
    async fn write_resp<W: AsyncWrite + Unpin>(
         w: &mut W,
        bytes: &[u8],
     ) {
        let _ = w.write_all(bytes).await;
        }

        // A minimal submission-style SMTP sink: it accepts a connection, greets, and
        // responds 250/354/221 so an outbound delivery attempt records a 250 without
        // any external server or DNS. Returns the bound localhost port. A `BufReader`
        // is required because this tokio build places `read_until` on `AsyncBufReadExt`.
    async fn smtp_sink_port() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (sock, _) = match listener.accept().await {
                    Ok(s) => s,
                    Err(_) => continue,
                     };
                tokio::spawn(handle_sink_session(sock));
                 }
             });
        port
         }

        // Drive one accepted TCP connection to a successful `QUIT`-free acceptance.
    async fn handle_sink_session(sock: tokio::net::TcpStream) {
        let (rd, mut wr) = split(sock);
        let mut reader = BufReader::new(rd);
        let mut buf: Vec<u8> = Vec::new();
            // The greeting precedes the client's first request.
        write_resp(&mut wr, b"220 sink ESMTP\r\n").await;
        loop {
            let n = reader.read_until(b'\n', &mut buf).await;
            match n {
                Ok(0) => break, // client closed (EOF / QUIT without a final line)
                Ok(_) => {}
                Err(_) => break,
                }
            let cmd = String::from_utf8_lossy(&buf).trim_end().to_ascii_uppercase();
            if cmd.starts_with("EHLO") || cmd.starts_with("HELO") {
                write_resp(&mut wr, b"250 sink\r\n").await;
                } else if cmd.starts_with("MAIL") {
                write_resp(&mut wr, b"250 OK\r\n").await;
                } else if cmd.starts_with("RCPT") {
                write_resp(&mut wr, b"250 OK\r\n").await;
                } else if cmd == "DATA" {
                    // Admit the body, absorb it to the CRLF-`.` terminator, then
                    // accept the message so the transport records a 250.
                write_resp(&mut wr, b"354 Go ahead\r\n").await;
                loop {
                    let n = reader.read_until(b'\n', &mut buf).await;
                    if n.unwrap_or(0) == 0 {
                        break;
                        }
                    if String::from_utf8_lossy(&buf).trim_end() == "." {
                        break;
                        }
                    }
                write_resp(&mut wr, b"250 2.0.0 OK queued\r\n").await;
                } else if cmd.starts_with("QUIT") {
                write_resp(&mut wr, b"221 bye\r\n").await;
                break;
                } else {
                    // RSET / NOOP / VRFY / ...: acknowledge so the client can continue.
                write_resp(&mut wr, b"250 OK\r\n").await;
                }
            }
        }
    // An implicit-TLS (SMTPS) sink: accept a TCP connection, complete a TLS
    // handshake with an acceptor built from a self-signed `native_tls::Identity`,
    // then drive the same cleartext-style SMTP handshake so an implicit-TLS
    // outbound delivery records a 250 with no external server. Used to exercise
    // `deliver_hosts` over `OutboundTlsMode::Implicit`. Returns `None` when
    // `openssl` is unavailable, so the caller can skip in a hermetic env.
    async fn smtps_sink_port() -> Option<u16> {
        let id = generate_self_signed_identity()?;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let acceptor: ::tokio_native_tls::TlsAcceptor =
            ::native_tls::TlsAcceptor::new(id).ok()?.into();
        tokio::spawn(async move {
            loop {
                let stream = match listener.accept().await {
                    Ok((s, _)) => s,
                    Err(_) => continue,
                      };
                     // A failed handshake (a client that disconnected) just ends this
                     // connection; the next accept starts fresh.
                let tls = match acceptor.accept(stream).await {
                    Ok(t) => t,
                    Err(_) => continue,
                      };
                      // One connection at a time suffices for the single-job test.
                handle_smtps_session(tls).await;
                   }
               });
        Some(port)
           }

          // Drive one accepted *implicit-TLS* connection through a `QUIT`-free SMTP
          // handshake - identical responses to `handle_sink_session`, over a TLS
          // stream produced by `tokio_native_tls::TlsStream`.
    async fn handle_smtps_session(tls: ::tokio_native_tls::TlsStream<tokio::net::TcpStream>) {
        let (rd, mut wr) = split(tls);
        let mut reader = BufReader::new(rd);
        let mut buf: Vec<u8> = Vec::new();
        write_resp(&mut wr, b"220 sink ESMTP\r\n").await;
        loop {
            let n = reader.read_until(b'\n', &mut buf).await;
            match n {
                Ok(0) => break,
                Ok(_) => {}
                Err(_) => break,
                  }
            let cmd = String::from_utf8_lossy(&buf).trim_end().to_ascii_uppercase();
            if cmd.starts_with("EHLO") || cmd.starts_with("HELO") {
                write_resp(&mut wr, b"250 sink\r\n").await;
                  } else if cmd.starts_with("MAIL") {
                write_resp(&mut wr, b"250 OK\r\n").await;
                  } else if cmd.starts_with("RCPT") {
                write_resp(&mut wr, b"250 OK\r\n").await;
                  } else if cmd == "DATA" {
                     write_resp(&mut wr, b"354 Go ahead\r\n").await;
                loop {
                    let n = reader.read_until(b'\n', &mut buf).await;
                    if n.unwrap_or(0) == 0 {
                        break;
                          }
                    if String::from_utf8_lossy(&buf).trim_end() == "." {
                        break;
                          }
                      }
                write_resp(&mut wr, b"250 2.0.0 OK queued\r\n").await;
                  } else if cmd.starts_with("QUIT") {
                write_resp(&mut wr, b"221 bye\r\n").await;
                break;
                  } else {
                write_resp(&mut wr, b"250 OK\r\n").await;
                  }
              }
          }

     // Generate a short-lived self-signed cert + a PKCS#8 key with the `openssl`
     // CLI (the same tool the inbound TLS smoke test uses) and turn them into a
     // `native_tls::Identity`. Returns `None` when `openssl` is unavailable.
    fn generate_self_signed_identity() -> Option<::native_tls::Identity> {
        if ::std::process::Command::new("openssl").arg("--version").output().is_err() {
            return None;
          }
        let dir = ::std::env::temp_dir()
                  .join(format!("zonemail-out-smtps-{}", ::std::process::id()));
        let _ = ::std::fs::remove_dir_all(&dir);
         ::std::fs::create_dir_all(&dir).ok()?;
        let cert = dir.join("cert.pem");
        let key = dir.join("key.pem");
        let out = ::std::process::Command::new("openssl")
                  .args([
                      "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                      "-subj", "/CN=127.0.0.1",
                      "-keyout", key.to_string_lossy().as_ref(),
                      "-out", cert.to_string_lossy().as_ref(),
                  ])
                  .output()
                  .ok()?;
        assert!(out.status.success(), "openssl generated the cert");
        let cert_bytes = ::std::fs::read(&cert).ok()?;
        let key_bytes = ::std::fs::read(&key).ok()?;
        let _ = ::std::fs::remove_dir_all(&dir);
         ::native_tls::Identity::from_pkcs8(&cert_bytes, &key_bytes).ok()
        }


        // Open a port, drop the listener, and return the now-free port so a client
        // connection is refused — this drives the retry path without DNS.
    async fn refused_port() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        tokio::time::sleep(Duration::from_millis(50)).await;
        port
        }

        // Reload a single `Outbound` row by id, asserting it still exists.
    async fn load_outbound(db: &mut toasty::Db, id: u64) -> Outbound {
        toasty::query!
                (Outbound filter .id == #id).first().exec(db).await.unwrap().expect("outbound present")
        }

        // Create a fresh in-memory DB plus one stored `Message` and a Queued `Outbound`
        // job for `sender` -> `recipient`. Returns (db, message_id, outbound_id). The
        // message is built exactly as the API builds it, so the worker's stored form
        // is identical to what `send_email` would produce.
    async fn fresh_message_and_job(sender: &str, recipient: &str) -> (toasty::Db, u64, u64) {
        let mut db = crate::app::AppState::connect_in_memory().await.unwrap().db;
        let message = LettreMessage::builder()
                .from(sender.parse().expect("from mailbox"))
                .to(recipient.parse().expect("to mailbox"))
                .subject("Hello".to_string())
                .body("Hello, test world!\r\n".to_string())
                .expect("build message");
        let (mid, oid) =
             enqueue_outbound(&mut db, sender, recipient, message, &[]).await.expect("enqueue_outbound");
        (db, mid, oid)
        }

        // ----- pure logic -----

        #[test]
     fn backoff_delay_doubles_and_caps() {
         let cfg = OutboundWorkerConfig::default(); // base 60s, cap 3600s
         assert_eq!(backoff_delay(&cfg, 1).as_secs(), 60);
         assert_eq!(backoff_delay(&cfg, 2).as_secs(), 120);
         assert_eq!(backoff_delay(&cfg, 4).as_secs(), 480);
         assert_eq!(backoff_delay(&cfg, 64).as_secs(), 3600); // clamped to cap
        }

        #[test]
     fn submission_port_defaults_to_25_and_is_overridable() {
         assert_eq!(OutboundWorkerConfig::default().submission_port(), 25);
         assert_eq!(
             OutboundWorkerConfig::default().with_submission_port(1025).submission_port(),
              1025
            );
        }

        // ----- queue state machine -----

        #[tokio::test]
     async fn fail_or_requeue_requeues_before_cap() {
          let (mut db, _mid, oid) =
              fresh_message_and_job("alice@example.com", "bob@other.example").await;
          let mut job = load_outbound(&mut db, oid).await;
          fail_or_requeue(
                   &mut db,
                   &mut job,
                   &OutboundWorkerConfig::default(),
              jiff::Timestamp::now(),
                   "transient",
             )
             .await
             .unwrap();
          let reread = load_outbound(&mut db, oid).await;
          assert_eq!(reread.status, OutboundStatus::Queued, "retried, still Queued");
          assert_eq!(reread.attempts, 1, "one attempt recorded");
          assert!(reread.next_attempt_at.is_some(), "backoff scheduled");
          assert_eq!(reread.last_error.as_deref(), Some("transient"));
        }

        #[tokio::test]
     async fn fail_or_requeue_marks_failed_at_cap() {
          let (mut db, _mid, oid) = fresh_message_and_job("a@x.example", "b@y.example").await;
          let cap = OutboundWorkerConfig::default().max_attempts;
          let mut job = load_outbound(&mut db, oid).await;
          job.attempts = cap; // simulate having exhausted the attempt cap
          fail_or_requeue(
                   &mut db,
                   &mut job,
                   &OutboundWorkerConfig::default(),
              jiff::Timestamp::now(),
                   "exhausted",
             )
             .await
             .unwrap();
          let reread = load_outbound(&mut db, oid).await;
          assert_eq!(reread.status, OutboundStatus::Failed, "terminal past the cap");
          assert!(reread.next_attempt_at.is_none(), "no further attempts scheduled");
        }

        #[tokio::test]
     async fn reclaim_in_progress_requeues_stale_jobs() {
          let mut db = crate::app::AppState::connect_in_memory().await.unwrap().db;
          let job = toasty::create! {
              Outbound {
                  message_id: 0,
                  rcpt_to: "stale@x.example".to_string(),
                  sender_id: "s@x.example".to_string(),
                  status: OutboundStatus::InProgress,
                  attempts: 0,
                  next_attempt_at: None,
                  last_error: Some("crash".to_string()),
                  // Backdate the claim so it is older than the reclaim lease,
                  // simulating a crash that happened beyond the lease window.
                  updated_at: Timestamp::now() - jiff::Span::new().minutes(30),
                   }
               }
               .exec(&mut db)
               .await
               .unwrap();
          let oid = job.id;
          reclaim_in_progress(&mut db, OutboundWorkerConfig::default().reclaim_lease).await;
          let reread = load_outbound(&mut db, oid).await;
          assert_eq!(reread.status, OutboundStatus::Queued, "stale job reclaimed");
          assert!(reread.next_attempt_at.is_none());
        }

        // A claim *within* the lease is still in flight on a live worker: reclaim
        // must leave it alone so a second worker cannot pick it up and double-send.
        #[tokio::test]
        async fn reclaim_in_progress_leaves_recent_claims_alone() {
            let mut db = crate::app::AppState::connect_in_memory().await.unwrap().db;
            let job = toasty::create! {
                Outbound {
                    message_id: 0,
                    rcpt_to: "fresh@x.example".to_string(),
                    sender_id: "s@x.example".to_string(),
                    status: OutboundStatus::InProgress,
                    attempts: 0,
                    next_attempt_at: None,
                    last_error: None,
                    // `updated_at` defaults to now => within the lease => protected.
                }
            }
            .exec(&mut db)
            .await
            .unwrap();
            let oid = job.id;
            reclaim_in_progress(&mut db, OutboundWorkerConfig::default().reclaim_lease).await;
            let reread = load_outbound(&mut db, oid).await;
            assert_eq!(reread.status, OutboundStatus::InProgress, "recent claim left in flight");
        }

        // ----- the actual SMTP handoff, against the local sink -----

        #[tokio::test]
     async fn deliver_hosts_delivers_to_local_sink() {
          let (mut db, mid, oid) =
              fresh_message_and_job("alice@example.com", "bob@other.example").await;
          let outbound = load_outbound(&mut db, oid).await;
          let stored = Message::get_by_id(&mut db, &mid).await.expect("stored message present");
          let envelope =
              build_envelope(&stored.mail_from, &outbound.rcpt_to).expect("build envelope");
          let port = smtp_sink_port().await;
          let cfg = OutboundWorkerConfig::default().with_submission_port(port);
          deliver_hosts(
                   &mut db,
              outbound,
                   &stored,
                   &envelope,
                   &cfg,
              jiff::Timestamp::now(),
                   &["127.0.0.1".to_string()],
             )
             .await
             .expect("deliver to sink");
          let job = load_outbound(&mut db, oid).await;
          assert_eq!(job.status, OutboundStatus::Delivered, "job Delivered via sink");
          assert_eq!(job.attempts, 1, "one successful attempt");
          let statuses =
              toasty::query!(DeliveryStatus filter .outbound_id == #oid)
                   .exec(&mut db)
                   .await
                   .unwrap();
          assert_eq!(statuses.len(), 1, "one DeliveryStatus row per attempt");
          assert_eq!(statuses[0].code, Some(250), "recorded a 250 success code");
        }

        /// A capturing SMTP sink: like `smtp_sink_port`, but the DATA payload is
        /// accumulated into the returned buffer so a test can inspect exactly what
        /// was delivered (used by the DKIM signature assertions).
        async fn smtp_capture_sink() -> (u16, std::sync::Arc<std::sync::Mutex<Vec<u8>>>) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let captured: std::sync::Arc<std::sync::Mutex<Vec<u8>>> =
                std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let cap = captured.clone();
            tokio::spawn(async move {
                loop {
                    let (sock, _) = match listener.accept().await {
                        Ok(s) => s,
                        Err(_) => continue,
                    };
                    let cap = cap.clone();
                    tokio::spawn(async move {
                        let (rd, mut wr) = split(sock);
                        let mut reader = BufReader::new(rd);
                        let mut buf: Vec<u8> = Vec::new();
                        write_resp(&mut wr, b"220 sink ESMTP\r\n").await;
                        loop {
                            // `read_until` *appends*: clear first so `cmd` (and
                            // the captured DATA lines below) hold one line only.
                            buf.clear();
                            let n = reader.read_until(b'\n', &mut buf).await;
                            match n {
                                Ok(0) => break,
                                Ok(_) => {}
                                Err(_) => break,
                            }
                            let cmd =
                                String::from_utf8_lossy(&buf).trim_end().to_ascii_uppercase();
                            if cmd.starts_with("EHLO") || cmd.starts_with("HELO") {
                                write_resp(&mut wr, b"250 sink\r\n").await;
                            } else if cmd.starts_with("MAIL") || cmd.starts_with("RCPT") {
                                write_resp(&mut wr, b"250 OK\r\n").await;
                            } else if cmd == "DATA" {
                                write_resp(&mut wr, b"354 Go ahead\r\n").await;
                                loop {
                                    buf.clear();
                                    let n = reader.read_until(b'\n', &mut buf).await;
                                    if n.unwrap_or(0) == 0 {
                                        break;
                                    }
                                    if String::from_utf8_lossy(&buf).trim_end() == "." {
                                        break;
                                    }
                                    cap.lock().unwrap().extend_from_slice(&buf);
                                }
                                write_resp(&mut wr, b"250 2.0.0 OK queued\r\n").await;
                            } else if cmd.starts_with("QUIT") {
                                write_resp(&mut wr, b"221 bye\r\n").await;
                                break;
                            } else {
                                write_resp(&mut wr, b"250 OK\r\n").await;
                            }
                        }
                    });
                }
            });
            (port, captured)
        }

        #[tokio::test]
        async fn deliver_hosts_dkim_signs_the_delivery() {
            // End-to-end: a job from example.com is delivered through a
            // DKIM-configured worker to a capturing sink. The delivered bytes
            // carry the DKIM-Signature header (d= from domain, s= configured
            // selector), the stored Message.raw stays unsigned, and the signer
            // counts exactly one signature.
            let dir = std::env::temp_dir().join(format!(
                "zonemail-dkim-send-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            let mut dkim_cfg = crate::config::DkimConfig::default();
            dkim_cfg.key_dir = dir.to_string_lossy().into_owned();
            dkim_cfg.keys = vec![crate::config::DkimKeyConfig {
                domain: "example.com".to_string(),
                key_path: None,
                selector: Some("sel1".to_string()),
            }];
            let signer = crate::dkim::DkimSigner::build(&dkim_cfg)
                .unwrap()
                .expect("signer built");

            let (mut db, mid, oid) =
                fresh_message_and_job("alice@example.com", "bob@other.example").await;
            let outbound = load_outbound(&mut db, oid).await;
            let stored =
                Message::get_by_id(&mut db, &mid).await.expect("stored message present");
            let envelope =
                build_envelope(&stored.mail_from, &outbound.rcpt_to).expect("build envelope");

            let (port, captured) = smtp_capture_sink().await;
            let cfg = OutboundWorkerConfig::default()
                .with_submission_port(port)
                .with_dkim(Some(signer.clone()));
            deliver_hosts(
                &mut db,
                outbound,
                &stored,
                &envelope,
                &cfg,
                jiff::Timestamp::now(),
                &["127.0.0.1".to_string()],
            )
            .await
            .expect("deliver to sink");

            let delivered = String::from_utf8_lossy(&captured.lock().unwrap()).into_owned();
            assert!(
                delivered.starts_with("DKIM-Signature: "),
                "delivered message must carry the signature header first"
            );
            assert!(delivered.contains("d=example.com"), "d= is the From domain");
            assert!(delivered.contains("s=sel1"), "s= is the configured selector");
            assert!(delivered.contains("a=rsa-sha256"), "rsa-sha256 algorithm");
            // The stored copy stays unsigned (signing is a delivery-time artifact).
            let stored_raw = String::from_utf8_lossy(&stored.raw);
            assert!(!stored_raw.contains("DKIM-Signature"), "stored raw stays unsigned");
            assert!(signer.render_metrics().contains("zonemail_dkim_signed_total 1"));

            let _ = std::fs::remove_dir_all(&dir);
        }

         #[tokio::test]
     async fn deliver_hosts_smtps_implicit_tls_delivers() {
      // End-to-end implicit-TLS (SMTPS) delivery: a job is delivered through
      // `OutboundTlsMode::Implicit` to the self-signed in-process acceptor,
      // proving the TLS path records a 250. Skips when `openssl` is
      // unavailable (a hermetic env), where the cleartext path always covers
      // delivery via `deliver_hosts_delivers_to_local_sink`.
        let port = match smtps_sink_port().await {
            Some(p) => p,
            None => {
                eprintln!("[skip] openssl unavailable; skipping SMTPS e2e");
                return;
           }
         };
        let (mut db, mid, oid) =
            fresh_message_and_job("alice@example.com", "bob@example.com").await;
        let outbound = load_outbound(&mut db, oid).await;
        let stored = Message::get_by_id(&mut db, &mid).await.expect("stored message present");
        let envelope =
            build_envelope(&stored.mail_from, &outbound.rcpt_to).expect("build envelope");
        // Relay to the implicit-TLS sink on a self-signed cert; `insecure`
        // accepts the untrusted localhost certificate, as a real relay would be
        // trusted via `danger_accept_invalid_certs`.
        let cfg = OutboundWorkerConfig {
            transport: OutboundTransport {
                tls: OutboundTlsMode::Implicit,
                relay: Some(crate::config::OutboundRelay {
                    host: Some("127.0.0.1".to_string()),
                    port: port,
                    user: None,
                    password: None,
                    password_env: None,
               }),
                   insecure: true,
         ..Default::default()
             },
         ..Default::default()
             };
        deliver_hosts(
                     &mut db,
                 outbound,
                     &stored,
                     &envelope,
                     &cfg,
                 jiff::Timestamp::now(),
                     &["127.0.0.1".to_string()],
           )
           .await
           .expect("deliver over implicit TLS");
        let job = load_outbound(&mut db, oid).await;
        assert_eq!(job.status, OutboundStatus::Delivered, "job Delivered via SMTPS sink");
        assert_eq!(job.attempts, 1, "one successful implicit-TLS attempt");
         }

   #[tokio::test]
     async fn deliver_hosts_requeues_when_port_refused() {
          let (mut db, mid, oid) =
              fresh_message_and_job("alice@example.com", "bob@no.example").await;
          let outbound = load_outbound(&mut db, oid).await;
          let stored =
              Message::get_by_id(&mut db, &mid).await.expect("stored message present");
          let envelope =
              build_envelope(&stored.mail_from, &outbound.rcpt_to).expect("build envelope");
          let port = refused_port().await;
          let cfg = OutboundWorkerConfig::default().with_submission_port(port);
              // A refused connection is a failed attempt -> re-queue, never a panic.
          deliver_hosts(
                   &mut db,
              outbound,
                   &stored,
                   &envelope,
                   &cfg,
              jiff::Timestamp::now(),
                   &["127.0.0.1".to_string()],
             )
             .await
             .expect("re-queue on refusal");
          let job = load_outbound(&mut db, oid).await;
          assert_eq!(job.status, OutboundStatus::Queued, "refused delivery is retried");
          assert_eq!(job.attempts, 1, "one attempted delivery before re-queue");
          assert!(job.next_attempt_at.is_some(), "backoff scheduled for the retry");
          assert!(job.last_error.is_some(), "failure reason recorded");
        }
          #[test]
    fn build_outbound_tls_plain_is_none() {
           // The default posture is clear-text and never touches the TLS stack.
        let t = OutboundTransport::default();
        assert!(!t.tls_enabled());
        assert!(!t.relay_configured());
        let tls = build_outbound_tls(&t, "mx.example.com").expect("plain builds");
        assert!(matches!(tls, Tls::None));
        }

          #[test]
    fn build_outbound_tls_maps_enabled_modes() {
           // Opportunistic / Required / Implicit all yield a real `Tls` selection
      // (a native connector is built), distinct from the `Plain` =`None` case.
      // `insecure` lets the native connector build for a localhost/self-signed name.
        for mode in [OutboundTlsMode::Opportunistic, OutboundTlsMode::Required,
        OutboundTlsMode::Implicit] {
        let t = OutboundTransport {
             tls: mode,
             insecure: true,
               ..Default::default()
               };
        let tls = build_outbound_tls(&t, "smtp.example.com").expect("tls builds");
        assert!(!matches!(tls, Tls::None), "mode {mode:?} produced a TLS selection");
          }
        }

        // An SMTP sink that permanently rejects the recipient with a 550 (a hard
        // failure, e.g. "user unknown"). Used to verify `deliver_hosts` classifies
        // a 5xx as permanent and settles the job as terminally `Failed` instead of
        // re-queueing a delivery that can never succeed.
        async fn smtp_reject_sink_port() -> u16 {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            tokio::spawn(async move {
                loop {
                    let (sock, _) = match listener.accept().await {
                        Ok(s) => s,
                        Err(_) => continue,
                    };
                    tokio::spawn(handle_reject_sink_session(sock));
                }
            });
            port
        }

        // Drive one connection: greet, accept MAIL, but reject RCPT with 550.
        async fn handle_reject_sink_session(sock: tokio::net::TcpStream) {
            let (rd, mut wr) = split(sock);
            let mut reader = BufReader::new(rd);
            let mut buf: Vec<u8> = Vec::new();
            write_resp(&mut wr, b"220 sink ESMTP\r\n").await;
            loop {
                // `read_until` *appends* to `buf`; clear it first so `cmd` below
                // reflects only the current line. Without this the accumulated
                // script always starts with "EHLO" and every command would take
                // the first branch (the 550 rejection would never fire).
                buf.clear();
                let n = reader.read_until(b'\n', &mut buf).await;
                match n {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(_) => break,
                }
                let cmd = String::from_utf8_lossy(&buf).trim_end().to_ascii_uppercase();
                if cmd.starts_with("EHLO") || cmd.starts_with("HELO") {
                    write_resp(&mut wr, b"250 sink\r\n").await;
                } else if cmd.starts_with("MAIL") {
                    write_resp(&mut wr, b"250 OK\r\n").await;
                } else if cmd.starts_with("RCPT") {
                    // 550 = permanent negative completion -> lettre Kind::Permanent.
                    write_resp(
                        &mut wr,
                        b"550 5.1.1 <recipient>: Recipient address rejected: User unknown\r\n",
                    )
                    .await;
                } else if cmd.starts_with("QUIT") {
                    write_resp(&mut wr, b"221 bye\r\n").await;
                    break;
                } else {
                    write_resp(&mut wr, b"250 OK\r\n").await;
                }
            }
        }

        // A 5xx reply is a *permanent* failure: `deliver_hosts` must settle the job
        // as terminally `Failed` (recording the real 550 code) instead of burning
        // the retry budget re-queueing a delivery that can never succeed.
        #[tokio::test]
        async fn deliver_hosts_permanent_550_marks_failed() {
            let (mut db, mid, oid) =
                fresh_message_and_job("alice@example.com", "bob@other.example").await;
            let outbound = load_outbound(&mut db, oid).await;
            let stored = Message::get_by_id(&mut db, &mid).await.expect("stored message present");
            let envelope =
                build_envelope(&stored.mail_from, &outbound.rcpt_to).expect("build envelope");
            let port = smtp_reject_sink_port().await;
            let cfg = OutboundWorkerConfig::default().with_submission_port(port);
            deliver_hosts(
                &mut db,
                outbound,
                &stored,
                &envelope,
                &cfg,
                jiff::Timestamp::now(),
                &["127.0.0.1".to_string()],
            )
            .await
            .expect("permanent failure is handled, not returned as an error");
            let job = load_outbound(&mut db, oid).await;
            assert_eq!(job.status, OutboundStatus::Failed, "550 => terminal Failed, not requeued");
            assert_eq!(job.attempts, 1, "one attempt before giving up");
            assert!(job.next_attempt_at.is_none(), "no retry scheduled for a permanent failure");
            assert!(
                job.last_error.as_deref().is_some_and(|e| e.contains("permanent")),
                "permanent reason recorded"
            );
            // The audit row records the peer's real 550 code, not a hardcoded one.
            let statuses =
                toasty::query!(DeliveryStatus filter .outbound_id == #oid)
                    .exec(&mut db)
                    .await
                    .unwrap();
            assert_eq!(statuses.len(), 1, "one DeliveryStatus row for the rejected attempt");
            assert_eq!(statuses[0].code, Some(550), "recorded the actual 550 reply code");
        }
}
