//! Per-client HTTP API rate limiting (`[rate_limit]`).
//!
//! A token bucket keyed by client IP sheds flood traffic on the API listener
//! with `429 Too Many Requests` *before* any route handler — and before JWT
//! verification — runs. The design mirrors the two patterns this crate already
//! uses: the [`crate::auth::AuthGuard`] hoop (a `Handler` registered ahead of
//! the routes, rendering an RFC-7807 rejection) and the DNS per-source
//! [`crate::dns::RateLimiter`] (an in-memory token bucket sized from config).
//!
//! Knobs (see [`crate::config::RateLimitConfig`]):
//! * `enabled` — master switch; `false` makes the guard a pure pass-through.
//! * `per_sec` / `burst` — token refill rate and bucket capacity per client.
//! * `trust_forwarded_for` — key clients by the leftmost `X-Forwarded-For`
//!   hop (then `X-Real-IP`) instead of the connection peer. Only for
//!   trusted-proxy deployments; a directly-reachable client could otherwise
//!   spoof its way past the limiter.
//!
//! Rejections are counted and surfaced at `GET /metrics`
//! (`zonemail_api_rate_limited_total`), mirroring the DNS `rate_limited`
//! counter. Per-rejection logging is `debug`-level on purpose: a flood must
//! not be able to amplify itself through the log pipeline.
//!
//! Clients that cannot be identified (unix-socket/embedded hosts without a
//! peer address, the in-process `TestClient`) are passed through rather than
//! rejected — there is no key to bucket, and failing closed there would break
//! embedding rather than protect anything.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use salvo::prelude::*;
use salvo::{async_trait, FlowCtrl, Handler, Request};
use tracing::debug;

use crate::api::ApiProblem;
use crate::config::RateLimitConfig;

/// The bucket map is swept for idle entries once it grows past this size.
/// Under normal use it never does; the sweep only matters under client-IP
/// churn (NAT rotations, or a `trust_forwarded_for` key space).
const EVICT_THRESHOLD: usize = 4096;

// ===========================================================================
// Decision
// ===========================================================================

/// The outcome of one rate-limit check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Check {
    /// Request allowed; one token was consumed.
    Allowed,
    /// Request rejected; carries the `Retry-After` seconds until a token
    /// refills.
    RetryAfter(u64),
}

// ===========================================================================
// Limiter
// ===========================================================================

/// Per-client-IP token-bucket limiter, shared by every API request.
///
/// Mirrors `crate::dns::RateLimiter`: a mutex-guarded `HashMap` of
/// `(tokens, last_seen)` buckets refilled lazily on access. Two additions for
/// the HTTP surface: a rejection counter (surfaced at `/metrics`) and lossless
/// eviction of idle entries, so a churning key space cannot grow the map
/// without bound.
pub struct ApiRateLimiter {
    enabled: bool,
    per_sec: f64,
    burst: f64,
    trust_forwarded_for: bool,
    buckets: Mutex<HashMap<IpAddr, (f64, Instant)>>,
    rejected: AtomicU64,
}

impl ApiRateLimiter {
    /// Build the limiter from config. `per_sec`/`burst` are floored at 1 so a
    /// `0` in config cannot wedge the API shut (same guard as the DNS limiter).
    pub fn new(cfg: &RateLimitConfig) -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            enabled: cfg.enabled,
            per_sec: cfg.per_sec.max(1) as f64,
            burst: cfg.burst.max(1) as f64,
            trust_forwarded_for: cfg.trust_forwarded_for,
            buckets: Mutex::new(HashMap::new()),
            rejected: AtomicU64::new(0),
        })
    }

    /// An always-passing no-op limiter used when rate limiting is disabled
    /// (and by the test/embedding constructors that build state without a
    /// config). Cheap to clone; the guard early-returns on `is_enabled`.
    pub fn disabled() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            enabled: false,
            per_sec: 1.0,
            burst: 1.0,
            trust_forwarded_for: false,
            buckets: Mutex::new(HashMap::new()),
            rejected: AtomicU64::new(0),
        })
    }

    /// Is the limiter actually enforced? `false` => the guard is a no-op.
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// One check against the bucket for `ip` (real clock), counting
    /// rejections. A disabled limiter never refuses, however it is called
    /// (the guard's `is_enabled` early-return is just the fast path).
    pub fn check(&self, ip: IpAddr) -> Check {
        if !self.enabled {
            return Check::Allowed;
        }
        let outcome = self.check_at(ip, Instant::now());
        if matches!(outcome, Check::RetryAfter(_)) {
            self.rejected.fetch_add(1, Ordering::Relaxed);
        }
        outcome
    }

    /// The decision logic with an injected clock, so tests are deterministic
    /// (no sleeps). Refill-then-consume, exactly like the DNS limiter.
    fn check_at(&self, ip: IpAddr, now: Instant) -> Check {
        let mut g = self.buckets.lock().unwrap();
        let is_new = !g.contains_key(&ip);
        let outcome = {
            let (tokens, last) = g.entry(ip).or_insert((self.burst, now));
            let elapsed = now.duration_since(*last).as_secs_f64();
            *tokens = (*tokens + elapsed * self.per_sec).min(self.burst);
            *last = now;
            if *tokens >= 1.0 {
                *tokens -= 1.0;
                Check::Allowed
            } else {
                // Seconds until one token refills, never reporting 0.
                let secs = ((1.0 - *tokens) / self.per_sec).ceil() as u64;
                Check::RetryAfter(secs.max(1))
            }
        };
        if is_new && g.len() > EVICT_THRESHOLD {
            self.evict_idle(&mut g, now);
        }
        outcome
    }

    /// Drop entries idle long enough that their bucket would have refilled to
    /// capacity anyway — evicting them is therefore *lossless* (a returning
    /// client gets the same full bucket it would have accrued). `idle_ttl` is
    /// the time an empty bucket needs to refill: `burst / per_sec`.
    fn evict_idle(&self, g: &mut HashMap<IpAddr, (f64, Instant)>, now: Instant) {
        let idle_ttl = Duration::from_secs_f64((self.burst / self.per_sec).max(1.0));
        g.retain(|_, (_, last)| now.duration_since(*last) < idle_ttl);
    }

    /// Rejections so far (backing `zonemail_api_rate_limited_total`).
    pub fn rejected_count(&self) -> u64 {
        self.rejected.load(Ordering::Relaxed)
    }

    /// Prometheus text-format lines for `GET /metrics`, mirroring the DNS
    /// `rate_limited` counter.
    pub fn render_metrics(&self) -> String {
        format!(
            "# HELP zonemail_api_rate_limited_total API requests rejected by the per-client rate limiter\n\
             # TYPE zonemail_api_rate_limited_total counter\n\
             zonemail_api_rate_limited_total {}\n",
            self.rejected_count()
        )
    }
}

// ===========================================================================
// Client identification
// ===========================================================================

/// Resolve the rate-limit key for a request.
///
/// With `trust_forwarded_for`, the leftmost parseable `X-Forwarded-For` hop
/// wins (then `X-Real-IP`); otherwise the direct connection peer is used.
/// `None` means the client is unidentifiable — the guard passes those through
/// rather than rejecting, since there is no key to bucket.
fn client_key(req: &Request, trust_forwarded_for: bool) -> Option<IpAddr> {
    if trust_forwarded_for {
        if let Some(v) = req.headers().get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            for part in v.split(',') {
                if let Ok(ip) = part.trim().parse::<IpAddr>() {
                    return Some(ip);
                }
            }
        }
        if let Some(v) = req.headers().get("x-real-ip").and_then(|v| v.to_str().ok())
            && let Ok(ip) = v.trim().parse::<IpAddr>()
        {
            return Some(ip);
        }
    }
    match req.remote_addr() {
        // `SocketAddrV4/V6::ip()` returns a reference (core::net), hence the deref.
        salvo::conn::SocketAddr::IPv4(v4) => Some(IpAddr::V4(*v4.ip())),
        salvo::conn::SocketAddr::IPv6(v6) => Some(IpAddr::V6(*v6.ip())),
        _ => None,
    }
}

// ===========================================================================
// Guard (the router hoop)
// ===========================================================================

/// A `hoop()` that rate-limits every request ahead of the routes — and ahead
/// of [`crate::auth::AuthGuard`], so a flood is shed before any JWT
/// verification work happens.
///
/// - When the limiter is disabled it returns immediately (zero behaviour
///   change, like `AuthGuard` with `auth.enabled = false`).
/// - When enabled, a request over its client's bucket is rejected `429` with
///   an RFC-7807 problem document and a `Retry-After` header.
/// - Unidentifiable clients (no peer address, e.g. embedded hosts and the
///   in-process `TestClient`) pass through.
#[derive(Clone)]
pub struct RateLimitGuard {
    /// The shared per-client limiter.
    limiter: std::sync::Arc<ApiRateLimiter>,
}

impl RateLimitGuard {
    /// Construct from the shared limiter (held on `AppState`).
    pub fn new(limiter: std::sync::Arc<ApiRateLimiter>) -> Self {
        Self { limiter }
    }
}

#[async_trait]
impl Handler for RateLimitGuard {
    /// Check the caller's bucket, rendering the `429` rejection and stopping
    /// the request when it must not proceed.
    async fn handle(
        &self, req: &mut Request, _depot: &mut Depot, res: &mut Response, ctrl: &mut FlowCtrl,
    ) {
        // Disabled => pure pass-through (no header read, no bucket, no render).
        if !self.limiter.is_enabled() {
            return;
        }
        let Some(ip) = client_key(req, self.limiter.trust_forwarded_for) else {
            // Unidentifiable client: nothing to bucket, pass through.
            return;
        };
        if let Check::RetryAfter(secs) = self.limiter.check(ip) {
            debug!(%ip, retry_after_secs = secs, "api rate limit exceeded");
            res.status_code(StatusCode::TOO_MANY_REQUESTS);
            res.headers_mut().insert(
                salvo::http::header::RETRY_AFTER,
                salvo::http::HeaderValue::from(secs),
            );
            res.render(Json(ApiProblem {
                status: StatusCode::TOO_MANY_REQUESTS.as_u16(),
                r#type: "rate_limited".to_string(),
                detail: Some(format!("too many requests; retry after {secs}s")),
            }));
            // Stop the router so the goal (and any catch handler) can't re-render.
            ctrl.skip_rest();
        }
    }
}

// ===========================================================================
// Tests
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use salvo::test::{ResponseExt, TestClient};

    fn cfg(per_sec: u32, burst: u32) -> RateLimitConfig {
        RateLimitConfig { enabled: true, per_sec, burst, trust_forwarded_for: false }
    }

    fn ip(octets: [u8; 4]) -> IpAddr {
        IpAddr::V4(std::net::Ipv4Addr::from(octets))
    }

    // --- Limiter unit tests (injected clock, fully deterministic) -----------

    #[test]
    fn bucket_allows_up_to_burst_then_rejects() {
        let l = ApiRateLimiter::new(&cfg(1, 3));
        let t0 = Instant::now();
        let client = ip([203, 0, 113, 7]);
        assert_eq!(l.check_at(client, t0), Check::Allowed);
        assert_eq!(l.check_at(client, t0), Check::Allowed);
        assert_eq!(l.check_at(client, t0), Check::Allowed);
        // Bucket empty at per_sec=1 => the next request is refused with a
        // Retry-After of at least one second.
        assert_eq!(l.check_at(client, t0), Check::RetryAfter(1));
    }

    #[test]
    fn bucket_refills_over_time() {
        let l = ApiRateLimiter::new(&cfg(10, 1));
        let t0 = Instant::now();
        let client = ip([198, 51, 100, 1]);
        assert_eq!(l.check_at(client, t0), Check::Allowed);
        assert!(matches!(l.check_at(client, t0), Check::RetryAfter(_)));
        // 0.5s later at 10 tokens/s the (burst-1) bucket is full again.
        assert_eq!(l.check_at(client, t0 + Duration::from_millis(500)), Check::Allowed);
        // ...and is empty again immediately after.
        assert!(matches!(l.check_at(client, t0 + Duration::from_millis(500)), Check::RetryAfter(_)));
    }

    #[test]
    fn buckets_are_isolated_per_client() {
        let l = ApiRateLimiter::new(&cfg(1, 1));
        let t0 = Instant::now();
        let a = ip([203, 0, 113, 10]);
        let b = ip([203, 0, 113, 11]);
        assert_eq!(l.check_at(a, t0), Check::Allowed);
        assert_eq!(l.check_at(b, t0), Check::Allowed);
        // Both are now empty, but each refusal is its own decision.
        assert_eq!(l.check_at(a, t0), Check::RetryAfter(1));
        assert_eq!(l.check_at(b, t0), Check::RetryAfter(1));
    }

    #[test]
    fn eviction_drops_idle_entries_without_losing_state() {
        // idle_ttl = max(burst/per_sec, 1s) = 1s here.
        let l = ApiRateLimiter::new(&cfg(1000, 2));
        let base = Instant::now();
        // 4097 stale clients seen an hour "ago" (relative timeline).
        let stale = |i: u32| ip([10, (i >> 8) as u8, (i & 0xFF) as u8, 9]);
        for i in 0..4097u32 {
            let _ = l.check_at(stale(i), base);
        }
        // A fresh client two seconds later trips the eviction sweep.
        let active = ip([192, 0, 2, 1]);
        let _ = l.check_at(active, base + Duration::from_secs(2));
        assert_eq!(l.buckets.lock().unwrap().len(), 1, "idle entries must be evicted");
        // The evicted client returns to a FULL bucket — lossless, because after
        // idle_ttl its bucket would have refilled to capacity anyway.
        assert_eq!(l.check_at(stale(0), base + Duration::from_secs(2)), Check::Allowed);
        // The active client kept its accounting (burst=2: one consumed above,
        // one more allowed, then refused).
        assert_eq!(l.check_at(active, base + Duration::from_secs(2)), Check::Allowed);
        assert!(matches!(
            l.check_at(active, base + Duration::from_secs(2)),
            Check::RetryAfter(_)
        ));
    }

    #[test]
    fn rejected_counter_counts_refusals_only() {
        let l = ApiRateLimiter::new(&cfg(1, 1));
        let client = ip([203, 0, 113, 20]);
        assert!(matches!(l.check(client), Check::Allowed));
        assert!(matches!(l.check(client), Check::RetryAfter(_)));
        assert!(matches!(l.check(client), Check::RetryAfter(_)));
        assert_eq!(l.rejected_count(), 2);
        assert!(l.render_metrics().contains("zonemail_api_rate_limited_total 2"));
    }

    #[test]
    fn disabled_limiter_passes_everything() {
        let l = ApiRateLimiter::disabled();
        assert!(!l.is_enabled());
        let client = ip([203, 0, 113, 30]);
        for _ in 0..10 {
            assert_eq!(l.check(client), Check::Allowed, "disabled must never refuse");
        }
    }

    // --- Guard end-to-end tests (TestClient through the hoop) ---------------

    /// A minimal always-OK endpoint goal for the guard tests.
    struct OkEndpoint;

    #[async_trait]
    impl Handler for OkEndpoint {
        async fn handle(
            &self, _req: &mut Request, _depot: &mut Depot, res: &mut Response, _ctrl: &mut FlowCtrl,
        ) {
            res.status_code(StatusCode::OK);
        }
    }

    fn guard_service(cfg: RateLimitConfig) -> salvo::Service {
        let limiter = ApiRateLimiter::new(&cfg);
        let router = Router::new().hoop(RateLimitGuard::new(limiter)).get(OkEndpoint);
        salvo::Service::new(router)
    }

    #[tokio::test]
    async fn guard_rejects_with_429_problem_and_retry_after() {
        let cfg = RateLimitConfig {
            enabled: true,
            per_sec: 1,
            burst: 2,
            trust_forwarded_for: true,
        };
        let service = guard_service(cfg);
        // The TestClient has no peer address, so the key comes from XFF.
        let get = |xff: &str| {
            TestClient::get("http://localhost/").add_header("x-forwarded-for", xff, true)
        };
        for i in 0..2 {
            let res = get("203.0.113.9").send(&service).await;
            assert_eq!(res.status_code, Some(StatusCode::OK), "request {i} within burst");
        }
        let mut res = get("203.0.113.9").send(&service).await;
        assert_eq!(res.status_code, Some(StatusCode::TOO_MANY_REQUESTS));
        assert!(res.headers().get("retry-after").is_some(), "429 must carry Retry-After");
        let body: serde_json::Value = res.take_json().await.expect("problem document");
        assert_eq!(body["status"], 429);
        assert_eq!(body["type"], "rate_limited");
        assert!(body["detail"].as_str().unwrap().contains("retry after"));
    }

    #[tokio::test]
    async fn guard_keys_clients_independently_when_forwarding_trusted() {
        let cfg = RateLimitConfig {
            enabled: true,
            per_sec: 1,
            burst: 1,
            trust_forwarded_for: true,
        };
        let service = guard_service(cfg);
        // Each XFF identity gets its own single-token bucket.
        let a = TestClient::get("http://localhost/")
            .add_header("x-forwarded-for", "203.0.113.1", true)
            .send(&service)
            .await;
        let b = TestClient::get("http://localhost/")
            .add_header("x-forwarded-for", "203.0.113.2", true)
            .send(&service)
            .await;
        assert_eq!(a.status_code, Some(StatusCode::OK));
        assert_eq!(b.status_code, Some(StatusCode::OK));
        // Either identity is now exhausted.
        let a2 = TestClient::get("http://localhost/")
            .add_header("x-forwarded-for", "203.0.113.1", true)
            .send(&service)
            .await;
        assert_eq!(a2.status_code, Some(StatusCode::TOO_MANY_REQUESTS));
    }

    #[tokio::test]
    async fn forwarded_headers_ignored_when_not_trusted() {
        // trust_forwarded_for = false: XFF must not create (or exhaust)
        // buckets. With no peer address either, requests pass through.
        let cfg = RateLimitConfig {
            enabled: true,
            per_sec: 1,
            burst: 1,
            trust_forwarded_for: false,
        };
        let service = guard_service(cfg);
        for i in 0..5 {
            let res = TestClient::get("http://localhost/")
                .add_header("x-forwarded-for", format!("192.0.2.{i}"), true)
                .send(&service)
                .await;
            assert_eq!(res.status_code, Some(StatusCode::OK), "untrusted XFF must not limit");
        }
    }

    #[tokio::test]
    async fn disabled_guard_passes_everything() {
        let cfg = RateLimitConfig { enabled: false, per_sec: 1, burst: 1, trust_forwarded_for: true };
        let service = guard_service(cfg);
        for _ in 0..5 {
            let res = TestClient::get("http://localhost/")
                .add_header("x-forwarded-for", "203.0.113.9", true)
                .send(&service)
                .await;
            assert_eq!(res.status_code, Some(StatusCode::OK));
        }
    }

    #[test]
    fn client_key_prefers_xff_only_when_trusted() {
        // Build a request by hand: headers + remote_addr are both inspectable.
        let mut req = Request::default();
        req.headers_mut()
            .insert("x-forwarded-for", "203.0.113.5, 10.0.0.1".parse().unwrap());
        req.headers_mut().insert("x-real-ip", "198.51.100.9".parse().unwrap());

        // Untrusted: headers ignored; no peer => unidentifiable.
        assert_eq!(client_key(&req, false), None);

        // Trusted: leftmost parseable XFF hop wins over X-Real-IP.
        assert_eq!(client_key(&req, true), Some(ip([203, 0, 113, 5])));

        // Garbage XFF falls through to the next parseable hop / X-Real-IP.
        let mut junk = Request::default();
        junk.headers_mut()
            .insert("x-forwarded-for", "not-an-ip, 203.0.113.6".parse().unwrap());
        assert_eq!(client_key(&junk, true), Some(ip([203, 0, 113, 6])));

        let mut real = Request::default();
        real.headers_mut().insert("x-real-ip", "198.51.100.9".parse().unwrap());
        assert_eq!(client_key(&real, true), Some(ip([198, 51, 100, 9])));
    }
}