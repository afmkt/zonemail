//! Tracing setup: the standard `RUST_LOG` mechanism plus a curated
//! `protocol_debug` overlay.
//!
//! `protocol_debug = true` in the config overlays targeted filter directives
//! on top of whatever `RUST_LOG` asked for (the env var remains the base;
//! overlapping directives added later win). The set is deliberately narrow —
//! only the wire-adjacent boundaries zonemail owns, plus the DNS libraries:
//!
//! * `zonemail::dns=trace` — per-query/response events (qname, type, rcode)
//! * `zonemail::email=trace` — inbound SMTP sessions + envelopes (MAIL FROM /
//!   RCPT TO / sizes — never message bodies)
//! * `zonemail::send=trace` — outbound delivery attempts
//! * `zonemail::auth=debug` — condition evaluations and decisions
//! * `zonemail::dns_providers=debug` — provider RRSet operations
//! * `hickory_server=debug` / `hickory_resolver=debug` — the DNS libraries
//!
//! What is deliberately NOT in reach: `lettre`'s optional `tracing` feature
//! stays disabled — it logs `auth encoded challenge` (base64 credential
//! material) at debug and exposes no protocol conversation anyway. Nothing
//! here can dump `Authorization` headers, AUTH challenges, key material, or
//! message bodies; envelope metadata and peer addresses DO land in the log,
//! which is why this is a troubleshooting switch, not a production posture.

use tracing_subscriber::EnvFilter;

/// Directives applied when `protocol_debug = true` (see the module docs for
/// why each is in — or deliberately out — of this set).
const PROTOCOL_DEBUG_DIRECTIVES: &[&str] = &[
    "zonemail::dns=trace",
    "zonemail::email=trace",
    "zonemail::send=trace",
    "zonemail::auth=debug",
    "zonemail::dns_providers=debug",
    "hickory_server=debug",
    "hickory_resolver=debug",
];

/// Install the global tracing subscriber: a `log`-facade bridge first (so
/// `log`-logging dependencies keep flowing, as the bare `fmt::init()` did
/// implicitly), then the filter from [`build_filter`].
///
/// `try_init` rather than `init`: the subscriber's default `tracing-log`
/// feature makes the fmt builder install its *own* LogTracer after setting
/// the global default — which fails (`SetLoggerError`) because the bridge
/// above is already in place. The failure is benign (subscriber installed,
/// bridge installed); `init` would panic on it and take the daemon down.
pub fn init_tracing(protocol_debug: bool) {
    let _ = tracing_log::LogTracer::init();
    let _ = tracing_subscriber::fmt()
        .with_env_filter(build_filter(protocol_debug))
        .try_init();
}

/// The filter [`init_tracing`] installs — split out for testing. `RUST_LOG`
/// is the base (default `info` when unset); the flag's directives are
/// appended, so they win where they overlap.
pub fn build_filter(protocol_debug: bool) -> EnvFilter {
    let base = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info"));
    if !protocol_debug {
        return base;
    }
    let mut filter = base;
    for directive in PROTOCOL_DEBUG_DIRECTIVES {
        match directive.parse() {
            Ok(d) => filter = filter.add_directive(d),
            Err(e) => eprintln!("protocol_debug: ignoring directive '{directive}': {e}"),
        }
    }
    filter
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One test owns `RUST_LOG` for its whole duration: separate tests would
    /// race on the process-wide env var under the parallel test harness.
    #[test]
    fn filter_composition() {
        // No RUST_LOG: the base is `info` and no protocol directives leak in.
        unsafe { std::env::remove_var("RUST_LOG") };
        let s = build_filter(false).to_string();
        assert!(s.contains("info"), "default base is info: {s}");
        assert!(
            !s.contains("zonemail::dns"),
            "no directives without the flag: {s}"
        );

        // Flag on: the curated set is overlaid — and lettre stays OUT (its
        // tracing logs credential material).
        let s = build_filter(true).to_string();
        for expected in [
            "zonemail::dns=trace",
            "zonemail::email=trace",
            "zonemail::auth=debug",
            "hickory_resolver=debug",
        ] {
            assert!(s.contains(expected), "missing {expected} in {s}");
        }
        assert!(!s.contains("lettre"), "lettre must not be enabled: {s}");

        // RUST_LOG remains the base under the overlay.
        unsafe { std::env::set_var("RUST_LOG", "warn") };
        let base = build_filter(false).to_string();
        assert!(base.contains("warn"), "RUST_LOG honored: {base}");
        let overlaid = build_filter(true).to_string();
        assert!(
            overlaid.contains("warn"),
            "RUST_LOG base preserved: {overlaid}"
        );
        assert!(
            overlaid.contains("zonemail::dns=trace"),
            "overlay applied on top: {overlaid}"
        );
        unsafe { std::env::remove_var("RUST_LOG") };
    }
}