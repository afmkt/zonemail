//! External DNS provider registry — pushing mail-record bundles to zones
//! hosted outside zonemail.
//!
//! `POST /domains/{id}/mail-records` accepts a `provider` name: `"internal"`
//! applies the bundle to zonemail's own zone ([`crate::mail_records::
//! apply_internal`]); any other name is looked up here. The registry is
//! config-only (`[[dns_providers]]`) — registration and credentials (env-var
//! NAMES, never values) are operator decisions, and nothing about it is
//! reachable through the API.
//!
//! The engine is [`dns_update`] (Stalwart Labs): idempotent RRSet operations
//! across ~70 providers, so one integration covers Cloudflare, Contabo and
//! friends. Its `list_rrset` makes real conflict detection possible; the same
//! policy as the internal path applies — identical ⇒ `unchanged`, missing ⇒
//! `created`, differing ⇒ `conflict` unless `force` (which replaces the first
//! differing value in place and keeps the rest). A provider that cannot list
//! (some APIs — and dns-update's own in-memory test double — don't) degrades
//! to additive `add_to_rrset` / whole-set `set_rrset` on force, with a
//! warning: add never overwrites.

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use dns_update::{DnsRecord, DnsRecordType, DnsUpdater, MXRecord};
use tracing::{info, warn};

use crate::config::{DnsProviderEntry, DnsProviderKind};
use crate::db::RecordType;
use crate::mail_records::{BundleRecord, RecordOutcome};

// ===========================================================================
// The RRSet operations seam
// ===========================================================================

/// The three RRSet operations [`apply_bundle`] needs — the testability seam
/// for the list→diff→apply path. `dns-update`'s own in-memory double does
/// not implement `list_rrset`, so without this seam the diff branch could
/// only ever be exercised against a live provider; [`FakeOps`] in the tests
/// covers it, while `DnsUpdater`'s impl here is the production path.
#[async_trait]
pub trait RrsetOps: Send + Sync {
    /// The current RRSet at `(name, type)`. An `Err` means the provider
    /// cannot list — [`apply_bundle`] then degrades to the additive
    /// fallback (never overwrites) with a warning.
    async fn list(
        &self,
        name: &str,
        rtype: DnsRecordType,
        origin: &str,
    ) -> Result<Vec<DnsRecord>, String>;

    /// Ensure `records` are present at `(name, type)`; anything else already
    /// stored is untouched.
    async fn add(
        &self,
        name: &str,
        rtype: DnsRecordType,
        ttl: u32,
        records: Vec<DnsRecord>,
        origin: &str,
    ) -> Result<(), String>;

    /// Replace the RRSet at `(name, type)` wholesale with `records`.
    async fn set(
        &self,
        name: &str,
        rtype: DnsRecordType,
        ttl: u32,
        records: Vec<DnsRecord>,
        origin: &str,
    ) -> Result<(), String>;
}

#[async_trait]
impl RrsetOps for DnsUpdater {
    async fn list(
        &self,
        name: &str,
        rtype: DnsRecordType,
        origin: &str,
    ) -> Result<Vec<DnsRecord>, String> {
        self.list_rrset(name, rtype, origin)
            .await
            .map_err(|e| e.to_string())
    }

    async fn add(
        &self,
        name: &str,
        rtype: DnsRecordType,
        ttl: u32,
        records: Vec<DnsRecord>,
        origin: &str,
    ) -> Result<(), String> {
        self.add_to_rrset(name, rtype, ttl, records, origin)
            .await
            .map_err(|e| e.to_string())
    }

    async fn set(
        &self,
        name: &str,
        rtype: DnsRecordType,
        ttl: u32,
        records: Vec<DnsRecord>,
        origin: &str,
    ) -> Result<(), String> {
        self.set_rrset(name, rtype, ttl, records, origin)
            .await
            .map_err(|e| e.to_string())
    }
}

// ===========================================================================
// Registry
// ===========================================================================

/// Named, pre-built provider clients keyed by the `name` used in the
/// mail-records `provider` field (lowercased). (`DnsUpdater` is not `Debug`,
/// so this type isn't either.)
#[derive(Default)]
pub struct DnsProviderRegistry {
    providers: HashMap<String, Arc<DnsUpdater>>,
}

impl DnsProviderRegistry {
    /// Build from config: resolve each entry's credentials from the
    /// environment and construct the provider client. A misconfigured entry
    /// (unset/empty env var, constructor failure, duplicate name) WARNs and
    /// is skipped — a broken provider never blocks boot, mirroring the DKIM
    /// posture.
    pub fn build(entries: &[DnsProviderEntry]) -> Arc<Self> {
        let mut providers: HashMap<String, Arc<DnsUpdater>> = HashMap::new();
        for entry in entries {
            let name = entry.name.trim().to_ascii_lowercase();
            if name.is_empty() {
                warn!("[[dns_providers]] entry with an empty `name` — skipped");
                continue;
            }
            if providers.contains_key(&name) {
                warn!("duplicate DNS provider name '{name}' — the later entry is skipped");
                continue;
            }
            match build_updater(&entry.kind) {
                Ok(updater) => {
                    info!("DNS provider '{name}' registered ({})", kind_label(&entry.kind));
                    providers.insert(name, Arc::new(updater));
                }
                Err(e) => warn!("DNS provider '{name}' not registered: {e}"),
            }
        }
        Arc::new(Self { providers })
    }

    /// Adopt pre-built updaters — used by tests with dns-update's in-memory
    /// provider (no network, no credentials).
    pub fn from_updaters(entries: Vec<(String, DnsUpdater)>) -> Arc<Self> {
        let providers = entries
            .into_iter()
            .map(|(n, u)| (n.trim().to_ascii_lowercase(), Arc::new(u)))
            .collect();
        Arc::new(Self { providers })
    }

    /// The provider registered under `name` (case-insensitive, trimmed).
    pub fn lookup(&self, name: &str) -> Option<Arc<DnsUpdater>> {
        let key = name.trim().to_ascii_lowercase();
        self.providers.get(&key).cloned()
    }

    /// Registered provider names, sorted — for actionable error messages.
    pub fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.providers.keys().cloned().collect();
        names.sort();
        names
    }
}

/// Resolve one entry's credentials and construct the client.
fn build_updater(kind: &DnsProviderKind) -> Result<DnsUpdater, String> {
    match kind {
        DnsProviderKind::Cloudflare { api_token_env } => {
            let token = require_env(api_token_env)?;
            DnsUpdater::new_cloudflare(token, None).map_err(|e| format!("cloudflare client: {e}"))
        }
        DnsProviderKind::Contabo {
            client_id_env,
            client_secret_env,
            api_user_env,
            api_password_env,
        } => {
            let id = require_env(client_id_env)?;
            let secret = require_env(client_secret_env)?;
            let user = require_env(api_user_env)?;
            let pass = require_env(api_password_env)?;
            DnsUpdater::new_contabo(id, secret, user, pass, None)
                .map_err(|e| format!("contabo client: {e}"))
        }
    }
}

fn kind_label(kind: &DnsProviderKind) -> &'static str {
    match kind {
        DnsProviderKind::Cloudflare { .. } => "cloudflare",
        DnsProviderKind::Contabo { .. } => "contabo",
    }
}

/// An env var holding a credential: set, non-empty, trimmed — or an error
/// naming the variable (the message is the WARN text, so it must be actionable).
fn require_env(var: &str) -> Result<String, String> {
    std::env::var(var)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .ok_or_else(|| format!("environment variable `{var}` is unset or empty"))
}

// ===========================================================================
// Bundle → dns_update mapping (pure, unit-testable)
// ===========================================================================

/// Map a bundle record type to the typed dns-update enum. The mail bundle
/// only ever issues these four.
fn to_dns_type(rt: &RecordType) -> Option<DnsRecordType> {
    match rt {
        RecordType::A => Some(DnsRecordType::A),
        RecordType::AAAA => Some(DnsRecordType::AAAA),
        RecordType::MX => Some(DnsRecordType::MX),
        RecordType::TXT => Some(DnsRecordType::TXT),
        _ => None,
    }
}

/// Parse a bundle record's wire-form value into the typed dns-update record.
/// MX values carry the priority inline (`"10 mail.example.com"`), matching
/// zonemail's stored-record convention.
fn to_dns_record(rec: &BundleRecord) -> Result<DnsRecord, String> {
    let value = rec.value.trim();
    match rec.record_type {
        RecordType::A => value
            .parse::<std::net::Ipv4Addr>()
            .map(DnsRecord::A)
            .map_err(|_| format!("'{value}' is not a valid IPv4 address")),
        RecordType::AAAA => value
            .parse::<std::net::Ipv6Addr>()
            .map(DnsRecord::AAAA)
            .map_err(|_| format!("'{value}' is not a valid IPv6 address")),
        RecordType::MX => {
            let mut parts = value.splitn(2, char::is_whitespace);
            let priority = parts
                .next()
                .and_then(|p| p.parse::<u16>().ok())
                .ok_or_else(|| format!("MX value '{value}' is not '<priority> <exchange>'"))?;
            let exchange = parts.next().unwrap_or("").trim().to_string();
            if exchange.is_empty() {
                return Err(format!("MX value '{value}' has no exchange host"));
            }
            Ok(DnsRecord::MX(MXRecord {
                exchange,
                priority,
            }))
        }
        RecordType::TXT => Ok(DnsRecord::TXT(value.to_string())),
        other => Err(format!(
            "record type {other:?} is not supported by DNS providers"
        )),
    }
}

/// A listed record rendered back to zonemail's wire-value form, for the
/// response's `existing` values. Only A/AAAA/MX/TXT occur (the bundle's
/// types); anything else falls back to Debug.
fn record_to_string(r: &DnsRecord) -> String {
    match r {
        DnsRecord::A(ip) => ip.to_string(),
        DnsRecord::AAAA(ip) => ip.to_string(),
        DnsRecord::MX(mx) => format!("{} {}", mx.priority, mx.exchange),
        DnsRecord::TXT(s) => s.clone(),
        other => format!("{other:?}"),
    }
}

// ===========================================================================
// Conflict decision (pure, unit-testable)
// ===========================================================================

/// What to do with one bundle record given the provider's current RRSet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderAction {
    /// The current RRSet already contains the bundle's value.
    Unchanged,
    /// Nothing stored at this owner+type: create (non-destructive).
    Create,
    /// Differing values stored, no force: report and leave alone.
    Conflict,
    /// Differing values stored and force: replace the first with ours,
    /// keep the rest (mirrors `apply_internal`).
    Force,
}

pub fn decide_action(current: &[DnsRecord], ours: &DnsRecord, force: bool) -> ProviderAction {
    if current.contains(ours) {
        ProviderAction::Unchanged
    } else if current.is_empty() {
        ProviderAction::Create
    } else if force {
        ProviderAction::Force
    } else {
        ProviderAction::Conflict
    }
}

// ===========================================================================
// Application
// ===========================================================================

fn ok_outcome(
    rec: &BundleRecord,
    status: &'static str,
    existing: Vec<String>,
) -> RecordOutcome {
    // Per-record trace (surfaced by `protocol_debug`): the provider-side
    // interaction log — one line per RRSet decision.
    tracing::trace!(
        name = %rec.name,
        record_type = ?rec.record_type,
        status,
        "provider rrset apply"
    );
    RecordOutcome {
        record: rec.clone(),
        status,
        existing,
        error: None,
    }
}

fn error_outcome(rec: &BundleRecord, msg: String, warnings: &mut Vec<String>) -> RecordOutcome {
    warnings.push(format!("{} {:?}: {msg}", rec.name, rec.record_type));
    RecordOutcome {
        record: rec.clone(),
        status: "error",
        existing: vec![],
        error: Some(msg),
    }
}

/// Apply the mail bundle to a provider's zone, mirroring [`apply_internal`]'s
/// conflict-safe policy wherever the provider can list its records
/// ([`RrsetOps::list`]): read the current RRSet at each owner+type, classify
/// via [`decide_action`], and write only what the policy permits. A provider
/// that cannot list degrades to additive [`RrsetOps::add`] (never
/// overwrites) / whole-set [`RrsetOps::set`] on force, with one warning.
/// `dry_run` lists but never writes. Per-record failures become `"error"`
/// outcomes with the provider's message; the loop continues so one bad record
/// doesn't strand the rest.
pub async fn apply_bundle(
    ops: &dyn RrsetOps,
    domain: &str,
    bundle: &[BundleRecord],
    force: bool,
    dry_run: bool,
) -> (Vec<RecordOutcome>, Vec<String>) {
    let mut outcomes: Vec<RecordOutcome> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    // Warn once about a listing-incapable provider, not per record.
    let mut listing_works = true;

    for rec in bundle {
        let dns_type = match to_dns_type(&rec.record_type) {
            Some(t) => t,
            None => {
                outcomes.push(error_outcome(
                    rec,
                    format!("record type {:?} is not supported by DNS providers", rec.record_type),
                    &mut warnings,
                ));
                continue;
            }
        };
        let ours = match to_dns_record(rec) {
            Ok(r) => r,
            Err(e) => {
                outcomes.push(error_outcome(rec, e, &mut warnings));
                continue;
            }
        };

        let current = match ops.list(&rec.name, dns_type, domain).await {
            Ok(v) => Some(v),
            Err(e) => {
                if listing_works {
                    listing_works = false;
                    warnings.push(format!(
                        "provider cannot list records ({}); falling back to additive apply — \
                         with `force`, the RRSet at an owner+type is replaced wholesale",
                        e
                    ));
                }
                None
            }
        };

        let Some(current) = current else {
            // Fallback path: no listing, so no diff — additive by default
            // (never overwrites), wholesale replacement on force.
            if dry_run {
                outcomes.push(ok_outcome(rec, "proposed", vec![]));
                continue;
            }
            let (status, result) = if force {
                (
                    "replaced",
                    ops.set(&rec.name, dns_type, rec.ttl, vec![ours.clone()], domain)
                        .await,
                )
            } else {
                (
                    "added",
                    ops.add(&rec.name, dns_type, rec.ttl, vec![ours.clone()], domain)
                        .await,
                )
            };
            match result {
                Ok(()) => outcomes.push(ok_outcome(rec, status, vec![])),
                Err(e) => outcomes.push(error_outcome(rec, format!("{status} failed: {e}"), &mut warnings)),
            }
            continue;
        };

        match decide_action(&current, &ours, force) {
            ProviderAction::Unchanged => outcomes.push(ok_outcome(rec, "unchanged", vec![])),
            ProviderAction::Create => {
                if dry_run {
                    outcomes.push(ok_outcome(rec, "created", vec![]));
                    continue;
                }
                match ops
                    .add(&rec.name, dns_type, rec.ttl, vec![ours.clone()], domain)
                    .await
                {
                    Ok(()) => outcomes.push(ok_outcome(rec, "created", vec![])),
                    Err(e) => {
                        outcomes.push(error_outcome(rec, format!("add failed: {e}"), &mut warnings))
                    }
                }
            }
            ProviderAction::Conflict => {
                let existing: Vec<String> = current.iter().map(record_to_string).collect();
                outcomes.push(ok_outcome(rec, "conflict", existing));
            }
            ProviderAction::Force => {
                let existing: Vec<String> = current.iter().map(record_to_string).collect();
                if dry_run {
                    outcomes.push(ok_outcome(rec, "forced", existing));
                    continue;
                }
                // Replace the first differing value with ours and keep the
                // rest — the RRSet ends up {ours} ∪ current[1..], exactly the
                // internal force semantics.
                let rrset: Vec<DnsRecord> = std::iter::once(ours.clone())
                    .chain(current.iter().skip(1).cloned())
                    .collect();
                match ops
                    .set(&rec.name, dns_type, rec.ttl, rrset, domain)
                    .await
                {
                    Ok(()) => {
                        outcomes.push(ok_outcome(rec, "forced", existing));
                        if current.len() > 1 {
                            warnings.push(format!(
                                "force replaced one record at {}; {} differing record(s) remain — remove manually if unintended",
                                rec.name,
                                current.len() - 1
                            ));
                        }
                    }
                    Err(e) => {
                        outcomes.push(error_outcome(rec, format!("set failed: {e}"), &mut warnings))
                    }
                }
            }
        }
    }
    (outcomes, warnings)
}

// ===========================================================================
// Tests
// ===========================================================================
#[cfg(test)]
mod tests {
    use super::*;

    fn bundle_rec(rt: RecordType, name: &str, value: &str) -> BundleRecord {
        BundleRecord {
            name: name.to_string(),
            record_type: rt,
            value: value.to_string(),
            ttl: 3600,
        }
    }

    // ----- mapping -----

    #[test]
    fn to_dns_record_parses_wire_values() {
        let mx = to_dns_record(&bundle_rec(RecordType::MX, "example.com", "10 mail.example.com"))
            .expect("MX parses");
        assert_eq!(
            mx,
            DnsRecord::MX(MXRecord {
                exchange: "mail.example.com".to_string(),
                priority: 10
            })
        );
        assert_eq!(
            to_dns_record(&bundle_rec(RecordType::A, "mail.example.com", "192.0.2.1")).unwrap(),
            DnsRecord::A("192.0.2.1".parse().unwrap())
        );
        assert_eq!(
            to_dns_record(&bundle_rec(RecordType::AAAA, "mail.example.com", "2001:db8::1"))
                .unwrap(),
            DnsRecord::AAAA("2001:db8::1".parse().unwrap())
        );
        assert_eq!(
            to_dns_record(&bundle_rec(RecordType::TXT, "_dmarc.example.com", "v=DMARC1; p=none"))
                .unwrap(),
            DnsRecord::TXT("v=DMARC1; p=none".to_string())
        );
    }

    #[test]
    fn to_dns_record_rejects_malformed_values() {
        assert!(to_dns_record(&bundle_rec(RecordType::MX, "example.com", "mail.example.com"))
            .is_err(), "MX without priority");
        assert!(to_dns_record(&bundle_rec(RecordType::MX, "example.com", "10"))
            .is_err(), "MX without exchange");
        assert!(to_dns_record(&bundle_rec(RecordType::A, "mail.example.com", "not-an-ip"))
            .is_err(), "bad IPv4");
        assert!(to_dns_record(&bundle_rec(RecordType::CNAME, "www.example.com", "x"))
            .is_err(), "unsupported type");
    }

    #[test]
    fn record_to_string_round_trips_the_wire_form() {
        let r = to_dns_record(&bundle_rec(RecordType::MX, "example.com", "10 mail.example.com"))
            .unwrap();
        assert_eq!(record_to_string(&r), "10 mail.example.com");
        let t = to_dns_record(&bundle_rec(RecordType::TXT, "_dmarc.example.com", "v=DMARC1"))
            .unwrap();
        assert_eq!(record_to_string(&t), "v=DMARC1");
    }

    // ----- decision -----

    #[test]
    fn decide_action_matrix() {
        let ours = DnsRecord::TXT("bundle".to_string());
        let other = DnsRecord::TXT("stored".to_string());
        assert_eq!(
            decide_action(std::slice::from_ref(&ours), &ours, false),
            ProviderAction::Unchanged
        );
        assert_eq!(decide_action(&[], &ours, false), ProviderAction::Create);
        assert_eq!(
            decide_action(std::slice::from_ref(&other), &ours, false),
            ProviderAction::Conflict
        );
        assert_eq!(
            decide_action(std::slice::from_ref(&other), &ours, true),
            ProviderAction::Force
        );
        // An identical value among others is still "unchanged" (no conflict).
        assert_eq!(
            decide_action(&[other.clone(), ours.clone()], &ours, false),
            ProviderAction::Unchanged
        );
    }

    // ----- diff path against a fake provider store -----
    //
    // dns-update's InMemory double cannot `list_rrset`, so the
    // list → decide_action → write path needs its own double. FakeOps mirrors
    // the RRSet semantics (add = idempotent ensure, set = wholesale replace)
    // and records every mutation.

    struct FakeOps {
        can_list: bool,
        store: std::sync::Mutex<Vec<(String, DnsRecordType, DnsRecord)>>,
        writes: std::sync::Mutex<Vec<String>>,
    }

    impl FakeOps {
        fn new(can_list: bool) -> Self {
            FakeOps {
                can_list,
                store: Default::default(),
                writes: Default::default(),
            }
        }
        fn seed(&self, name: &str, rtype: DnsRecordType, record: DnsRecord) {
            self.store
                .lock()
                .unwrap()
                .push((name.to_string(), rtype, record));
        }
        fn records(&self) -> Vec<DnsRecord> {
            self.store
                .lock()
                .unwrap()
                .iter()
                .map(|(_, _, r)| r.clone())
                .collect()
        }
        fn write_log(&self) -> Vec<String> {
            self.writes.lock().unwrap().clone()
        }
    }

    #[async_trait::async_trait]
    impl RrsetOps for FakeOps {
        async fn list(
            &self,
            name: &str,
            rtype: DnsRecordType,
            _origin: &str,
        ) -> Result<Vec<DnsRecord>, String> {
            if !self.can_list {
                return Err("listing unsupported by fake".to_string());
            }
            Ok(self
                .store
                .lock()
                .unwrap()
                .iter()
                .filter(|(n, t, _)| n == name && *t == rtype)
                .map(|(_, _, r)| r.clone())
                .collect())
        }

        async fn add(
            &self,
            name: &str,
            rtype: DnsRecordType,
            _ttl: u32,
            records: Vec<DnsRecord>,
            _origin: &str,
        ) -> Result<(), String> {
            self.writes
                .lock()
                .unwrap()
                .push(format!("add {name} {rtype:?} +{}", records.len()));
            let mut store = self.store.lock().unwrap();
            for record in records {
                let present = store
                    .iter()
                    .any(|(n, t, existing)| n == name && *t == rtype && *existing == record);
                if !present {
                    store.push((name.to_string(), rtype, record));
                }
            }
            Ok(())
        }

        async fn set(
            &self,
            name: &str,
            rtype: DnsRecordType,
            _ttl: u32,
            records: Vec<DnsRecord>,
            _origin: &str,
        ) -> Result<(), String> {
            self.writes
                .lock()
                .unwrap()
                .push(format!("set {name} {rtype:?} ={}", records.len()));
            let mut store = self.store.lock().unwrap();
            store.retain(|(n, t, _)| !(n == name && *t == rtype));
            for record in records {
                store.push((name.to_string(), rtype, record));
            }
            Ok(())
        }
    }

    fn mx(exchange: &str) -> DnsRecord {
        DnsRecord::MX(MXRecord {
            exchange: exchange.to_string(),
            priority: 10,
        })
    }

    fn mx_bundle() -> Vec<BundleRecord> {
        vec![bundle_rec(
            RecordType::MX,
            "example.com",
            "10 mail.example.com",
        )]
    }

    #[tokio::test]
    async fn apply_bundle_diff_path_unchanged_created_conflict() {
        let ours = mx("mail.example.com");

        // unchanged: the store already holds our exact value — no writes.
        let ops = FakeOps::new(true);
        ops.seed("example.com", DnsRecordType::MX, ours.clone());
        let (outcomes, _) = apply_bundle(&ops, "example.com", &mx_bundle(), false, false).await;
        assert_eq!(outcomes[0].status, "unchanged");
        assert!(ops.write_log().is_empty());

        // created: empty RRSet — one additive write carrying our record.
        let ops = FakeOps::new(true);
        let (outcomes, _) = apply_bundle(&ops, "example.com", &mx_bundle(), false, false).await;
        assert_eq!(outcomes[0].status, "created");
        assert_eq!(ops.write_log(), vec!["add example.com MX +1".to_string()]);
        assert_eq!(ops.records(), vec![ours]);

        // conflict: a differing stored record, no force — reported, untouched.
        let ops = FakeOps::new(true);
        ops.seed("example.com", DnsRecordType::MX, mx("mail.old.example"));
        let (outcomes, _) = apply_bundle(&ops, "example.com", &mx_bundle(), false, false).await;
        assert_eq!(outcomes[0].status, "conflict");
        assert_eq!(
            outcomes[0].existing,
            vec!["10 mail.old.example".to_string()]
        );
        assert!(ops.write_log().is_empty(), "a conflict never writes");
        assert_eq!(ops.records(), vec![mx("mail.old.example")]);
    }

    #[tokio::test]
    async fn apply_bundle_force_replaces_first_and_keeps_the_rest() {
        let ours = mx("mail.example.com");
        let old1 = mx("mail.first.example");
        let old2 = mx("mail.second.example");
        let ops = FakeOps::new(true);
        ops.seed("example.com", DnsRecordType::MX, old1.clone());
        ops.seed("example.com", DnsRecordType::MX, old2.clone());

        let (outcomes, warnings) =
            apply_bundle(&ops, "example.com", &mx_bundle(), true, false).await;
        assert_eq!(outcomes[0].status, "forced");
        assert_eq!(
            outcomes[0].existing,
            vec![
                "10 mail.first.example".to_string(),
                "10 mail.second.example".to_string()
            ]
        );
        assert!(warnings.iter().any(|w| w.contains("remain")), "extras flagged");
        // The RRSet becomes {ours} ∪ the rest: old1 replaced in place, old2 kept.
        let records = ops.records();
        assert_eq!(records.len(), 2);
        assert!(records.contains(&ours));
        assert!(records.contains(&old2));
        assert!(!records.contains(&old1));
        assert_eq!(ops.write_log().len(), 1, "one wholesale set_rrset");
    }

    #[tokio::test]
    async fn apply_bundle_dry_run_lists_but_never_writes() {
        // created path, dry run.
        let ops = FakeOps::new(true);
        let (outcomes, _) = apply_bundle(&ops, "example.com", &mx_bundle(), false, true).await;
        assert_eq!(outcomes[0].status, "created");

        // conflict and forced paths, dry run.
        let ops2 = FakeOps::new(true);
        ops2.seed("example.com", DnsRecordType::MX, mx("mail.old.example"));
        let (outcomes2, _) =
            apply_bundle(&ops2, "example.com", &mx_bundle(), false, true).await;
        assert_eq!(outcomes2[0].status, "conflict");
        let (outcomes3, _) =
            apply_bundle(&ops2, "example.com", &mx_bundle(), true, true).await;
        assert_eq!(outcomes3[0].status, "forced");

        assert!(ops.write_log().is_empty() && ops2.write_log().is_empty());
        assert_eq!(
            ops2.records(),
            vec![mx("mail.old.example")],
            "dry run leaves the store alone"
        );
    }

    // ----- registry -----

    #[test]
    fn registry_requires_credentials_and_names_are_normalized() {
        unsafe { std::env::remove_var("ZONEMAIL_TEST_CF_TOKEN_ABSENT") };
        let entries = vec![DnsProviderEntry {
            name: "  CfMain ".to_string(),
            kind: DnsProviderKind::Cloudflare {
                api_token_env: "ZONEMAIL_TEST_CF_TOKEN_ABSENT".to_string(),
            },
        }];
        let reg = DnsProviderRegistry::build(&entries);
        assert!(reg.lookup("cfmain").is_none(), "unset env var must not register");
        assert!(reg.names().is_empty());

        // Set the env var: the provider registers under the trimmed,
        // lowercased name.
        unsafe { std::env::set_var("ZONEMAIL_TEST_CF_TOKEN_ABSENT", "token-value") };
        let reg = DnsProviderRegistry::build(&entries);
        assert!(reg.lookup("CFMAIN").is_some(), "registered case-insensitively");
        assert_eq!(reg.names(), vec!["cfmain".to_string()]);
        unsafe { std::env::remove_var("ZONEMAIL_TEST_CF_TOKEN_ABSENT") };
    }

    #[test]
    fn registry_duplicate_names_keep_the_first() {
        unsafe { std::env::set_var("ZONEMAIL_TEST_DUP_TOKEN", "t") };
        let entry = || DnsProviderEntry {
            name: "dup".to_string(),
            kind: DnsProviderKind::Cloudflare {
                api_token_env: "ZONEMAIL_TEST_DUP_TOKEN".to_string(),
            },
        };
        let reg = DnsProviderRegistry::build(&[entry(), entry()]);
        assert_eq!(reg.names().len(), 1, "duplicate name registers once");
        unsafe { std::env::remove_var("ZONEMAIL_TEST_DUP_TOKEN") };
    }

    // ----- provider config parsing -----

    #[test]
    fn dns_providers_config_parses() {
        let json = r#"{
            "dns_providers": [
                { "name": "cf", "kind": "cloudflare", "api_token_env": "CF_TOKEN" },
                { "name": "cntb", "kind": "contabo",
                  "client_id_env": "C_ID", "client_secret_env": "C_SECRET",
                  "api_user_env": "C_USER", "api_password_env": "C_PASS" }
            ]
        }"#;
        let cfg: crate::config::Config = serde_json::from_str(json).expect("parse");
        assert_eq!(cfg.dns_providers.len(), 2);
        assert_eq!(cfg.dns_providers[0].name, "cf");
        assert!(matches!(
            cfg.dns_providers[0].kind,
            DnsProviderKind::Cloudflare { .. }
        ));
        assert!(matches!(
            cfg.dns_providers[1].kind,
            DnsProviderKind::Contabo { .. }
        ));

        // An unknown kind fails parse (tagged enum) — never a silent no-op.
        let bad = r#"{ "dns_providers": [ { "name": "x", "kind": "route53" } ] }"#;
        assert!(serde_json::from_str::<crate::config::Config>(bad).is_err());
        // No table at all: empty registry.
        let none: crate::config::Config = serde_json::from_str("{}").expect("defaults");
        assert!(none.dns_providers.is_empty());
    }

    // ----- apply_bundle against dns-update's in-memory provider -----
    //
    // InMemory does not implement list_rrset (Unsupported), so this exercises
    // the documented fallback path: additive `add_to_rrset` by default,
    // whole-set `set_rrset` on force, `proposed` on dry runs. The diff path
    // (list → decide_action → write) shares its decision logic with the
    // unit-tested `decide_action` and mirrors `apply_internal`.

    #[tokio::test]
    async fn apply_bundle_falls_back_to_additive_writes() {
        let store: std::sync::Arc<std::sync::Mutex<Vec<dns_update::NamedDnsRecord>>> =
            Default::default();
        let provider = DnsUpdater::new_in_memory(store.clone());

        let bundle = vec![
            bundle_rec(RecordType::MX, "example.com", "10 mail.example.com"),
            bundle_rec(RecordType::TXT, "_dmarc.example.com", "v=DMARC1; p=none"),
        ];

        // Dry run: nothing written, "proposed" statuses.
        let (outcomes, warnings) = apply_bundle(&provider, "example.com", &bundle, false, true)
            .await;
        assert!(outcomes.iter().all(|o| o.status == "proposed"));
        assert!(warnings
            .iter()
            .any(|w| w.contains("cannot list records")),
            "the fallback is reported once, not silently");
        assert!(store.lock().unwrap().is_empty(), "dry run writes nothing");

        // Real run: additive "added", records land FQDN-normalized (trailing
        // dot, via dns-update's IntoFqdn).
        let (outcomes, _) = apply_bundle(&provider, "example.com", &bundle, false, false)
            .await;
        assert!(outcomes.iter().all(|o| o.status == "added"));
        {
            let stored = store.lock().unwrap();
            assert_eq!(stored.len(), 2);
            assert!(stored
                .iter()
                .any(|r| r.name == "example.com." && matches!(r.record, DnsRecord::MX(_))));
            assert!(stored
                .iter()
                .any(|r| r.name == "_dmarc.example.com." && matches!(r.record, DnsRecord::TXT(_))));
        }

        // Re-run: add_to_rrset is idempotent — the store does not grow.
        let (outcomes, _) = apply_bundle(&provider, "example.com", &bundle, false, false)
            .await;
        assert!(outcomes.iter().all(|o| o.status == "added"));
        assert_eq!(store.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn apply_bundle_force_replaces_the_whole_rrset_in_fallback_mode() {
        let store: std::sync::Arc<std::sync::Mutex<Vec<dns_update::NamedDnsRecord>>> =
            Default::default();
        let provider = DnsUpdater::new_in_memory(store.clone());
        let bundle = vec![bundle_rec(
            RecordType::MX,
            "example.com",
            "10 mail.example.com",
        )];

        // Seed a differing MX directly in the store.
        store.lock().unwrap().push(dns_update::NamedDnsRecord {
            name: "example.com.".to_string(),
            record: DnsRecord::MX(MXRecord {
                exchange: "mail.old-provider.example".to_string(),
                priority: 10,
            }),
        });

        // Without force (additive fallback): our value is ADDED alongside —
        // nothing is overwritten.
        let (outcomes, _) = apply_bundle(&provider, "example.com", &bundle, false, false)
            .await;
        assert!(outcomes.iter().all(|o| o.status == "added"));
        assert_eq!(store.lock().unwrap().len(), 2);

        // With force (fallback = wholesale set_rrset): exactly our record.
        let (outcomes, _) =
            apply_bundle(&provider, "example.com", &bundle, true, false).await;
        assert!(outcomes.iter().all(|o| o.status == "replaced"));
        let stored = store.lock().unwrap();
        assert_eq!(stored.len(), 1);
        assert_eq!(
            stored[0].record,
            DnsRecord::MX(MXRecord {
                exchange: "mail.example.com".to_string(),
                priority: 10
            })
        );
    }
}