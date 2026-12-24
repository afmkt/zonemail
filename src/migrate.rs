//! DNS migration — `POST /domains/{domain_id}/migrate`.
//!
//! Moves an **existing** domain onto zonemail's authoritative DNS. The endpoint
//! checks whether the domain is ready to migrate, copies its existing records
//! into zonemail's own zone (conflict-safe, never deletes), and **always**
//! returns the nameserver delegation to set at the registrar plus every record
//! the operator must still apply by hand. See `docs/DNS_MIGRATION.md` for the
//! full contract; this module's shape follows that document.
//!
//! Design in one paragraph: the NS cutover itself is a *registrar* operation
//! zonemail does not automate (`cutover.automatic` is always `false`), so the
//! value is in (1) the readiness checks — RDAP registration/expiry/hold and a
//! live NS lookup that also names the current DNS host — (2) the automated
//! record copy from three sources with a strict precedence (`zone_file` >
//! `records` > DNS probing of the current authoritative servers), and (3)
//! honest coverage reporting: probing cannot see names it does not know, so
//! the response always says what was copied and points at the zone-file
//! import as the completeness path.
//!
//! Record application reuses [`crate::mail_records::apply_internal`] verbatim:
//! idempotent, conflict-safe (differing records are reported, replaced only
//! with `force`), never deletes. SOA, apex NS and DNSSEC material are refused
//! with a `skipped` outcome — zonemail generates its own SOA, NS *is* the
//! delegation, and copied DNSSEC artifacts would yield a broken zone.
//!
//! External I/O (RDAP, NS lookups, record probes) goes through the
//! [`MigrationSource`] seam so the whole flow is testable without network;
//! [`LiveMigrationSource`] is the production implementation.

use async_trait::async_trait;
use hickory_proto::op::ResponseCode;
use hickory_proto::rr::{Name, RData};
use hickory_resolver::error::{ResolveError, ResolveErrorKind};
use hickory_resolver::TokioAsyncResolver;
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use crate::config::MigrationConfig;
use crate::db::{RecordType, normalize_dns_name};
use crate::dns::parse_rdata;
use crate::mail_records::{BundleRecord, RecordOutcome, apply_internal};

// ===========================================================================
// Constants
// ===========================================================================

/// TTL for records whose source carries none (zone-file lines without a TTL
/// and no `$TTL` directive; explicit records without `ttl`). Matches the zone
/// default and the mail bundle.
const DEFAULT_TTL: u32 = 3600;

/// RDAP bootstrap redirector: forwards `/domain/{name}` to the authoritative
/// RDAP server for the TLD (IANA bootstrap under the hood). WHOIS was sunset
/// by ICANN in Jan 2025; RDAP is its standardized successor.
const RDAP_BASE_URL: &str = "https://rdap.org/domain/";

/// Per-request bound on the RDAP HTTP call. RDAP is enrichment only — a slow
/// or rate-limited lookup degrades to `registrar.source = "unavailable"`,
/// never blocks the migration.
const RDAP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// The names/types probed when the request supplies no explicit records.
/// Deliberately mail-relevant common ground; everything else belongs in a
/// zone-file import (the completeness path) or an explicit `probe_types`.
const DEFAULT_PROBE_TYPES: &[RecordType] = &[
    RecordType::A,
    RecordType::AAAA,
    RecordType::MX,
    RecordType::TXT,
    RecordType::CNAME,
    RecordType::SRV,
];

// ===========================================================================
// Request / response DTOs
// ===========================================================================

/// One explicit record of [`MigrateRequest::records`].
#[derive(Debug, Clone, Deserialize)]
pub struct RecordInput {
    /// Owner FQDN (apex or subdomain of the migrating domain).
    pub name: String,
    /// Record type mnemonic (`"A"`, `"MX"`, `"TXT"`, …).
    pub record_type: String,
    /// Wire-form value, zonemail's stored convention (`"10 mail.example.com"`
    /// for MX, bare string for TXT, …).
    pub value: String,
    /// Optional per-record TTL; defaults to [`DEFAULT_TTL`].
    pub ttl: Option<u32>,
}

/// The request body of `POST /domains/{domain_id}/migrate`. Every field is
/// optional — an empty body means "probe the current zone and report".
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct MigrateRequest {
    /// A BIND-format zone export from the current host — the completeness
    /// path. Parsed for every record it contains; `$ORIGIN`/`$TTL`/parens/
    /// comments/quoted character-strings are handled, `$INCLUDE` is not.
    pub zone_file: Option<String>,
    /// Explicit records (alternative or supplement to the zone file).
    pub records: Vec<RecordInput>,
    /// Extra names to probe (bare labels are expanded under the domain;
    /// FQDNs must be within it). Ignored when `zone_file`/`records` are given.
    pub probe_names: Vec<String>,
    /// Override the default probe type set. Ignored when `zone_file`/`records`
    /// are given.
    pub probe_types: Vec<String>,
    /// Report what applying would do, without writing.
    pub dry_run: bool,
    /// Replace differing records instead of reporting conflicts. See the
    /// `force` caution in `docs/DNS_MIGRATION.md` §6.
    pub force: bool,
}

/// Readiness checks performed before anything is written.
#[derive(Debug, Clone, Serialize)]
pub struct MigrationChecks {
    /// RDAP: is the domain registered? `null` when RDAP was unreachable.
    pub registered: Option<bool>,
    /// RDAP expiration event, when the registry serves one.
    pub expires: Option<String>,
    /// RDAP `secureDNS.delegationSigned` — a signed zone means DS handling
    /// at the registrar after cutover (see the warnings).
    pub dnssec_signed: Option<bool>,
    /// Live NS lookup: where the zone currently lives. Often a different
    /// company than the registrar (registered at one, hosted at another).
    pub current_nameservers: Vec<String>,
}

/// Who to go to for the NS change. `source` is `"rdap"` on a successful
/// lookup (`name` may still be `null` for thin registries/ccTLDs) or
/// `"unavailable"` when RDAP could not be reached — the instructions then
/// fall back to "the registrar where you purchased this domain".
#[derive(Debug, Clone, Serialize)]
pub struct RegistrarInfo {
    pub name: Option<String>,
    pub source: &'static str,
}

/// What became of the migration, quantified. The `note` is the coverage
/// contract: probing cannot see names it does not know, so anything not
/// covered here is the operator's to verify (or a zone-file import's to fix).
#[derive(Debug, Clone, Serialize)]
pub struct MigrationCoverage {
    /// Names probed (0 when explicit input disabled probing).
    pub probed_names: usize,
    /// `created` + `forced` outcomes.
    pub copied: usize,
    pub unchanged: usize,
    pub conflicts: usize,
    /// Refused records (SOA, apex NS, DNSSEC material, out-of-zone names).
    pub skipped: usize,
    /// `(name, type)` probes whose lookup errored.
    pub not_read: Vec<String>,
    /// `true` when nothing ended in `conflict` or `error`.
    pub verified: bool,
    pub note: String,
}

/// The manual step zonemail deliberately does not automate.
#[derive(Debug, Clone, Serialize)]
pub struct CutoverInfo {
    /// Always `false`: NS delegation is a registrar operation and zonemail
    /// has no registrar integration. Present so callers can branch on it.
    pub automatic: bool,
    pub reason: String,
    /// What to set at the registrar (`[migration] public_nameservers`, or
    /// derived in-bailiwick placeholders when unconfigured).
    pub nameservers_to_set: Vec<String>,
    /// `true` when any nameserver to set is in-bailiwick — the registrar will
    /// also need glue (A/AAAA) for it.
    pub glue_required: bool,
    pub instructions: Vec<String>,
}

/// The full migration report — the `data` of the response envelope.
#[derive(Debug, Clone, Serialize)]
pub struct MigrateReport {
    pub domain: String,
    /// `not_ready` | `records_copied` | `already_migrated`.
    pub status: &'static str,
    /// `false` under `dry_run`.
    pub applied: bool,
    pub dry_run: bool,
    pub checks: MigrationChecks,
    pub registrar: Option<RegistrarInfo>,
    /// Every record the migration accounted for, including `skipped` ones —
    /// the operator's complete picture, per the API contract.
    pub records: Vec<RecordOutcome>,
    pub coverage: MigrationCoverage,
    pub cutover: CutoverInfo,
    pub warnings: Vec<String>,
}

// ===========================================================================
// The external-I/O seam
// ===========================================================================

/// RDAP lookup result. Best-effort by contract: implementations never fail
/// hard — an unreachable/rate-limited/unsupported lookup yields
/// `reachable: false` with everything else `None`.
#[derive(Debug, Clone, Default, Serialize)]
pub struct RdapInfo {
    pub reachable: bool,
    /// RDAP answered 404: the domain is not registered.
    pub not_found: bool,
    pub registrar: Option<String>,
    pub expires: Option<String>,
    pub signed: Option<bool>,
    /// A registry/registrar hold (clientHold/serverHold/…): the domain will
    /// not resolve — a `not_ready` blocker.
    pub hold: bool,
}

/// Everything `run_migration` needs from outside: the RDAP registry lookup,
/// the live NS lookup, and record probes against the current authoritative
/// servers. [`LiveMigrationSource`] is the production implementation; tests
/// substitute their own (no network, no sockets).
#[async_trait]
pub trait MigrationSource: Send + Sync {
    /// RDAP registration info for `domain`. Never errors — degradation is
    /// part of the result.
    async fn registrar(&self, domain: &str) -> RdapInfo;

    /// Current nameservers for `domain` (NS lookup through the resolver).
    /// `(names, error_note)` — a failed lookup yields whatever resolved
    /// (usually nothing) plus the note.
    async fn nameservers(&self, domain: &str) -> (Vec<String>, Option<String>);

    /// Probe the records at FQDN `name` of type `rtype`. `Ok(values)` — the
    /// stored-form value strings (empty when the name has no records of that
    /// type); `Err(note)` when the lookup itself failed (recorded as
    /// `coverage.not_read`, never fatal).
    async fn probe(&self, name: &str, rtype: RecordType) -> Result<Vec<String>, String>;
}

// ===========================================================================
// Live implementation (RDAP over HTTP, DNS over the system resolver)
// ===========================================================================

/// Production [`MigrationSource`]: RDAP via `reqwest` (the same HTTP client
/// stack the auth JWKS fetcher uses) and DNS via hickory's system-config
/// resolver — the same one the outbound worker resolves MX through, so
/// probes naturally follow delegation to the domain's current authoritative
/// servers.
pub struct LiveMigrationSource {
    http: reqwest::Client,
    resolver: Option<TokioAsyncResolver>,
}

impl LiveMigrationSource {
    /// Build the live source. Resolver construction reads the system config
    /// only (no I/O); a failure degrades probes to `"resolver unavailable"`
    /// rather than panicking or blocking boot.
    pub fn new() -> Self {
        let http = reqwest::Client::builder()
            .timeout(RDAP_TIMEOUT)
            .user_agent(concat!("zonemail/", env!("CARGO_PKG_VERSION")))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        let resolver = TokioAsyncResolver::tokio_from_system_conf()
            .map_err(|e| {
                warn!("migration resolver unavailable — record probing disabled: {e}");
                e
            })
            .ok();
        Self { http, resolver }
    }
}

impl Default for LiveMigrationSource {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl MigrationSource for LiveMigrationSource {
    async fn registrar(&self, domain: &str) -> RdapInfo {
        let url = format!("{RDAP_BASE_URL}{domain}");
        let resp = match self.http.get(&url).send().await {
            Ok(r) => r,
            Err(e) => {
                warn!("RDAP lookup for {domain} failed: {e}");
                return RdapInfo::default();
            }
        };
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return RdapInfo {
                reachable: true,
                not_found: true,
                ..Default::default()
            };
        }
        if !resp.status().is_success() {
            warn!("RDAP lookup for {domain}: HTTP {}", resp.status());
            return RdapInfo::default();
        }
        // reqwest is built without the `json` feature (as `auth::keys` does):
        // fetch the body as text and parse it here.
        let text = match resp.text().await {
            Ok(t) => t,
            Err(e) => {
                warn!("RDAP lookup for {domain}: body read failed: {e}");
                return RdapInfo::default();
            }
        };
        let body: serde_json::Value = match serde_json::from_str(&text) {
            Ok(b) => b,
            Err(e) => {
                warn!("RDAP lookup for {domain}: bad JSON: {e}");
                return RdapInfo::default();
            }
        };
        RdapInfo {
            reachable: true,
            not_found: false,
            registrar: rdap_registrar_name(&body),
            expires: rdap_event_date(&body, "expiration"),
            signed: body
                .get("secureDNS")
                .and_then(|s| s.get("delegationSigned"))
                .and_then(serde_json::Value::as_bool),
            hold: rdap_has_hold(&body),
        }
    }

    async fn nameservers(&self, domain: &str) -> (Vec<String>, Option<String>) {
        let Some(resolver) = &self.resolver else {
            return (Vec::new(), Some("resolver unavailable".to_string()));
        };
        let fqdn = format!("{domain}.");
        match resolver
            .lookup(&fqdn, hickory_proto::rr::RecordType::NS)
            .await
        {
            Ok(lookup) => {
                let mut names = Vec::new();
                for rd in lookup.iter() {
                    if let Some(s) = render_rdata(rd) {
                        names.push(s);
                    }
                }
                names.sort();
                names.dedup();
                (names, None)
            }
            Err(e) => (Vec::new(), Some(format!("NS lookup failed: {e}"))),
        }
    }

    async fn probe(&self, name: &str, rtype: RecordType) -> Result<Vec<String>, String> {
        let Some(resolver) = &self.resolver else {
            return Err("resolver unavailable".to_string());
        };
        // Absolute name (trailing dot) so resolver search lists never mangle it.
        let fqdn = format!("{name}.");
        let hickory_type: hickory_proto::rr::RecordType = rtype.into();
        match resolver.lookup(&fqdn, hickory_type).await {
            Ok(lookup) => {
                let mut values = Vec::new();
                for rd in lookup.iter() {
                    match render_rdata(rd) {
                        Some(s) => values.push(s),
                        None => {
                            return Err(format!(
                                "record type {rtype:?} at {name} is not renderable"
                            ));
                        }
                    }
                }
                Ok(values)
            }
            // A clean negative — NXDOMAIN (name absent) or NODATA (name
            // present, no records of that type) — is a *successful* probe
            // with an empty result; only real failures (timeouts, network,
            // server errors — which hickory never reports as NoRecordsFound)
            // reach `coverage.not_read`.
            Err(e) if is_no_records(&e) => Ok(Vec::new()),
            Err(e) => Err(format!("lookup failed: {e}")),
        }
    }
}

/// Classify a resolver error: `NoRecordsFound` carrying a clean response code
/// is a "nothing here" answer, not a read failure.
fn is_no_records(e: &ResolveError) -> bool {
    match e.kind() {
        ResolveErrorKind::NoRecordsFound { response_code, .. } => {
            matches!(response_code, ResponseCode::NXDomain | ResponseCode::NoError)
        }
        _ => false,
    }
}

/// Registrar name from an RDAP domain object: the first entity whose `roles`
/// include `"registrar"`, its vcard `fn`. `None` on thin registries that do
/// not surface one (still `reachable`).
fn rdap_registrar_name(body: &serde_json::Value) -> Option<String> {
    let entities = body.get("entities")?.as_array()?;
    for entity in entities {
        let is_registrar = entity
            .get("roles")
            .and_then(serde_json::Value::as_array)
            .map(|roles| roles.iter().any(|r| r.as_str() == Some("registrar")))
            .unwrap_or(false);
        if !is_registrar {
            continue;
        }
        // vcardArray: ["vcard", [[name, params, type, value], ...]]
        let cards = entity.get("vcardArray")?.get(1)?.as_array()?;
        for card in cards {
            let Some(arr) = card.as_array() else { continue };
            if arr.first().and_then(serde_json::Value::as_str) != Some("fn") {
                continue;
            }
            if let Some(name) = arr
                .get(3)
                .and_then(serde_json::Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return Some(name.to_string());
            }
        }
    }
    None
}

/// A dated event (`expiration`, `registration`, …) from an RDAP domain object.
fn rdap_event_date(body: &serde_json::Value, action: &str) -> Option<String> {
    let events = body.get("events")?.as_array()?;
    events.iter().find_map(|e| {
        let matches = e.get("eventAction").and_then(serde_json::Value::as_str) == Some(action);
        matches
            .then(|| {
                e.get("eventDate")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_string()
            })
            .filter(|s| !s.is_empty())
    })
}

/// EPP-style status codes that stop a domain from resolving. RDAP serves
/// them spaced or hyphenated ("client hold" / "clientHold"); normalized to
/// one shape for the check.
fn rdap_has_hold(body: &serde_json::Value) -> bool {
    let Some(statuses) = body.get("status").and_then(serde_json::Value::as_array) else {
        return false;
    };
    statuses.iter().any(|s| {
        s.as_str().is_some_and(|s| {
            let norm: String = s
                .chars()
                .filter(|c| !c.is_whitespace() && *c != '-')
                .collect::<String>()
                .to_ascii_lowercase();
            norm == "clienthold" || norm == "serverhold"
        })
    })
}

// ===========================================================================
// RData rendering (probe results → zonemail's stored value form)
// ===========================================================================

/// Render resolved RData into zonemail's stored-value convention — the exact
/// form [`parse_rdata`] re-parses when the zone is served: bare IPs, MX as
/// `"<pref> <exchange>"`, names without the root dot, TXT character-strings
/// concatenated (RFC 7208/6376 semantics), CAA via its Display (which
/// round-trips through `parse_rdata`). `None` for types zonemail does not
/// render — the probe records them as `not_read`.
fn render_rdata(rd: &RData) -> Option<String> {
    match rd {
        RData::A(a) => Some(a.0.to_string()),
        RData::AAAA(a) => Some(a.0.to_string()),
        RData::MX(mx) => Some(format!("{} {}", mx.preference(), trim_root(mx.exchange()))),
        RData::TXT(txt) => {
            let mut s = String::new();
            for b in txt.txt_data() {
                s.push_str(&String::from_utf8_lossy(b));
            }
            Some(s)
        }
        RData::CNAME(c) => Some(trim_root_name(&c.0.to_string())),
        RData::NS(ns) => Some(trim_root_name(&ns.0.to_string())),
        RData::PTR(p) => Some(trim_root_name(&p.0.to_string())),
        RData::SRV(srv) => Some(format!(
            "{} {} {} {}",
            srv.priority(),
            srv.weight(),
            srv.port(),
            trim_root_name(&srv.target().to_string())
        )),
        RData::CAA(caa) => Some(caa.to_string()),
        _ => None,
    }
}

/// Strip the root dot from a rendered absolute name: `mail.example.com.` →
/// `mail.example.com` (zonemail's stored convention).
fn trim_root_name(s: &str) -> String {
    s.trim_end_matches('.').to_string()
}

fn trim_root(name: &Name) -> String {
    trim_root_name(&name.to_string())
}

// ===========================================================================
// Orchestration
// ===========================================================================

/// The coverage contract, attached to every report: probing cannot see names
/// it does not know, so the response always says so.
const COVERAGE_NOTE: &str = "Records at names that were not provided or probed are NOT included — verify against the old host, or import a zone file for a complete migration.";

/// Run one migration: check → collect → apply → verify-report.
///
/// The domain must already be provisioned (the handler enforces the gate and
/// `ensure_zone`s the apex). External I/O goes through `source`; record
/// application reuses [`apply_internal`] (idempotent, conflict-safe, never
/// deletes). Errors are hard failures (database); everything else degrades to
/// `warnings` / `coverage.not_read` / a `not_ready` status.
pub async fn run_migration(
    db: &mut toasty::Db,
    domain: &str,
    req: &MigrateRequest,
    cfg: &MigrationConfig,
    source: &dyn MigrationSource,
) -> Result<MigrateReport, Box<dyn std::error::Error + Send + Sync>> {
    let mut warnings: Vec<String> = Vec::new();

    // 1. RDAP registration info — best-effort enrichment, never fatal.
    let rdap = source.registrar(domain).await;
    if !rdap.reachable {
        warnings.push(
            "RDAP lookup unavailable — registrar name, expiry and DNSSEC status could not be verified; continuing on the records alone".to_string(),
        );
    }

    // 2. Current nameservers (live NS lookup) — where the zone lives today.
    let (current_ns, ns_err) = source.nameservers(domain).await;
    if let Some(e) = ns_err {
        warnings.push(format!("current-nameserver lookup failed: {e}"));
    }

    // 3. Nameservers to set at the registrar + glue detection.
    let (nameservers_to_set, derived) = if cfg.public_nameservers.is_empty() {
        (vec![format!("ns1.{domain}"), format!("ns2.{domain}")], true)
    } else {
        (cfg.public_nameservers.clone(), false)
    };
    if derived {
        warnings.push(
            "[migration] public_nameservers is not set — derived in-bailiwick ns1/ns2 placeholders for this domain; configure real (ideally out-of-bailiwick) nameservers so the cutover needs no glue records".to_string(),
        );
    }
    let glue_required = nameservers_to_set.iter().any(|ns| {
        let n = normalize_dns_name(ns);
        n == domain || n.ends_with(&format!(".{domain}"))
    });
    if glue_required {
        warnings.push(
            "nameservers_to_set are in-bailiwick for this domain — the registrar will also require glue (A/AAAA) addresses for them".to_string(),
        );
    }

    // A DNSSEC-signed current zone: DS handling is a post-cutover manual step.
    if rdap.signed == Some(true) {
        warnings.push(
            "the current zone is DNSSEC-signed — after cutover, re-sign with zonemail's [dnssec] and update or remove the DS record at the registrar".to_string(),
        );
    }

    let registrar = Some(RegistrarInfo {
        name: rdap.registrar.clone(),
        source: if rdap.reachable {
            "rdap"
        } else {
            "unavailable"
        },
    });
    let checks = MigrationChecks {
        registered: if rdap.reachable {
            Some(!rdap.not_found)
        } else {
            None
        },
        expires: rdap.expires.clone(),
        dnssec_signed: rdap.signed,
        current_nameservers: current_ns.clone(),
    };

    // 4. Hard blockers → not_ready; nothing is applied.
    let blocker = if rdap.not_found {
        Some("domain is not registered (RDAP 404) — nothing to migrate")
    } else if rdap.hold {
        Some(
            "domain carries a registry/registrar hold (clientHold/serverHold) — it will not resolve until the hold is lifted; fix that before migrating",
        )
    } else {
        None
    };
    if let Some(reason) = blocker {
        warnings.push(reason.to_string());
        return Ok(MigrateReport {
            domain: domain.to_string(),
            status: "not_ready",
            applied: false,
            dry_run: req.dry_run,
            checks,
            registrar,
            records: Vec::new(),
            coverage: MigrationCoverage {
                probed_names: 0,
                copied: 0,
                unchanged: 0,
                conflicts: 0,
                skipped: 0,
                not_read: Vec::new(),
                verified: true,
                note: COVERAGE_NOTE.to_string(),
            },
            cutover: build_cutover(
                domain,
                &nameservers_to_set,
                glue_required,
                rdap.registrar.as_deref(),
                false,
            ),
            warnings,
        });
    }

    // 5. Already delegated to exactly these nameservers?
    let target_set: std::collections::HashSet<String> = nameservers_to_set
        .iter()
        .map(|s| normalize_dns_name(s))
        .collect();
    let current_set: std::collections::HashSet<String> =
        current_ns.iter().map(|s| normalize_dns_name(s)).collect();
    let already_migrated =
        !target_set.is_empty() && !current_set.is_empty() && current_set == target_set;

    // 6. Collect records — precedence: zone_file, then explicit records, then
    //    probing (only when no explicit input was given).
    let mut bundle: Vec<BundleRecord> = Vec::new();
    let mut skipped: Vec<RecordOutcome> = Vec::new();
    let mut not_read: Vec<String> = Vec::new();
    let mut probed_names = 0usize;
    let explicit = req.zone_file.is_some() || !req.records.is_empty();

    if let Some(zf) = &req.zone_file {
        let parsed = parse_zone_file(zf, domain);
        bundle.extend(parsed.records);
        skipped.extend(parsed.skipped);
        warnings.extend(parsed.warnings);
    }
    for ri in &req.records {
        ingest_record_input(ri, domain, &mut bundle, &mut skipped, &mut warnings);
    }
    if !explicit {
        let names = build_probe_names(domain, &req.probe_names);
        let types = build_probe_types(&req.probe_types);
        probed_names = names.len();
        probe_into(
            source,
            &names,
            &types,
            &mut bundle,
            &mut not_read,
            &mut warnings,
        )
        .await;
    }

    // 7. CNAME exclusivity + dedup, then apply (conflict-safe, never deletes).
    filter_cname_exclusive(&mut bundle, &mut warnings);
    dedup_bundle(&mut bundle);

    if bundle.is_empty() {
        warnings.push(
            "no records were collected — provide a zone_file or explicit records, or check probe_names; the current zone may hold records at names that were not probed".to_string(),
        );
    }

    let (mut outcomes, apply_warnings) =
        apply_internal(db, domain, &bundle, req.force, req.dry_run).await?;
    warnings.extend(apply_warnings);
    if already_migrated && req.force && !req.dry_run {
        // Only warn when something was actually replaced — a force run with
        // nothing differing changed no live record.
        if outcomes.iter().any(|o| o.status == "forced") {
            warnings.push(
                "force replaced records on a domain already delegated to zonemail — this overwrites what live receivers validate against".to_string(),
            );
        }
    }

    // 8. Coverage + status.
    let copied = outcomes
        .iter()
        .filter(|o| o.status == "created" || o.status == "forced")
        .count();
    let unchanged = outcomes.iter().filter(|o| o.status == "unchanged").count();
    let conflicts = outcomes.iter().filter(|o| o.status == "conflict").count();
    let errors = outcomes.iter().filter(|o| o.status == "error").count();
    let skipped_count = skipped.len();
    outcomes.extend(skipped);

    let coverage = MigrationCoverage {
        probed_names,
        copied,
        unchanged,
        conflicts,
        skipped: skipped_count,
        not_read,
        verified: conflicts == 0 && errors == 0,
        note: COVERAGE_NOTE.to_string(),
    };
    let status = if already_migrated {
        "already_migrated"
    } else {
        "records_copied"
    };

    info!(
        domain,
        status,
        copied,
        unchanged,
        conflicts,
        skipped = skipped_count,
        dry_run = req.dry_run,
        "dns migration"
    );

    Ok(MigrateReport {
        domain: domain.to_string(),
        status,
        applied: !req.dry_run,
        dry_run: req.dry_run,
        checks,
        registrar,
        records: outcomes,
        coverage,
        cutover: build_cutover(
            domain,
            &nameservers_to_set,
            glue_required,
            rdap.registrar.as_deref(),
            already_migrated,
        ),
        warnings,
    })
}

/// The manual step, always present: where to go and what to set.
fn build_cutover(
    domain: &str,
    ns_to_set: &[String],
    glue_required: bool,
    registrar_name: Option<&str>,
    already_migrated: bool,
) -> CutoverInfo {
    let where_ = registrar_name.unwrap_or("the registrar where you purchased this domain");
    let mut instructions = Vec::new();
    if already_migrated {
        instructions.push(format!(
            "Delegation for {domain} already points at these nameservers — nothing to change at the registrar."
        ));
        instructions.push(
            "Re-running migrate on a delegated domain applies records additively; `force` would overwrite live records — use it with care.".to_string(),
        );
    } else {
        instructions.push(
            "Confirm the copied records in zonemail before cutting over: coverage.conflicts must be 0, and coverage.not_read reviewed against the old host.".to_string(),
        );
        instructions.push(format!(
            "At {where_}, replace the domain's nameservers with: {}.",
            ns_to_set.join(", ")
        ));
        if glue_required {
            instructions.push(
                "These nameservers are in-bailiwick for this domain — also supply their glue (A/AAAA) addresses at the registrar.".to_string(),
            );
        }
        instructions.push(
            "Keep the current host serving until the change propagates (NS TTL in the parent zone, typically up to 48h).".to_string(),
        );
        instructions.push(
            "After propagation, decommission the old provider's zone — and remove any DS record at the registrar if the zone was DNSSEC-signed.".to_string(),
        );
    }
    CutoverInfo {
        automatic: false,
        reason: "NS delegation is a registrar operation; zonemail does not automate it".to_string(),
        nameservers_to_set: ns_to_set.to_vec(),
        glue_required,
        instructions,
    }
}

// ===========================================================================
// Record ingestion (explicit records + the shared tail of every path)
// ===========================================================================

/// Ingest one explicit `records[]` entry: parse the type token, then hand off
/// to the shared [`finalize_record`].
fn ingest_record_input(
    ri: &RecordInput,
    domain: &str,
    bundle: &mut Vec<BundleRecord>,
    skipped: &mut Vec<RecordOutcome>,
    warnings: &mut Vec<String>,
) {
    let Some(rtype) = parse_record_type_token(&ri.record_type) else {
        warnings.push(format!(
            "record {}: unknown record type '{}'; skipped",
            ri.name, ri.record_type
        ));
        return;
    };
    let value = ri.value.trim();
    if value.is_empty() {
        warnings.push(format!("record {}: empty value; skipped", ri.name));
        return;
    }
    finalize_record(
        &ri.name, rtype, value, ri.ttl, domain, bundle, skipped, warnings,
    );
}

/// The shared tail of every collection path: normalize the owner, enforce the
/// in-zone and skippable-type rules, validate the value round-trips through
/// the serve path ([`parse_rdata`]), and push into the apply bundle.
///
/// The argument count is collector-style fan-out: three output sinks
/// (bundle / skipped / warnings) threaded through every ingest path.
#[allow(clippy::too_many_arguments)]
fn finalize_record(
    name_raw: &str,
    rtype: RecordType,
    value: &str,
    ttl: Option<u32>,
    domain: &str,
    bundle: &mut Vec<BundleRecord>,
    skipped: &mut Vec<RecordOutcome>,
    warnings: &mut Vec<String>,
) {
    let name = normalize_dns_name(name_raw);
    if name.is_empty() {
        warnings.push(format!("{rtype:?} record: empty owner name; skipped"));
        return;
    }
    if name != domain && !name.ends_with(&format!(".{domain}")) {
        skipped.push(skipped_outcome(
            &name,
            rtype,
            value,
            "owner name is outside the migrating zone",
        ));
        return;
    }
    if let Some(reason) = skippable_reason(rtype, &name, domain) {
        skipped.push(skipped_outcome(&name, rtype, value, reason));
        return;
    }
    if parse_rdata(rtype.into(), value).is_none() {
        warnings.push(format!(
            "{rtype:?} record at {name}: value '{value}' is not valid for this type; skipped"
        ));
        return;
    }
    bundle.push(BundleRecord {
        name,
        record_type: rtype,
        value: value.to_string(),
        ttl: ttl.unwrap_or(DEFAULT_TTL),
    });
}

/// Why a record is refused, or `None` when it is copyable. SOA is zonemail's
/// own; apex NS *is* the delegation (subdomain NS delegations are ordinary
/// data and do copy); DNSSEC material belongs to the old zone's keys.
fn skippable_reason(rt: RecordType, name: &str, domain: &str) -> Option<&'static str> {
    match rt {
        RecordType::SOA => Some("SOA is generated by zonemail from the Zone row"),
        RecordType::NS if name == domain => {
            Some("apex NS records are the delegation — they change at cutover, not by copying")
        }
        RecordType::DS
        | RecordType::DNSKEY
        | RecordType::RRSIG
        | RecordType::NSEC
        | RecordType::NSEC3
        | RecordType::NSEC3PARAM
        | RecordType::CDNSKEY
        | RecordType::CDS
        | RecordType::KEY
        | RecordType::SIG => Some(
            "DNSSEC material is specific to the old zone — re-sign with [dnssec] after cutover",
        ),
        _ => None,
    }
}

fn skipped_outcome(name: &str, rtype: RecordType, value: &str, reason: &str) -> RecordOutcome {
    RecordOutcome {
        record: BundleRecord {
            name: name.to_string(),
            record_type: rtype,
            value: value.to_string(),
            ttl: DEFAULT_TTL,
        },
        status: "skipped",
        existing: Vec::new(),
        error: Some(reason.to_string()),
    }
}

/// A record-type mnemonic (`"MX"`, `"txt"`, …) → [`RecordType`], matched the
/// same way the `/records` API matches its wire form.
fn parse_record_type_token(t: &str) -> Option<RecordType> {
    let upper = t.trim().to_ascii_uppercase();
    serde_json::from_str::<RecordType>(&format!("\"{upper}\"")).ok()
}

// ===========================================================================
// Probing (the discovery path)
// ===========================================================================

/// Default probe names: the mail-relevant common ground inside the zone, plus
/// whatever the request adds. DKIM selectors are deliberately absent —
/// zonemail manages its own DKIM keys via `[dkim]`, and copying the old key
/// would only manufacture a conflict.
fn build_probe_names(domain: &str, extra: &[String]) -> Vec<String> {
    let mut names = vec![
        domain.to_string(),
        format!("www.{domain}"),
        format!("mail.{domain}"),
        format!("_dmarc.{domain}"),
    ];
    for e in extra {
        let n = normalize_dns_name(e);
        if n.is_empty() {
            continue;
        }
        // Bare labels expand under the domain; FQDNs are kept only when they
        // are within it (anything else is expanded, which lands in-zone).
        let fqdn = if n == domain || n.ends_with(&format!(".{domain}")) {
            n
        } else {
            format!("{n}.{domain}")
        };
        names.push(fqdn);
    }
    let mut seen = std::collections::HashSet::new();
    names.retain(|n| seen.insert(n.clone()));
    names
}

/// The probe type set: the request's `probe_types` when given, else the
/// mail-relevant default. Unparseable tokens are dropped.
fn build_probe_types(overrides: &[String]) -> Vec<RecordType> {
    if overrides.is_empty() {
        return DEFAULT_PROBE_TYPES.to_vec();
    }
    overrides
        .iter()
        .filter_map(|t| parse_record_type_token(t))
        .collect()
}

/// Probe every (name, type) pair through the source seam. Failed lookups land
/// in `not_read`; unrenderable values land in `warnings`. Probed names are
/// in-zone by construction ([`build_probe_names`]), so no per-record zone
/// check is repeated here — values still round-trip through `parse_rdata`.
async fn probe_into(
    source: &dyn MigrationSource,
    names: &[String],
    types: &[RecordType],
    bundle: &mut Vec<BundleRecord>,
    not_read: &mut Vec<String>,
    warnings: &mut Vec<String>,
) {
    for name in names {
        for &rtype in types {
            match source.probe(name, rtype).await {
                Ok(values) => {
                    for v in values {
                        if parse_rdata(rtype.into(), &v).is_some() {
                            bundle.push(BundleRecord {
                                name: name.clone(),
                                record_type: rtype,
                                value: v,
                                ttl: DEFAULT_TTL,
                            });
                        } else {
                            warnings.push(format!(
                                "probe {name} {rtype:?}: value '{v}' could not be rendered; skipped"
                            ));
                        }
                    }
                }
                Err(e) => not_read.push(format!("{name} ({rtype:?}): {e}")),
            }
        }
    }
}

/// A CNAME cannot coexist with other data at the same owner. The resolver
/// follows CNAMEs when probing A/AAAA/etc., so a probed CNAME name can carry
/// the target's records — drop them and keep the CNAME.
fn filter_cname_exclusive(bundle: &mut Vec<BundleRecord>, warnings: &mut Vec<String>) {
    let cname_owners: std::collections::HashSet<String> = bundle
        .iter()
        .filter(|r| r.record_type == RecordType::CNAME)
        .map(|r| r.name.clone())
        .collect();
    if cname_owners.is_empty() {
        return;
    }
    let before = bundle.len();
    bundle.retain(|r| !(cname_owners.contains(&r.name) && r.record_type != RecordType::CNAME));
    let dropped = before - bundle.len();
    if dropped > 0 {
        warnings.push(format!(
            "{dropped} record(s) dropped at CNAME owner(s) — a CNAME cannot coexist with other data at the same name"
        ));
    }
}

/// Dedup by (owner, type, value): the same record from two sources must not
/// reach `apply_internal` twice — the `Record` table is unique on that
/// triple, and a duplicate INSERT would fail the whole apply.
fn dedup_bundle(bundle: &mut Vec<BundleRecord>) {
    let mut seen = std::collections::HashSet::new();
    bundle.retain(|r| {
        seen.insert((
            r.name.clone(),
            format!("{:?}", r.record_type),
            r.value.clone(),
        ))
    });
}

// ===========================================================================
// Zone file parsing (BIND subset)
// ===========================================================================

/// The result of parsing one zone-file export.
struct ZoneFileResult {
    records: Vec<BundleRecord>,
    skipped: Vec<RecordOutcome>,
    warnings: Vec<String>,
}

/// Parse a BIND-format zone export for `domain`.
///
/// Supported subset: `$ORIGIN`/`$TTL` directives, `;` comments, parenthesized
/// continuations, the `IN` class, optional per-record TTLs (with s/m/h/d/w
/// unit suffixes), `@`/relative/absolute owner names, nameless lines
/// inheriting the previous owner (BIND semantics), and quoted TXT
/// character-strings (concatenated per RFC 7208). `$INCLUDE` is not supported
/// (warned). A line that cannot be understood is warned about, never fatal —
/// skippable types (SOA, apex NS, DNSSEC) and out-of-zone owners become
/// `skipped` outcomes via [`finalize_record`].
fn parse_zone_file(content: &str, domain: &str) -> ZoneFileResult {
    let mut records = Vec::new();
    let mut skipped = Vec::new();
    let mut warnings = Vec::new();
    let mut origin = format!("{domain}.");
    let mut zone_ttl = DEFAULT_TTL;
    let mut last_owner: Option<String> = None;

    for logical in split_logical_lines(content) {
        let line = logical.trim();
        if line.is_empty() {
            continue;
        }

        // Directives.
        if line.starts_with('$') {
            let mut it = line.split_whitespace();
            let directive = it.next().unwrap_or("").to_ascii_uppercase();
            match directive.as_str() {
                "$ORIGIN" => {
                    if let Some(o) = it.next() {
                        origin = normalize_origin(o);
                    }
                }
                "$TTL" => {
                    if let Some(t) = it.next().and_then(parse_ttl_token) {
                        zone_ttl = t;
                    }
                }
                "$INCLUDE" => warnings.push(format!(
                    "$INCLUDE is not supported by the zone importer; skipped: {line}"
                )),
                other => warnings.push(format!("unknown zone directive '{other}'; line skipped")),
            }
            continue;
        }

        let tokens = tokenize(line);
        if tokens.is_empty() {
            continue;
        }

        // [name] [ttl] [class] type rdata…
        let mut name_tok: Option<String> = None;
        let mut ttl: Option<u32> = None;
        let mut rtype: Option<RecordType> = None;
        let mut rdata: Vec<String> = Vec::new();
        for tok in &tokens {
            if rtype.is_some() {
                rdata.push(tok.clone());
                continue;
            }
            if looks_like_ttl(tok) {
                ttl = parse_ttl_token(tok);
                continue;
            }
            if is_class_token(tok) {
                continue;
            }
            if let Some(rt) = parse_record_type_token(tok) {
                rtype = Some(rt);
                continue;
            }
            if name_tok.is_none() {
                name_tok = Some(tok.clone());
            }
        }
        let Some(rtype) = rtype else {
            warnings.push(format!(
                "could not parse a record type; line skipped: {line}"
            ));
            continue;
        };
        if rdata.is_empty() {
            warnings.push(format!(
                "{rtype:?} record has no rdata; line skipped: {line}"
            ));
            continue;
        }

        // Owner: a named line sets (and updates) the last owner; a nameless
        // line inherits it, falling back to $ORIGIN.
        let owner = match &name_tok {
            Some(n) => {
                let o = resolve_name(n, &origin);
                last_owner = Some(o.clone());
                o
            }
            None => last_owner.clone().unwrap_or_else(|| origin.clone()),
        };

        let value = build_rdata_value(rtype, &rdata);
        if rtype == RecordType::TXT && rdata.len() > 1 {
            warnings.push(format!(
                "TXT at {} had {} character-strings; concatenated per RFC 7208 — verify the value",
                owner.trim_end_matches('.'),
                rdata.len()
            ));
        }
        finalize_record(
            &owner,
            rtype,
            &value,
            ttl.or(Some(zone_ttl)),
            domain,
            &mut records,
            &mut skipped,
            &mut warnings,
        );
    }

    ZoneFileResult {
        records,
        skipped,
        warnings,
    }
}

/// Split raw zone-file text into logical lines: comments stripped (quote-
/// aware — a `;` inside a TXT character-string is data, not a comment),
/// parenthesized continuations joined, runs of whitespace outside quoted
/// strings collapsed (tokenization is whitespace-insensitive, and the join
/// must not inherit the continuation lines' indentation), newlines as record
/// separators.
fn split_logical_lines(content: &str) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    let mut current = String::new();
    let mut in_parens = false;
    let mut in_string = false;
    let mut in_comment = false;
    let mut escaped = false;
    // Push a non-string character, collapsing whitespace runs to one space
    // (and dropping leading indentation). Quoted content never passes here.
    fn push_sep(current: &mut String, ch: char) {
        if ch.is_whitespace() {
            if !current.is_empty() && !current.ends_with(char::is_whitespace) {
                current.push(' ');
            }
        } else {
            current.push(ch);
        }
    }
    for ch in content.chars() {
        if in_comment {
            if ch == '\n' {
                // The newline that ends a comment also ends the line — the
                // comment branch consumes it, so terminate here too.
                in_comment = false;
                if in_parens {
                    push_sep(&mut current, ' ');
                } else {
                    lines.push(std::mem::take(&mut current));
                }
            }
            continue;
        }
        if in_string {
            current.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        match ch {
            '"' => {
                in_string = true;
                current.push(ch);
            }
            ';' => in_comment = true,
            '(' => {
                in_parens = true;
                push_sep(&mut current, ' ');
            }
            ')' => {
                if in_parens {
                    in_parens = false;
                }
                push_sep(&mut current, ' ');
            }
            '\n' => {
                if in_parens {
                    push_sep(&mut current, ' ');
                } else {
                    lines.push(std::mem::take(&mut current));
                }
            }
            _ => push_sep(&mut current, ch),
        }
    }
    if !current.trim().is_empty() {
        lines.push(current);
    }
    lines
}

/// Tokenize one logical line on whitespace, keeping quoted character-strings
/// (quotes included) as single tokens.
fn tokenize(line: &str) -> Vec<String> {
    let mut tokens: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut in_string = false;
    let mut escaped = false;
    let mut in_token = false;
    for ch in line.chars() {
        if in_string {
            cur.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        if ch == '"' {
            in_string = true;
            in_token = true;
            cur.push(ch);
            continue;
        }
        if ch.is_whitespace() {
            if in_token {
                tokens.push(std::mem::take(&mut cur));
                in_token = false;
            }
            continue;
        }
        cur.push(ch);
        in_token = true;
    }
    if in_token {
        tokens.push(cur);
    }
    tokens
}

/// Resolve an owner token against `$ORIGIN`: `@` is the origin, a trailing
/// dot makes it absolute, anything else is relative.
fn resolve_name(token: &str, origin: &str) -> String {
    let origin_trim = origin.trim_end_matches('.');
    if token == "@" {
        return origin_trim.to_string();
    }
    if token.ends_with('.') {
        token.trim_end_matches('.').to_string()
    } else {
        format!("{token}.{origin_trim}")
    }
}

fn normalize_origin(o: &str) -> String {
    let o = o.trim();
    if o.ends_with('.') {
        o.to_string()
    } else {
        format!("{o}.")
    }
}

/// TXT: concatenate the quoted character-strings (quotes stripped) — RFC
/// 7208/6376 semantics, correct for well-formed exports that keep word
/// boundaries inside a string. Other types: join rdata tokens with single
/// spaces and trim a trailing root dot (name rdata ends in a name; the trim
/// is harmless for IPs and CAA).
fn build_rdata_value(rtype: RecordType, rdata: &[String]) -> String {
    if rtype == RecordType::TXT {
        rdata.iter().map(|t| strip_quotes(t)).collect()
    } else {
        rdata.join(" ").trim_end_matches('.').to_string()
    }
}

fn strip_quotes(t: &str) -> String {
    let t = t.trim();
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        t[1..t.len() - 1].to_string()
    } else {
        t.to_string()
    }
}

/// A TTL token: plain seconds, optionally with an s/m/h/d/w unit suffix.
fn looks_like_ttl(t: &str) -> bool {
    let lower = t.to_ascii_lowercase();
    let digits = lower.trim_end_matches(['s', 'm', 'h', 'd', 'w']);
    !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit())
}

fn parse_ttl_token(t: &str) -> Option<u32> {
    let lower = t.to_ascii_lowercase();
    let (num, mult): (&str, u32) = match lower.strip_suffix(['s', 'm', 'h', 'd', 'w']) {
        Some(n) => (
            n,
            match lower.chars().last().unwrap_or('s') {
                's' => 1,
                'm' => 60,
                'h' => 3600,
                'd' => 86_400,
                _ => 604_800, // 'w'
            },
        ),
        None => (lower.as_str(), 1),
    };
    num.parse::<u32>().ok().map(|n| n.saturating_mul(mult))
}

fn is_class_token(t: &str) -> bool {
    matches!(t.to_ascii_uppercase().as_str(), "IN" | "CH" | "HS" | "ANY")
}

// ===========================================================================
// Tests
// ===========================================================================
#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{Domain, Record, Zone};
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::str::FromStr;

    /// Deterministic stand-in for the live source: no network, no sockets.
    struct FakeSource {
        rdap: RdapInfo,
        ns: Vec<String>,
        ns_err: Option<String>,
        probes: std::collections::HashMap<(String, String), Result<Vec<String>, String>>,
    }

    impl FakeSource {
        fn empty() -> Self {
            Self {
                rdap: RdapInfo {
                    reachable: true,
                    not_found: false,
                    registrar: Some("Example Registrar, Inc.".to_string()),
                    expires: Some("2027-03-14T04:00:00Z".to_string()),
                    signed: Some(false),
                    hold: false,
                },
                ns: vec![
                    "ns1.old-host.com".to_string(),
                    "ns2.old-host.com".to_string(),
                ],
                ns_err: None,
                probes: std::collections::HashMap::new(),
            }
        }
        fn with_probe(
            mut self,
            name: &str,
            rtype: RecordType,
            values: Result<Vec<String>, String>,
        ) -> Self {
            self.probes
                .insert((name.to_string(), format!("{rtype:?}")), values);
            self
        }
    }

    #[async_trait]
    impl MigrationSource for FakeSource {
        async fn registrar(&self, _domain: &str) -> RdapInfo {
            self.rdap.clone()
        }
        async fn nameservers(&self, _domain: &str) -> (Vec<String>, Option<String>) {
            (self.ns.clone(), self.ns_err.clone())
        }
        async fn probe(&self, name: &str, rtype: RecordType) -> Result<Vec<String>, String> {
            self.probes
                .get(&(name.to_string(), format!("{rtype:?}")))
                .cloned()
                .unwrap_or(Ok(Vec::new()))
        }
    }

    /// An in-memory DB with the domain (+ zone) provisioned, mirroring what
    /// seeding/`POST /domains` create.
    async fn seeded_db(domain: &str) -> toasty::Db {
        let mut db = crate::app::AppState::connect_in_memory().await.unwrap().db;
        let id = normalize_dns_name(domain);
        toasty::create!(Domain { id: id.clone() })
            .exec(&mut db)
            .await
            .unwrap();
        let zone = Zone::defaults_for(&id);
        toasty::create!(Zone {
            id: zone.id,
            mname: zone.mname,
            rname: zone.rname,
            serial: zone.serial,
            refresh: zone.refresh,
            retry: zone.retry,
            expire: zone.expire,
            minimum: zone.minimum,
            ttl: zone.ttl,
        })
        .exec(&mut db)
        .await
        .unwrap();
        db
    }

    async fn record_rows(db: &mut toasty::Db, domain: &str) -> Vec<Record> {
        let d = domain.to_string();
        toasty::query!(Record filter .domain_id == #d)
            .exec(db)
            .await
            .unwrap()
    }

    const ZONE_FILE: &str = "\
$ORIGIN example.com.
$TTL 3600
; a comment line
@                     IN      SOA   ns1.example.com. hostmaster.example.com. (
                                2024010101 ; serial
                                3600 600 604800 300 )
@                     IN      NS    ns1.old-host.com.
@                     IN      NS    ns2.old-host.com.
@                     IN      MX    10 mail.example.com.
@                     IN      TXT   \"v=spf1 mx ~all\"
_dmarc                IN      TXT   \"v=DMARC1; p=none\"
mail                  300     IN      A     192.0.2.1
mail                  IN      AAAA  2001:db8::1
www                   IN      CNAME www.example.com.cdn.net.
; multi-line record with parens
_long                 IN      TXT   (
                                \"v=long; \"
                                \"part-one\" )
shop                  IN      A     192.0.2.99
other-zone.com.       IN      A     198.51.100.1
";

    #[tokio::test]
    async fn zone_file_migrates_records_and_skips_delegation_and_dnssec() {
        let mut db = seeded_db("example.com").await;
        let cfg = MigrationConfig::default();
        let req = MigrateRequest {
            zone_file: Some(ZONE_FILE.to_string()),
            ..Default::default()
        };
        let report = run_migration(&mut db, "example.com", &req, &cfg, &FakeSource::empty())
            .await
            .unwrap();

        assert_eq!(report.status, "records_copied");
        assert!(report.applied);
        // Applied: MX + apex TXT + _dmarc TXT + mail A + mail AAAA + www CNAME
        // + _long TXT + shop A = 8 created.
        assert_eq!(report.coverage.copied, 8, "{:?}", report.records);
        // Skipped: SOA + 2 apex NS + out-of-zone other-zone.com = 4.
        assert_eq!(report.coverage.skipped, 4);
        assert_eq!(report.coverage.conflicts, 0);
        assert!(report.coverage.verified);

        let rows = record_rows(&mut db, "example.com").await;
        assert_eq!(rows.len(), 8);
        let mx = rows
            .iter()
            .find(|r| r.record_type == RecordType::MX)
            .expect("MX row");
        // Trailing root dot trimmed to zonemail's stored convention.
        assert_eq!(mx.value, "10 mail.example.com");
        let spf = rows
            .iter()
            .find(|r| r.record_type == RecordType::TXT && r.name == "example.com")
            .expect("SPF row");
        assert_eq!(spf.value, "v=spf1 mx ~all");
        let dmarc = rows
            .iter()
            .find(|r| r.name == "_dmarc.example.com")
            .expect("DMARC row");
        // The `;` inside the quoted character-string is data, not a comment.
        assert_eq!(dmarc.value, "v=DMARC1; p=none");
        let long = rows
            .iter()
            .find(|r| r.name == "_long.example.com")
            .expect("multi-string TXT row");
        assert_eq!(long.value, "v=long; part-one");
        let mail_a = rows
            .iter()
            .find(|r| r.name == "mail.example.com" && r.record_type == RecordType::A)
            .expect("mail A row");
        assert_eq!((mail_a.value.as_str(), mail_a.ttl), ("192.0.2.1", 300));

        // Skipped outcomes carry the reason.
        let skipped = report
            .records
            .iter()
            .filter(|o| o.status == "skipped")
            .collect::<Vec<_>>();
        assert_eq!(skipped.len(), 4);
        assert!(
            skipped
                .iter()
                .any(|o| o.record.record_type == RecordType::SOA)
        );
        assert!(
            skipped
                .iter()
                .any(|o| o.record.record_type == RecordType::NS && o.record.name == "example.com")
        );
        assert!(
            skipped
                .iter()
                .any(|o| o.error.as_deref() == Some("owner name is outside the migrating zone"))
        );

        // Cutover: derived in-bailiwick placeholders + the RDAP registrar name.
        assert!(!report.cutover.automatic);
        assert_eq!(
            report.cutover.nameservers_to_set,
            vec!["ns1.example.com", "ns2.example.com"]
        );
        assert!(report.cutover.glue_required);
        assert!(
            report
                .cutover
                .instructions
                .iter()
                .any(|i| i.contains("Example Registrar, Inc."))
        );
        assert_eq!(report.registrar.as_ref().unwrap().source, "rdap");
        assert_eq!(
            report.checks.current_nameservers,
            vec!["ns1.old-host.com", "ns2.old-host.com"]
        );
        // Unconfigured public_nameservers must warn.
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("public_nameservers is not set"))
        );
    }

    #[tokio::test]
    async fn zone_file_dry_run_writes_nothing() {
        let mut db = seeded_db("example.com").await;
        let req = MigrateRequest {
            zone_file: Some(ZONE_FILE.to_string()),
            dry_run: true,
            ..Default::default()
        };
        let report = run_migration(
            &mut db,
            "example.com",
            &req,
            &MigrationConfig::default(),
            &FakeSource::empty(),
        )
        .await
        .unwrap();
        assert!(!report.applied);
        assert_eq!(
            report.coverage.copied, 8,
            "would-create outcomes still reported"
        );
        assert!(record_rows(&mut db, "example.com").await.is_empty());
    }

    #[tokio::test]
    async fn conflicts_are_reported_not_overwritten_unless_forced() {
        let mut db = seeded_db("example.com").await;
        // Pre-seed a differing MX, as an in-progress migration or an old
        // mail-records run would leave.
        let d = "example.com".to_string();
        toasty::create!(Record {
            domain_id: d.clone(),
            name: d.clone(),
            zone_id: d.clone(),
            record_type: RecordType::MX,
            value: "10 mail.old-provider.example".to_string(),
            ttl: 3600,
        })
        .exec(&mut db)
        .await
        .unwrap();

        let req = MigrateRequest {
            records: vec![RecordInput {
                name: "example.com".into(),
                record_type: "MX".into(),
                value: "10 mail.example.com".into(),
                ttl: None,
            }],
            ..Default::default()
        };
        let report = run_migration(
            &mut db,
            "example.com",
            &req,
            &MigrationConfig::default(),
            &FakeSource::empty(),
        )
        .await
        .unwrap();
        assert_eq!(report.coverage.conflicts, 1);
        assert!(!report.coverage.verified);
        assert_eq!(
            record_rows(&mut db, "example.com").await[0].value,
            "10 mail.old-provider.example",
            "conflict left the stored record alone"
        );

        // force: replaced in place.
        let req_force = MigrateRequest {
            force: true,
            ..req.clone()
        };
        let report = run_migration(
            &mut db,
            "example.com",
            &req_force,
            &MigrationConfig::default(),
            &FakeSource::empty(),
        )
        .await
        .unwrap();
        assert_eq!(report.coverage.copied, 1);
        assert_eq!(
            record_rows(&mut db, "example.com").await[0].value,
            "10 mail.example.com"
        );
    }

    #[tokio::test]
    async fn unregistered_domain_is_not_ready() {
        let mut db = seeded_db("example.com").await;
        let src = FakeSource {
            rdap: RdapInfo {
                reachable: true,
                not_found: true,
                ..Default::default()
            },
            ..FakeSource::empty()
        };
        let req = MigrateRequest {
            zone_file: Some(ZONE_FILE.to_string()),
            ..Default::default()
        };
        let report = run_migration(
            &mut db,
            "example.com",
            &req,
            &MigrationConfig::default(),
            &src,
        )
        .await
        .unwrap();
        assert_eq!(report.status, "not_ready");
        assert_eq!(report.checks.registered, Some(false));
        assert!(report.records.is_empty());
        assert!(record_rows(&mut db, "example.com").await.is_empty());
    }

    #[tokio::test]
    async fn held_domain_is_not_ready() {
        let mut db = seeded_db("example.com").await;
        let src = FakeSource {
            rdap: RdapInfo {
                reachable: true,
                hold: true,
                ..Default::default()
            },
            ..FakeSource::empty()
        };
        let report = run_migration(
            &mut db,
            "example.com",
            &MigrateRequest::default(),
            &MigrationConfig::default(),
            &src,
        )
        .await
        .unwrap();
        assert_eq!(report.status, "not_ready");
    }

    #[tokio::test]
    async fn already_migrated_when_ns_match_the_target_set() {
        let mut db = seeded_db("example.com").await;
        let cfg = MigrationConfig {
            public_nameservers: vec!["ns1.zonemail.example".into(), "ns2.zonemail.example".into()],
        };
        let src = FakeSource {
            ns: vec!["ns1.zonemail.example".into(), "ns2.zonemail.example".into()],
            ..FakeSource::empty()
        };
        let req = MigrateRequest {
            records: vec![RecordInput {
                name: "example.com".into(),
                record_type: "TXT".into(),
                value: "v=spf1 -all".into(),
                ttl: None,
            }],
            ..Default::default()
        };
        let report = run_migration(&mut db, "example.com", &req, &cfg, &src)
            .await
            .unwrap();
        assert_eq!(report.status, "already_migrated");
        assert_eq!(report.coverage.copied, 1, "the copy still runs (sync)");
        assert!(!report.cutover.glue_required);
        assert!(
            report
                .cutover
                .instructions
                .iter()
                .any(|i| i.contains("nothing to change at the registrar"))
        );
    }

    #[tokio::test]
    async fn probing_fills_the_zone_when_no_explicit_input() {
        let mut db = seeded_db("example.com").await;
        let src = FakeSource::empty()
            .with_probe(
                "example.com",
                RecordType::MX,
                Ok(vec!["10 mail.example.com".into()]),
            )
            .with_probe(
                "example.com",
                RecordType::TXT,
                Ok(vec!["v=spf1 mx ~all".into()]),
            )
            .with_probe(
                "_dmarc.example.com",
                RecordType::TXT,
                Ok(vec!["v=DMARC1; p=quarantine".into()]),
            )
            .with_probe(
                "mail.example.com",
                RecordType::A,
                Ok(vec!["192.0.2.1".into()]),
            )
            .with_probe("shop.example.com", RecordType::A, Err("SERVFAIL".into()));
        let req = MigrateRequest {
            probe_names: vec!["shop".into()],
            ..Default::default()
        };
        let report = run_migration(
            &mut db,
            "example.com",
            &req,
            &MigrationConfig::default(),
            &src,
        )
        .await
        .unwrap();
        assert_eq!(report.status, "records_copied");
        assert_eq!(report.coverage.copied, 4);
        // apex, www, mail, _dmarc + shop = 5 names probed.
        assert_eq!(report.coverage.probed_names, 5);
        assert_eq!(report.coverage.not_read.len(), 1);
        assert!(report.coverage.not_read[0].contains("shop.example.com"));
        // A failed probe is a coverage gap, not an apply failure: everything
        // that *was* applied still verifies.
        assert!(report.coverage.verified);

        let rows = record_rows(&mut db, "example.com").await;
        assert_eq!(rows.len(), 4);
        assert!(rows.iter().any(|r| r.name == "_dmarc.example.com"));
    }

    #[tokio::test]
    async fn probing_drops_records_followed_through_a_cname() {
        let mut db = seeded_db("example.com").await;
        let src = FakeSource::empty()
            .with_probe(
                "www.example.com",
                RecordType::CNAME,
                Ok(vec!["www.example.com.cdn.net".into()]),
            )
            // The resolver followed the CNAME for A and handed back the
            // target's address — migration must not copy it under `www`.
            .with_probe(
                "www.example.com",
                RecordType::A,
                Ok(vec!["198.51.100.7".into()]),
            );
        let req = MigrateRequest {
            probe_types: vec!["CNAME".into(), "A".into()],
            ..Default::default()
        };
        let report = run_migration(
            &mut db,
            "example.com",
            &req,
            &MigrationConfig::default(),
            &src,
        )
        .await
        .unwrap();
        assert_eq!(report.coverage.copied, 1);
        let rows = record_rows(&mut db, "example.com").await;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].record_type, RecordType::CNAME);
        assert!(report.warnings.iter().any(|w| w.contains("CNAME owner")));
    }

    #[tokio::test]
    async fn rdap_unavailable_degrades_to_warnings() {
        let mut db = seeded_db("example.com").await;
        let src = FakeSource {
            rdap: RdapInfo::default(), // unreachable
            ns: Vec::new(),
            ns_err: Some("NS lookup failed: timed out".into()),
            probes: Default::default(),
        };
        let req = MigrateRequest {
            records: vec![RecordInput {
                name: "example.com".into(),
                record_type: "TXT".into(),
                value: "hello".into(),
                ttl: None,
            }],
            ..Default::default()
        };
        let report = run_migration(
            &mut db,
            "example.com",
            &req,
            &MigrationConfig::default(),
            &src,
        )
        .await
        .unwrap();
        assert_eq!(report.status, "records_copied");
        assert_eq!(report.checks.registered, None);
        assert_eq!(report.registrar.as_ref().unwrap().source, "unavailable");
        assert!(
            report
                .cutover
                .instructions
                .iter()
                .any(|i| i.contains("the registrar where you purchased this domain"))
        );
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("RDAP lookup unavailable"))
        );
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("current-nameserver lookup failed"))
        );
    }

    #[test]
    fn render_rdata_matches_stored_conventions() {
        use hickory_proto::rr::rdata::{A, AAAA, CNAME, MX, SRV, TXT};
        assert_eq!(
            render_rdata(&RData::A(A(Ipv4Addr::new(192, 0, 2, 1)))).as_deref(),
            Some("192.0.2.1")
        );
        assert_eq!(
            render_rdata(&RData::AAAA(AAAA(
                Ipv6Addr::from_str("2001:db8::1").unwrap()
            )))
            .as_deref(),
            Some("2001:db8::1")
        );
        let mx = MX::new(10, Name::from_str("mail.example.com").unwrap());
        assert_eq!(
            render_rdata(&RData::MX(mx)).as_deref(),
            Some("10 mail.example.com")
        );
        let txt = TXT::new(vec!["v=DKIM1; k=rsa; ".into(), "p=abc".into()]);
        assert_eq!(
            render_rdata(&RData::TXT(txt)).as_deref(),
            Some("v=DKIM1; k=rsa; p=abc")
        );
        let cname = CNAME(Name::from_str("cdn.example.net").unwrap());
        assert_eq!(
            render_rdata(&RData::CNAME(cname)).as_deref(),
            Some("cdn.example.net")
        );
        let srv = SRV::new(10, 60, 5060, Name::from_str("sip.example.com").unwrap());
        assert_eq!(
            render_rdata(&RData::SRV(srv)).as_deref(),
            Some("10 60 5060 sip.example.com")
        );
    }

    #[test]
    fn no_records_classification() {
        use hickory_proto::op::Query;
        use hickory_proto::rr::RecordType as HickoryRecordType;

        let q = Query::query(
            Name::from_str("example.com.").unwrap(),
            HickoryRecordType::A,
        );

        let no_data = ResolveError::from(ResolveErrorKind::NoRecordsFound {
            query: Box::new(q),
            soa: None,
            negative_ttl: None,
            response_code: ResponseCode::NoError,
            trusted: true,
        });
        assert!(is_no_records(&no_data), "NODATA is a clean negative");

        let nx = ResolveError::from(ResolveErrorKind::NoRecordsFound {
            query: Box::new(Query::new()),
            soa: None,
            negative_ttl: None,
            response_code: ResponseCode::NXDomain,
            trusted: true,
        });
        assert!(is_no_records(&nx), "NXDOMAIN is a clean negative");

        assert!(
            !is_no_records(&ResolveError::from(ResolveErrorKind::Timeout)),
            "timeouts are read failures"
        );
        assert!(
            !is_no_records(&ResolveError::from(ResolveErrorKind::NoConnections)),
            "no resolvers is a read failure"
        );
    }

    #[test]
    fn rdap_json_extracts_registrar_expiry_and_hold() {
        let body: serde_json::Value = serde_json::from_str(
            r#"{
                "events": [
                    {"eventAction": "registration", "eventDate": "2020-01-01T00:00:00Z"},
                    {"eventAction": "expiration", "eventDate": "2027-03-14T04:00:00Z"}
                ],
                "secureDNS": {"delegationSigned": true},
                "status": ["client hold", "active"],
                "entities": [{
                    "roles": ["registrar"],
                    "vcardArray": ["vcard", [
                        ["version", {}, "text", "4.0"],
                        ["fn", {}, "text", "Example Registrar, Inc."]
                    ]]
                }]
            }"#,
        )
        .unwrap();
        assert_eq!(
            rdap_registrar_name(&body).as_deref(),
            Some("Example Registrar, Inc.")
        );
        assert_eq!(
            rdap_event_date(&body, "expiration").as_deref(),
            Some("2027-03-14T04:00:00Z")
        );
        assert_eq!(
            body.get("secureDNS")
                .and_then(|s| s.get("delegationSigned"))
                .and_then(serde_json::Value::as_bool),
            Some(true)
        );
        assert!(rdap_has_hold(&body));

        let clean: serde_json::Value =
            serde_json::from_str(r#"{"status": ["active"], "entities": []}"#).unwrap();
        assert!(!rdap_has_hold(&clean));
        assert_eq!(rdap_registrar_name(&clean), None);
    }

    #[test]
    fn zone_file_line_splitting_handles_comments_quotes_and_parens() {
        let raw = "a IN TXT \"v=DMARC1; p=none\" ; trailing comment\n\
                   b IN TXT ( \"one\"\n             \"two\" )\n";
        let lines = split_logical_lines(raw);
        assert_eq!(lines.len(), 2);
        // The `;` inside the quoted string survived; the trailing comment did not.
        assert!(lines[0].contains("v=DMARC1; p=none"));
        assert!(!lines[0].contains("trailing comment"));
        // Parens joined into one logical line.
        assert!(lines[1].contains("\"one\" \"two\""));
    }

    #[test]
    fn tokenizer_keeps_quoted_character_strings() {
        let toks = tokenize("@ IN TXT \"v=spf1 mx ~all\" \"second\"");
        assert_eq!(
            toks,
            vec!["@", "IN", "TXT", "\"v=spf1 mx ~all\"", "\"second\""]
        );
    }

    #[test]
    fn ttl_tokens_parse_plain_and_units() {
        assert!(looks_like_ttl("3600"));
        assert!(looks_like_ttl("1h"));
        assert!(looks_like_ttl("30m"));
        assert!(!looks_like_ttl("www"));
        assert!(!looks_like_ttl("mail"));
        assert_eq!(parse_ttl_token("3600"), Some(3600));
        assert_eq!(parse_ttl_token("1h"), Some(3600));
        assert_eq!(parse_ttl_token("30m"), Some(1800));
        assert_eq!(parse_ttl_token("2d"), Some(172_800));
        assert_eq!(parse_ttl_token("1w"), Some(604_800));
        assert_eq!(parse_ttl_token("mail"), None);
    }

    #[test]
    fn skippable_types_and_out_of_zone_are_refused() {
        assert!(skippable_reason(RecordType::SOA, "example.com", "example.com").is_some());
        assert!(skippable_reason(RecordType::NS, "example.com", "example.com").is_some());
        // Subdomain NS delegations are ordinary data.
        assert!(skippable_reason(RecordType::NS, "sub.example.com", "example.com").is_none());
        assert!(skippable_reason(RecordType::DS, "example.com", "example.com").is_some());
        assert!(skippable_reason(RecordType::MX, "example.com", "example.com").is_none());
    }

    #[test]
    fn dedup_and_cname_filter() {
        let mut bundle = vec![
            BundleRecord {
                name: "example.com".into(),
                record_type: RecordType::MX,
                value: "10 mail.example.com".into(),
                ttl: 3600,
            },
            // Same record from a second source.
            BundleRecord {
                name: "example.com".into(),
                record_type: RecordType::MX,
                value: "10 mail.example.com".into(),
                ttl: 3600,
            },
            BundleRecord {
                name: "www.example.com".into(),
                record_type: RecordType::CNAME,
                value: "cdn.example.net".into(),
                ttl: 3600,
            },
            // Followed through the CNAME by the resolver — must be dropped.
            BundleRecord {
                name: "www.example.com".into(),
                record_type: RecordType::A,
                value: "198.51.100.7".into(),
                ttl: 3600,
            },
        ];
        dedup_bundle(&mut bundle);
        assert_eq!(bundle.len(), 3);
        let mut warnings = Vec::new();
        filter_cname_exclusive(&mut bundle, &mut warnings);
        assert_eq!(bundle.len(), 2);
        assert!(!warnings.is_empty());
        assert!(bundle.iter().all(|r| r.record_type != RecordType::A));
    }
}
