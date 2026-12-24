//! Mail-related DNS record bundles — one-call onboarding for a mail domain.
//!
//! [`compute_bundle`] derives the standard record set a domain needs to
//! receive and deliver mail correctly:
//!
//! * `MX` at the apex → `10 mail.<domain>` (the mail host, overridable)
//! * `A`/`AAAA` for the mail host, from `mail_host_ips` (the operator's public
//!   addresses — zonemail never guesses its own IP)
//! * `TXT` SPF at the apex (direct-send template default, or an override —
//!   relay senders need their provider's `include:`/`ip4:` mechanisms)
//! * `TXT` DKIM at `<selector>._domainkey.<domain>` — the public half of the
//!   domain's loaded `[dkim]` key (omitted with a warning when no key exists)
//! * `TXT` DMARC at `_dmarc.<domain>` (monitoring-mode `p=none` default, or
//!   override)
//!
//! Owner names are full FQDNs: record matching is exact-string on the owner
//! and the `/records` API enforces apex-or-subdomain names, so a relative
//! label would never be answered.
//!
//! [`apply_internal`] writes the bundle into zonemail's own zone (the `Record`
//! table the DNS listener serves) with idempotent, conflict-safe semantics
//! mirroring the seeding contract: an identical record is left alone
//! (`unchanged`), a missing one is `created`, a *differing* one is reported as
//! a `conflict` and replaced in place only with an explicit `force` (first
//! differing row; extra rows are flagged for manual cleanup — the bundle never
//! deletes, so legitimate multi-value records survive).
//!
//! The endpoint (`POST /domains/{domain_id}/mail-records`) takes an optional
//! `provider`: omitted ⇒ the bundle is computed and **returned** for manual
//! provisioning (nothing is written — the record set to paste into whatever
//! DNS hosts the zone); `"internal"` ⇒ applied to zonemail's own DNS; any
//! other name ⇒ a registered `[[dns_providers]]` entry (Cloudflare/Contabo
//! via `dns-update`), pushed with the same conflict-safe policy where the
//! provider can list its records ([`crate::dns_providers`]). `dry_run: true`
//! reports what applying would do without writing; `force: true` replaces
//! conflicting records.

use serde::{Deserialize, Serialize};

use crate::db::{record_owner_name, Record, RecordType};

/// The only provider name this phase knows: zonemail's own zone.
pub const INTERNAL_PROVIDER: &str = "internal";

/// TTL for bundle records (matches the zone default; PATCH afterwards if a
/// different TTL is wanted).
const BUNDLE_TTL: u32 = 3600;

/// MX preference for the bundle's single MX record.
const MX_PRIORITY: u16 = 10;

// ===========================================================================
// Types
// ===========================================================================

/// One record of the computed bundle.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct BundleRecord {
    /// Owner name (FQDN, normalized). The apex itself for MX/SPF.
    pub name: String,
    pub record_type: RecordType,
    pub value: String,
    pub ttl: u32,
}

/// What became of one bundle record (`listed` in manual mode).
#[derive(Debug, Clone, Serialize)]
pub struct RecordOutcome {
    pub record: BundleRecord,
    /// `"listed"` (manual mode) | `"created"` | `"unchanged"` | `"forced"` |
    /// `"conflict"` (own-zone semantics), or `"added"` / `"replaced"` /
    /// `"proposed"` / `"error"` for provider targets that cannot list the
    /// current RRSet or failed mid-apply.
    pub status: &'static str,
    /// Values already stored at this owner+type when the bundle's value
    /// differs (conflict/forced outcomes).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub existing: Vec<String>,
    /// Per-record failure detail (status `"error"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Caller input for [`compute_bundle`] (normalized by the caller).
#[derive(Debug, Clone)]
pub struct BundleOptions {
    /// Normalized zone apex.
    pub domain: String,
    /// Normalized mail host (`mail.<domain>` by default).
    pub mail_host: String,
    /// Public addresses for the mail host (A when v4, AAAA when v6).
    pub mail_host_ips: Vec<String>,
    /// SPF override; `None` ⇒ the direct-send template default.
    pub spf: Option<String>,
    /// DMARC override; `None` ⇒ the monitoring-mode default.
    pub dmarc: Option<String>,
}

/// The request body of `POST /domains/{domain_id}/mail-records`. Every field
/// is optional — an empty body is the default bundle in manual mode.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct MailRecordsRequest {
    /// Target: omitted ⇒ manual (return the record set, write nothing),
    /// `"internal"` ⇒ zonemail's own DNS; any other name ⇒ the DNS provider
    /// registry (phase 2).
    pub provider: Option<String>,
    /// Mail host the MX points at; default `mail.<domain>`. Must be the apex
    /// or a subdomain (the bundle issues its A/AAAA records).
    pub mail_host: Option<String>,
    /// Public addresses for the mail host; A for v4, AAAA for v6.
    pub mail_host_ips: Vec<String>,
    /// SPF TXT override (default `v=spf1 mx a:<mail_host> ~all`).
    pub spf: Option<String>,
    /// DMARC TXT override (default `v=DMARC1; p=none; rua=mailto:postmaster@<domain>`).
    pub dmarc: Option<String>,
    /// Replace differing records instead of reporting conflicts.
    pub force: bool,
    /// Report what applying would do, without writing.
    pub dry_run: bool,
}

// ===========================================================================
// Bundle computation
// ===========================================================================

fn bundle_record(name: &str, record_type: RecordType, value: String) -> BundleRecord {
    BundleRecord {
        name: name.to_string(),
        record_type,
        value,
        ttl: BUNDLE_TTL,
    }
}

/// Compute the standard mail record set, plus non-fatal warnings (no mail
/// host addresses, no DKIM key, unparseable IPs). Pure — no I/O, no DB.
pub fn compute_bundle(
    opts: &BundleOptions,
    dkim_key: Option<&crate::dkim::DkimKey>,
) -> (Vec<BundleRecord>, Vec<String>) {
    let mut records: Vec<BundleRecord> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    // MX at the apex, pointing at the mail host.
    records.push(bundle_record(
        &opts.domain,
        RecordType::MX,
        format!("{MX_PRIORITY} {}", opts.mail_host),
    ));

    // Mail host addresses (the MX target must resolve).
    if opts.mail_host_ips.is_empty() {
        warnings.push(format!(
            "no mail host addresses given — the MX target {} needs A/AAAA records to resolve (pass `mail_host_ips`)",
            opts.mail_host
        ));
    }
    for ip in &opts.mail_host_ips {
        let ip = ip.trim();
        if ip.parse::<std::net::Ipv4Addr>().is_ok() {
            records.push(bundle_record(&opts.mail_host, RecordType::A, ip.to_string()));
        } else if ip.parse::<std::net::Ipv6Addr>().is_ok() {
            records.push(bundle_record(&opts.mail_host, RecordType::AAAA, ip.to_string()));
        } else {
            warnings.push(format!("'{ip}' is not a valid IP address; skipped"));
        }
    }

    // SPF at the apex.
    let spf = opts
        .spf
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .unwrap_or_else(|| format!("v=spf1 mx a:{} ~all", opts.mail_host));
    records.push(bundle_record(&opts.domain, RecordType::TXT, spf));

    // DKIM public key (when a key is loaded for the domain). The owner name
    // is the full FQDN `<selector>._domainkey.<domain>`: record matching is
    // exact-string on the owner (dns.rs `records_at`), and the /records API
    // enforces apex-or-subdomain FQDNs — a relative label would never be
    // answered.
    match dkim_key {
        Some(key) => records.push(bundle_record(
            &format!("{}.{}", key.record_name(), opts.domain),
            RecordType::TXT,
            key.txt_record(),
        )),
        None => warnings.push(format!(
            "no DKIM key configured for {} — the DKIM TXT is omitted (see [dkim])",
            opts.domain
        )),
    }

    // DMARC at _dmarc.<domain> (FQDN, for the same reason as DKIM above).
    let dmarc = opts
        .dmarc
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .unwrap_or_else(|| {
            format!("v=DMARC1; p=none; rua=mailto:postmaster@{}", opts.domain)
        });
    records.push(bundle_record(
        &format!("_dmarc.{}", opts.domain),
        RecordType::TXT,
        dmarc,
    ));

    (records, warnings)
}

// ===========================================================================
// Application to zonemail's own zone
// ===========================================================================

/// Apply the bundle to zonemail's own zone (the `Record` table), with the
/// conflict-safe semantics documented on the module. `dry_run` computes the
/// same outcome statuses without writing. Never deletes.
pub async fn apply_internal(
    db: &mut toasty::Db,
    domain: &str,
    bundle: &[BundleRecord],
    force: bool,
    dry_run: bool,
) -> Result<
    (Vec<RecordOutcome>, Vec<String>),
    Box<dyn std::error::Error + Send + Sync>,
> {
    let query_domain = domain.to_string();
    let mut existing: Vec<Record> = toasty::query!(Record filter .domain_id == #query_domain)
        .exec(db)
        .await?;
    let mut outcomes: Vec<RecordOutcome> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    for rec in bundle {
        // Rows at this owner+type: the identical one (if any) and every
        // differing one (conflict candidates).
        let mut identical = false;
        let mut differing: Vec<usize> = Vec::new();
        for (i, r) in existing.iter().enumerate() {
            if record_owner_name(r) != rec.name || r.record_type != rec.record_type {
                continue;
            }
            if r.value == rec.value {
                identical = true;
            } else {
                differing.push(i);
            }
        }

        if identical {
            outcomes.push(RecordOutcome {
                record: rec.clone(),
                status: "unchanged",
                existing: vec![],
                error: None,
            });
            continue;
        }

        if differing.is_empty() {
            if !dry_run {
                toasty::create!(Record {
                    domain_id: domain.to_string(),
                    name: rec.name.clone(),
                    zone_id: domain.to_string(),
                    record_type: rec.record_type,
                    value: rec.value.clone(),
                    ttl: rec.ttl,
                })
                .exec(db)
                .await?;
            }
            outcomes.push(RecordOutcome {
                record: rec.clone(),
                status: "created",
                existing: vec![],
                error: None,
            });
            continue;
        }

        let existing_values: Vec<String> =
            differing.iter().map(|&i| existing[i].value.clone()).collect();
        if !force {
            outcomes.push(RecordOutcome {
                record: rec.clone(),
                status: "conflict",
                existing: existing_values,
                error: None,
            });
            continue;
        }

        // force: replace the first differing row in place; flag the rest for
        // manual cleanup (the bundle never deletes).
        if !dry_run {
            let idx = differing[0];
            let mut row = existing.remove(idx);
            toasty::update! { row { value: rec.value.clone(), ttl: rec.ttl } }
                .exec(db)
                .await?;
        }
        outcomes.push(RecordOutcome {
            record: rec.clone(),
            status: "forced",
            existing: existing_values,
            error: None,
        });
        if differing.len() > 1 && !dry_run {
            warnings.push(format!(
                "force replaced one {:?} record at {}; {} differing record(s) remain — remove manually if unintended",
                rec.record_type,
                rec.name,
                differing.len() - 1
            ));
        }
    }
    Ok((outcomes, warnings))
}

// ===========================================================================
// Tests
// ===========================================================================
#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::{normalize_dns_name, Domain, Zone};

    fn opts(domain: &str) -> BundleOptions {
        BundleOptions {
            domain: domain.to_string(),
            mail_host: format!("mail.{domain}"),
            mail_host_ips: vec![],
            spf: None,
            dmarc: None,
        }
    }

    /// A signer with one generated key for `domain`, plus the temp dir to
    /// remove afterwards.
    fn signer_for(domain: &str) -> (std::path::PathBuf, std::sync::Arc<crate::dkim::DkimSigner>) {
        let dir = std::env::temp_dir().join(format!(
            "zonemail-mailrec-dkim-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let mut cfg = crate::config::DkimConfig::default();
        cfg.key_dir = dir.to_string_lossy().into_owned();
        cfg.keys = vec![crate::config::DkimKeyConfig {
            domain: domain.to_string(),
            key_path: None,
            selector: None,
        }];
        let signer = crate::dkim::DkimSigner::build(&cfg).unwrap().expect("signer");
        (dir, signer)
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

    async fn record_count(db: &mut toasty::Db, domain: &str) -> usize {
        let d = domain.to_string();
        toasty::query!(Record filter .domain_id == #d)
            .exec(db)
            .await
            .unwrap()
            .len()
    }

    async fn find_record(db: &mut toasty::Db, domain: &str, rt: RecordType) -> Record {
        let d = domain.to_string();
        toasty::query!(Record filter .domain_id == #d)
            .exec(db)
            .await
            .unwrap()
            .into_iter()
            .find(|r| r.record_type == rt)
            .expect("record present")
    }

    #[test]
    fn bundle_defaults_warn_about_missing_ips_and_dkim() {
        let (bundle, warnings) = compute_bundle(&opts("example.com"), None);
        let mx = bundle
            .iter()
            .find(|r| r.record_type == RecordType::MX)
            .expect("MX");
        assert_eq!(mx.name, "example.com");
        assert_eq!(mx.value, "10 mail.example.com");
        let spf = bundle
            .iter()
            .find(|r| r.record_type == RecordType::TXT && r.name == "example.com")
            .expect("SPF");
        assert_eq!(spf.value, "v=spf1 mx a:mail.example.com ~all");
        let dmarc = bundle
            .iter()
            .find(|r| r.name == "_dmarc.example.com")
            .expect("DMARC");
        assert_eq!(
            dmarc.value,
            "v=DMARC1; p=none; rua=mailto:postmaster@example.com"
        );
        assert!(!bundle.iter().any(|r| r.record_type == RecordType::A));
        assert_eq!(bundle.len(), 3, "MX + SPF + DMARC without IPs/key");
        assert!(warnings
            .iter()
            .any(|w| w.contains("mail host addresses")));
        assert!(warnings.iter().any(|w| w.contains("no DKIM key")));
    }

    #[test]
    fn bundle_includes_addresses_and_dkim_txt() {
        let (dir, signer) = signer_for("example.com");
        let mut o = opts("example.com");
        o.mail_host_ips =
            vec!["192.0.2.1".into(), "2001:db8::1".into(), "not-an-ip".into()];
        let key = signer.lookup("example.com").expect("key");
        let (bundle, warnings) = compute_bundle(&o, Some(key));

        let a = bundle
            .iter()
            .find(|r| r.record_type == RecordType::A)
            .expect("A");
        assert_eq!((a.name.as_str(), a.value.as_str()), ("mail.example.com", "192.0.2.1"));
        let aaaa = bundle
            .iter()
            .find(|r| r.record_type == RecordType::AAAA)
            .expect("AAAA");
        assert_eq!(aaaa.value, "2001:db8::1");
        let dkim_name = format!("{}.{}", key.record_name(), "example.com");
        let dkim = bundle
            .iter()
            .find(|r| r.name == dkim_name)
            .expect("DKIM TXT");
        assert_eq!(dkim.value, key.txt_record());
        assert!(warnings.iter().any(|w| w.contains("not-an-ip")), "bad IP warned");
        assert!(!warnings.iter().any(|w| w.contains("no DKIM key")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bundle_honors_overrides() {
        let mut o = opts("example.com");
        o.mail_host = "mx.example.com".into();
        o.mail_host_ips = vec!["192.0.2.1".into()];
        o.spf = Some("v=spf1 include:_spf.relay.example ~all".into());
        o.dmarc = Some("v=DMARC1; p=quarantine; rua=mailto:dmarc@example.com".into());
        let (bundle, _) = compute_bundle(&o, None);
        assert!(bundle
            .iter()
            .any(|r| r.record_type == RecordType::MX && r.value == "10 mx.example.com"));
        assert!(bundle
            .iter()
            .any(|r| r.value.contains("include:_spf.relay.example")));
        assert!(bundle.iter().any(|r| r.value.contains("p=quarantine")));
    }

    #[tokio::test]
    async fn apply_internal_creates_then_is_idempotent() {
        let mut db = seeded_db("example.com").await;
        let (bundle, warnings) = compute_bundle(&opts("example.com"), None);
        assert!(!warnings.is_empty());

        let (outcomes, apply_warnings) =
            apply_internal(&mut db, "example.com", &bundle, false, false)
                .await
                .unwrap();
        assert_eq!(outcomes.len(), bundle.len());
        assert!(outcomes.iter().all(|o| o.status == "created"));
        assert!(apply_warnings.is_empty());
        let n = record_count(&mut db, "example.com").await;
        assert_eq!(n, bundle.len());

        // Second pass: everything already exists — nothing changes.
        let (outcomes2, _) =
            apply_internal(&mut db, "example.com", &bundle, false, false)
                .await
                .unwrap();
        assert!(outcomes2.iter().all(|o| o.status == "unchanged"));
        assert_eq!(record_count(&mut db, "example.com").await, n);
    }

    #[tokio::test]
    async fn apply_internal_reports_conflicts_and_force_replaces() {
        let mut db = seeded_db("example.com").await;
        let (bundle, _) = compute_bundle(&opts("example.com"), None);
        apply_internal(&mut db, "example.com", &bundle, false, false)
            .await
            .unwrap();

        // Simulate a domain still pointing its MX at an old provider.
        let d = "example.com".to_string();
        let mut row = toasty::query!(Record filter .domain_id == #d)
            .exec(&mut db)
            .await
            .unwrap()
            .into_iter()
            .find(|r| r.record_type == RecordType::MX)
            .expect("MX row");
        toasty::update! { row { value: "10 mail.old-provider.example".to_string() } }
            .exec(&mut db)
            .await
            .unwrap();

        // Default: conflict reported, the stored record untouched.
        let (outcomes, _) =
            apply_internal(&mut db, "example.com", &bundle, false, false)
                .await
                .unwrap();
        let mx = outcomes
            .iter()
            .find(|o| o.record.record_type == RecordType::MX)
            .unwrap();
        assert_eq!(mx.status, "conflict");
        assert_eq!(mx.existing, vec!["10 mail.old-provider.example".to_string()]);
        assert_eq!(
            find_record(&mut db, "example.com", RecordType::MX).await.value,
            "10 mail.old-provider.example"
        );

        // force: replaced in place, and now stable.
        let (outcomes, _) =
            apply_internal(&mut db, "example.com", &bundle, true, false)
                .await
                .unwrap();
        let mx = outcomes
            .iter()
            .find(|o| o.record.record_type == RecordType::MX)
            .unwrap();
        assert_eq!(mx.status, "forced");
        assert_eq!(
            find_record(&mut db, "example.com", RecordType::MX).await.value,
            "10 mail.example.com"
        );
        let (outcomes3, _) =
            apply_internal(&mut db, "example.com", &bundle, false, false)
                .await
                .unwrap();
        assert!(outcomes3.iter().all(|o| o.status == "unchanged"));
    }

    #[tokio::test]
    async fn apply_internal_dry_run_writes_nothing() {
        let mut db = seeded_db("example.com").await;
        let (bundle, _) = compute_bundle(&opts("example.com"), None);
        let (outcomes, _) =
            apply_internal(&mut db, "example.com", &bundle, false, true)
                .await
                .unwrap();
        assert!(outcomes.iter().all(|o| o.status == "created"));
        assert_eq!(record_count(&mut db, "example.com").await, 0);
    }
}