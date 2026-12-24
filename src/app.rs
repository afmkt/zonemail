use crate::config::{Config, OnConflict};
use crate::db::{Domain, Mailbox, Record, Zone};
// use std::path::Path;
// use tokio::fs::*;
use tracing::{info, warn};

// async fn ensure_dir(dir: &Path) -> Result<(), std::io::Error> {
//     let exists = try_exists(dir).await?;
//     if !exists {
//         create_dir_all(dir).await?;
//     }
//     if metadata(dir).await?.is_dir() {
//         Ok(())
//     } else {
//         Err(std::io::Error::new(
//             std::io::ErrorKind::InvalidInput,
//             format!("{} is not a directory", dir.display()),
//         ))
//     }
// }

#[derive(Clone)]
pub struct AppState {
    pub db: toasty::Db,
    /// The JWT authn/authz enforcer. `None`/disabled ⇒ the guard is a no-op and
    /// the API is fully open, exactly as before the feature existed.
    pub auth: std::sync::Arc<crate::auth::AuthService>,
    /// The per-client API rate limiter (token bucket), enforced by
    /// [`crate::rate_limit::RateLimitGuard`]. Disabled ⇒ the guard is a no-op.
    pub rate_limit: std::sync::Arc<crate::rate_limit::ApiRateLimiter>,
    /// DKIM signer for outbound mail ([`crate::dkim::DkimSigner`]). `None` ⇒
    /// no keys configured: mail flows unsigned, exactly as before the feature
    /// existed. Backs `GET /dkim/{domain}/public-key` and `GET /metrics`.
    pub dkim: Option<std::sync::Arc<crate::dkim::DkimSigner>>,
    /// Registry of external DNS providers ([[crate::dns_providers]]) the
    /// mail-records endpoint can push bundles to. Empty when nothing is
    /// configured — only `provider = "internal"` is available.
    pub dns_providers: std::sync::Arc<crate::dns_providers::DnsProviderRegistry>,
    /// External I/O for `POST /domains/{id}/migrate` ([`crate::migrate`]):
    /// RDAP registrar lookups, NS lookups and record probes. Live by default;
    /// tests substitute a fake (no network).
    pub migration_source: std::sync::Arc<dyn crate::migrate::MigrationSource>,
    /// `[migration]` config backing the migrate endpoint (the public
    /// nameserver identity for the cutover instructions).
    pub migration_config: crate::config::MigrationConfig,
    /// DNS query counters backing `GET /metrics`.
    pub dns_metrics: std::sync::Arc<crate::dns::DnsMetrics>,
    /// Whether the API serves RFC 8484 DoH at `/dns-query` (`[dns_tls]`).
    pub doh_enabled: bool,
}

impl AppState {
    pub async fn init(config: &Config) -> Result<Self, Box<dyn std::error::Error>> {
        let db = open_db_for_url(&config.database_url).await?;

        // DKIM signer (RFC 6376): loads or generates the keys from `[dkim]`.
        // `strict = true` turns an unusable key into this boot error; otherwise
        // the affected domains simply send unsigned (WARN + `/metrics` counters).
        let dkim_signer = crate::dkim::DkimSigner::build(&config.dkim)?;
        if let Some(signer) = &dkim_signer {
            info!("DKIM signing enabled for {} domain(s)", signer.domain_count());
        }

        let mut ctx = Self {
            db,
            auth: crate::auth::AuthService::build(&config.auth)?,
            rate_limit: crate::rate_limit::ApiRateLimiter::new(&config.rate_limit),
            dns_metrics: std::sync::Arc::new(crate::dns::DnsMetrics::default()),
            doh_enabled: config.dns_tls.doh_enabled,
            dkim: dkim_signer.clone(),
            dns_providers: crate::dns_providers::DnsProviderRegistry::build(&config.dns_providers),
            migration_source: std::sync::Arc::new(crate::migrate::LiveMigrationSource::new()),
            migration_config: config.migration.clone(),
        };

        // 3. Seed data from config (idempotent: safe to restart with the same
        //    `domains`/`records`/`mailboxes` in the config file).
        ctx.seed_from_config(config).await?;

        // 4. Publish each DKIM key's public half: TXT seeded into the zones
        //    zonemail serves itself, exact record logged for third-party DNS.
        if let Some(signer) = &dkim_signer {
            Self::publish_dkim_keys(&mut ctx.db, signer, config.dkim.publish).await?;
        }

        Ok(ctx)
    }

    /// Publish each DKIM key's public half as the `<selector>._domainkey` TXT
    /// record: seeded (idempotently) into zones zonemail itself serves and —
    /// for domains whose DNS lives at a third party, where zonemail cannot
    /// publish — logged verbatim so the operator can copy it into their
    /// provider. A stored TXT that *differs* from the configured key is left
    /// in place with a WARN: rotation is an operator action, never a silent
    /// overwrite of what receivers currently validate against.
    async fn publish_dkim_keys(
        db: &mut toasty::Db,
        signer: &crate::dkim::DkimSigner,
        publish: bool,
    ) -> Result<(), Box<dyn std::error::Error>> {
        for key in signer.keys() {
            // The record name is the full FQDN `<selector>._domainkey.<domain>`
            // — owner matching is exact-string, so a relative label would
            // never be answered (and /records would reject it).
            let name = format!("{}.{}", key.record_name(), key.domain);
            let value = key.txt_record();
            let serves_zone = Zone::get_by_id(db, &key.domain).await.is_ok();
            if !serves_zone {
                info!(
                    "{} is not an authoritative zone here — publish at your DNS \
                     provider: {}.{} TXT \"{}\"",
                    key.domain, name, key.domain, value
                );
                continue;
            }
            if !publish {
                tracing::debug!(
                    domain = %key.domain,
                    "dkim.publish = false; the DKIM TXT was not seeded"
                );
                continue;
            }
            let query_domain = key.domain.clone();
            let existing = toasty::query!(Record filter .domain_id == #query_domain)
                .exec(db)
                .await?;
            let stored = existing
                .iter()
                .find(|r| {
                    crate::db::record_owner_name(r) == name
                        && r.record_type == crate::db::RecordType::TXT
                });
            match stored {
                Some(r) if r.value == value => {} // identical: no-op
                Some(_) => warn!(
                    domain = %key.domain,
                    record = %name,
                    "an existing DKIM TXT differs from the configured key — leaving it \
                     in place (if you rotated keys, DELETE the old record and POST the \
                     new one via /records)"
                ),
                None => {
                    toasty::create!(Record {
                        domain_id: key.domain.clone(),
                        name: name.clone(),
                        zone_id: key.domain.clone(),
                        record_type: crate::db::RecordType::TXT,
                        value,
                        ttl: 3600,
                    })
                    .exec(db)
                    .await?;
                    info!("Seeded DKIM TXT: {name}");
                }
            }
        }
        Ok(())
    }

    /// Open a database at `database_url` and ensure the application schema
    /// exists, returning a ready-to-use [`AppState`]. The backend is chosen
    /// from the URL scheme: `postgres://`/`postgresql://` -> PostgreSQL,
    /// `turso:` -> a local Turso/libSQL file, a bare path -> a local file.
    ///
    /// Schema creation tolerates a "table already exists" error: `push_schema`
    /// emits un-`IF NOT EXISTS` DDL, so re-running against a populated database
    /// simply skips the already-created tables instead of failing.
    pub async fn connect(database_url: &str) -> Result<Self, Box<dyn std::error::Error>> {
        Ok(Self {
            db: open_db_for_url(database_url).await?,
            auth: crate::auth::AuthService::disabled(),
            rate_limit: crate::rate_limit::ApiRateLimiter::disabled(),
            dns_metrics: std::sync::Arc::new(crate::dns::DnsMetrics::default()),
            doh_enabled: false,
            dkim: None,
            dns_providers: std::sync::Arc::new(crate::dns_providers::DnsProviderRegistry::default()),
            migration_source: std::sync::Arc::new(crate::migrate::LiveMigrationSource::new()),
            migration_config: crate::config::MigrationConfig::default(),
        })
    }

    /// Open a fresh, fully-isolated **in-memory** Turso database with the schema
    /// applied. Intended for tests: `connect_in_memory` gives every test its own
    /// database with no cross-test or on-disk state, so suites are parallel-
    /// safe and self-contained (no fixtures, no cleanup, no leftover files).
    pub async fn connect_in_memory() -> Result<Self, Box<dyn std::error::Error>> {
        Ok(Self {
            db: open_db(toasty_driver_turso::Turso::in_memory().concurrent_writes()).await?,
            auth: crate::auth::AuthService::disabled(),
            rate_limit: crate::rate_limit::ApiRateLimiter::disabled(),
            dns_metrics: std::sync::Arc::new(crate::dns::DnsMetrics::default()),
            doh_enabled: false,
            dkim: None,
            dns_providers: std::sync::Arc::new(crate::dns_providers::DnsProviderRegistry::default()),
            migration_source: std::sync::Arc::new(crate::migrate::LiveMigrationSource::new()),
            migration_config: crate::config::MigrationConfig::default(),
        })
    }
    /// Seed config-declared rows into the database, honoring the
    /// [`OnConflict`](crate::config::OnConflict) policy (the top-level
    /// `on_conflict` key). One contract for every seeded item — domains/zones,
    /// mailboxes, DNS records:
    ///
    /// 1. A MISSING row is created, in both modes.
    /// 2. An EXISTING row that differs from the config: `warning` (the
    ///    default) leaves it untouched and logs the differing fields as a
    ///    boot `WARN`; `update` overwrites the config-declared fields from
    ///    the config. Identical state is a silent no-op in both modes.
    /// 3. Seeding never DELETES, and fields the config does not declare are
    ///    never touched. A changed KEY field (domain name, mailbox address,
    ///    record owner name/type/value) is a different row: the seed creates
    ///    it and the old row survives, in both modes.
    ///
    /// Declared (drift-comparable) fields per entity: a mailbox's
    /// `forward_to` — only when the entry declares it (the detailed form with
    /// an explicit `forward_to`; the bare-string form expresses no opinion and
    /// never clears a stored target) — and a record's `ttl`. Domains/zones
    /// declare nothing beyond their name (SOA parameters are derived
    /// defaults), so an existing domain/zone is a no-op in both modes.
    async fn seed_from_config(
        &mut self,
        config: &Config,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let on_conflict = config.on_conflict;

        // Seed Domains — create-if-missing only: a domain/zone declares no
        // config fields beyond its name (the key), so there is nothing for
        // `on_conflict` to drift-apply; an existing row is a silent no-op.
        for domain_id in &config.domains {
            let normalized = crate::db::normalize_dns_name(domain_id);
            if Domain::get_by_id(&mut self.db, &normalized).await.is_err() {
                toasty::create!(Domain { id: normalized.clone() })
                    .exec(&mut self.db)
                    .await?;
                info!("Seeded domain: {normalized}");
            }
            // Every provisioned domain is also an authoritative zone.
            if crate::db::Zone::get_by_id(&mut self.db, &normalized).await.is_err() {
                let zone = crate::db::Zone::defaults_for(&normalized);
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
                .exec(&mut self.db)
                .await?;
                info!("Seeded zone: {normalized}");
            }
        }

        // Seed Mailboxes — `forward_to` is the entity's only declared field,
        // and only when the entry states it.
        for entry in &config.mailboxes {
            if let Ok(mailbox) = Mailbox::try_from(entry.address()) {
                // Normalize to lowercase so the open-relay check in `handle_rcpt`
                // (which lowercases the incoming address) matches provisioned
                // mailboxes regardless of the case used in config.
                let mailbox_id = mailbox.id.to_lowercase();
                match Mailbox::get_by_id(&mut self.db, &mailbox_id).await {
                    Ok(mut existing) => {
                        let Some(cfg_forward) = entry.forward_to() else {
                            // No opinion declared (bare form / omitted): the
                            // stored row is never touched in either mode.
                            continue;
                        };
                        if existing.forward_to.as_deref() == Some(cfg_forward) {
                            continue; // Identical state: silent no-op.
                        }
                        let drift = format!(
                            "forward_to {:?} -> {:?} (config)",
                            existing.forward_to.as_deref().unwrap_or("none"),
                            cfg_forward
                        );
                        match on_conflict {
                            OnConflict::Warning => {
                                warn!(
                                    mailbox = %mailbox_id,
                                    drifted = %drift,
                                    "mailbox seed entry matches an existing row but \
                                     the config has drifted — on_conflict = \"warning\" \
                                     (the default) does NOT apply config edits; set \
                                     on_conflict = \"update\", or PATCH/DELETE the \
                                     mailbox via the API and restart, to apply"
                                );
                            }
                            OnConflict::Update => {
                                let new_forward = Some(cfg_forward.to_string());
                                toasty::update! {
                                    existing { forward_to: new_forward }
                                }
                                .exec(&mut self.db)
                                .await?;
                                info!(
                                    mailbox = %mailbox_id,
                                    drifted = %drift,
                                    "mailbox seed: on_conflict = \"update\" — applied \
                                     the config to the existing row"
                                );
                            }
                        }
                    }
                    Err(_) => {
                        toasty::create!(Mailbox {
                            id: mailbox_id.clone(),
                            domain_id: mailbox.domain_id,
                            forward_to: entry.forward_to().map(String::from),
                        })
                        .exec(&mut self.db)
                        .await?;
                        info!(
                            "Seeded mailbox: {mailbox_id} (forward_to: {:?})",
                            entry.forward_to()
                        );
                    }
                }
            }
        }

        // Seed DNS Records — the key fields are (domain_id, owner name,
        // record_type, value); `ttl` is the only declared non-key field
        // (`zone_id` is derived from `domain_id`). An existing match follows
        // `on_conflict`; a changed key field is a different record and is
        // created alongside the old row. Seeding never deletes.
        for record_dto in &config.records {
            let record: Record = record_dto.into();
            let domain_id = record.domain_id.clone();
            let existing = toasty::query!(Record filter .domain_id == #domain_id)
                .exec(&mut self.db)
                .await?;
            if let Some(mut matched) = existing.into_iter().find(|r| {
                crate::db::record_owner_name(r) == record.name
                    && r.record_type == record.record_type
                    && r.value == record.value
            }) {
                if matched.ttl != record.ttl {
                    let drift = format!("ttl {} -> {} (config)", matched.ttl, record.ttl);
                    let name = matched.name.clone();
                    let record_type = matched.record_type;
                    match on_conflict {
                        OnConflict::Warning => {
                            warn!(
                                record = %name,
                                record_type = ?record_type,
                                drifted = %drift,
                                "record seed entry matches an existing row but \
                                 the config has drifted — on_conflict = \"warning\" \
                                 (the default) does NOT apply config edits; set \
                                 on_conflict = \"update\", or PATCH/DELETE the \
                                 record via the API and restart, to apply"
                            );
                        }
                        OnConflict::Update => {
                            let new_ttl = record.ttl;
                            toasty::update! {
                                matched { ttl: new_ttl }
                            }
                            .exec(&mut self.db)
                            .await?;
                            info!(
                                record = %name,
                                record_type = ?record_type,
                                drifted = %drift,
                                "record seed: on_conflict = \"update\" — applied \
                                 the config to the existing row"
                            );
                        }
                    }
                }
                continue;
            }
            toasty::create!(Record {
                domain_id: record.domain_id,
                name: record.name,
                zone_id: record.zone_id,
                record_type: record.record_type,
                value: record.value,
                ttl: record.ttl,
            })
            .exec(&mut self.db)
            .await?;
            info!(
                "Seeded DNS record [{:?}] -> {}",
                record_dto.record_type, record_dto.value
            );
        }

        Ok(())
    }
}

/// The backend kind selected by a `database_url`, exposed so the choice is
/// testable without opening a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatabaseKind {
    Turso,
    Postgres,
}

/// Classify a `database_url` by scheme. Recognised forms:
///
/// * `postgres://...` / `postgresql://...` -> PostgreSQL
/// * `turso:...` (e.g. `turso:zonemail.db`, `turso:/var/lib/zonemail.db`) -> local file
/// * `libsql://...` -> remote Turso (not supported: no sync driver; fail loudly)
/// * anything else (a bare path like `zonemail.db` or `:memory:`) -> local file
pub fn database_kind(url: &str) -> Result<DatabaseKind, String> {
    let scheme = url
        .split_once(':')
        .map(|(s, _)| s.to_ascii_lowercase())
        .unwrap_or_default();
    match scheme.as_str() {
        "postgres" | "postgresql" => Ok(DatabaseKind::Postgres),
        "turso" => Ok(DatabaseKind::Turso),
        "libsql" | "libsqlite" => Err(
            "remote libSQL URL is not supported (no sync driver configured); use a local `turso:<path>` file or a `postgres://`/`postgresql://` URL"
                .to_string(),
        ),
        _ => Ok(DatabaseKind::Turso),
    }
}

/// Open a `toasty::Db` for `database_url`, choosing the driver by scheme
/// (see [`database_kind`]) and applying the schema.
async fn open_db_for_url(url: &str) -> Result<toasty::Db, Box<dyn std::error::Error>> {
    match database_kind(url)? {
        DatabaseKind::Postgres => {
            let driver = toasty_driver_postgresql::PostgreSQL::new(url)
                .map_err(|e| format!("invalid postgres database_url '{url}': {e}"))?;
            open_db(driver).await
        }
        DatabaseKind::Turso => {
            // `turso:` URLs go through `Turso::new`, which strips the scheme
            // (`turso:zonemail.db` opens the file `zonemail.db`, not a file
            // literally named `turso:zonemail.db`). Bare paths use `file`.
            let scheme = url
                .split_once(':')
                .map(|(s, _)| s.to_ascii_lowercase())
                .unwrap_or_default();
            let driver = if scheme == "turso" {
                toasty_driver_turso::Turso::new(url)
                    .map_err(|e| format!("invalid turso database_url '{url}': {e}"))?
            } else if url == ":memory:" {
                toasty_driver_turso::Turso::in_memory()
            } else {
                toasty_driver_turso::Turso::file(url)
            };
            open_db(driver.concurrent_writes()).await
        }
    }
}

/// Build a `toasty::Db` on any driver, then push the schema and ensure the
/// Message-ID dedup index. Shared by every startup path (`init`, `connect`,
/// `connect_in_memory`) so the "already exists" tolerance lives in one place.
async fn open_db<D>(driver: D) -> Result<toasty::Db, Box<dyn std::error::Error>>
where
    D: toasty_core::driver::Driver,
{
    let mut db = toasty::Db::builder()
        .models(toasty::models!(crate::*))
        .build(driver)
        .await?;

    // `push_schema` emits CREATE TABLE without IF NOT EXISTS and bails on the
    // first already-existing table, so re-running against a populated
    // database tolerates an "already exists" error instead of failing.
    match db.push_schema().await {
        Ok(()) => info!("Database schema synchronized successfully."),
        Err(e) => {
            let msg = format!("{e}");
            if msg.contains("already exists") {
                info!("Database schema already up to date, skipping.");
            } else {
                return Err(Box::new(e));
            }
        }
    }

    // Ensure the Message-ID dedup index exists even on databases created
    // before the index was introduced (see `ensure_message_id_header_index`).
    if let Err(e) = ensure_message_id_header_index(&mut db).await {
        warn!("message_id_header index not ensured (performance only): {e}");
    }

    // Migrate pre-zone-model databases: `push_schema` bails on the first
    // already-existing table, so the new `zones` table and the `records`
    // `name`/`zone_id` columns are ensured here (idempotent, best-effort).
    if let Err(e) = ensure_zone_schema(&mut db).await {
        warn!("zone schema migration not ensured: {e}");
    }

    Ok(db)
}

/// Ensure the index that backs the inbound Message-ID de-duplication lookup
/// (`Message.message_id_header`) exists.
///
/// `push_schema` emits `CREATE TABLE` *without* `IF NOT EXISTS` and bails on the
/// first already-existing table, so on a database created before this index was
/// modelled it never reaches the `CREATE INDEX` statement. Running an idempotent
/// `CREATE INDEX IF NOT EXISTS` here guarantees the index on both fresh and
/// existing databases, keeping the dedup query indexed instead of a full scan.
///
/// Table/column names follow Toasty's convention: struct `Message` -> table
/// `messages`, field `message_id_header` -> column `message_id_header`.
async fn ensure_message_id_header_index(db: &mut toasty::Db) -> Result<(), toasty::Error> {
    use toasty::Executor;
    use toasty_core::driver::operation::{RawSql, RawSqlRet};
    db.exec_raw_sql(RawSql {
        sql: "CREATE INDEX IF NOT EXISTS idx_messages_message_id_header ON messages (message_id_header)".to_string(),
        params: Vec::new(),
        ret: RawSqlRet::None,
    })
    .await
    .map(|_| ())
}

/// Best-effort migration for databases created before the Phase 1 zone
/// model: create the `zones` table if absent and add `records.name` /
/// `records.zone_id` columns if absent. Duplicate-column errors mean the
/// column already exists and are ignored; fresh databases already have
/// everything via `push_schema`.
async fn ensure_zone_schema(db: &mut toasty::Db) -> Result<(), toasty::Error> {
    use toasty::Executor;
    use toasty_core::driver::operation::{RawSql, RawSqlRet};
    async fn run(db: &mut toasty::Db, sql: &str) -> Result<(), toasty::Error> {
        db.exec_raw_sql(RawSql {
            sql: sql.to_string(),
            params: Vec::new(),
            ret: RawSqlRet::None,
        })
        .await
        .map(|_| ())
    }
    let _ = run(db, "CREATE TABLE IF NOT EXISTS zones (id TEXT PRIMARY KEY, mname TEXT NOT NULL, rname TEXT NOT NULL, serial INTEGER NOT NULL, refresh INTEGER NOT NULL, retry INTEGER NOT NULL, expire INTEGER NOT NULL, minimum INTEGER NOT NULL, ttl INTEGER NOT NULL, created_at TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL DEFAULT '')").await;
    let _ = run(db, "ALTER TABLE records ADD COLUMN name TEXT NOT NULL DEFAULT ''").await;
    let _ = run(db, "ALTER TABLE records ADD COLUMN zone_id TEXT NOT NULL DEFAULT ''").await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The dedup-index DDL must succeed against the real schema — this also
    /// validates the Toasty table-naming (`Message` -> `messages`) and column
    /// naming assumptions baked into the raw SQL, and its idempotency.
    #[tokio::test]
    async fn message_id_header_index_is_created() {
        let mut db = AppState::connect_in_memory().await.unwrap().db;
        let result = ensure_message_id_header_index(&mut db).await;
        assert!(
            result.is_ok(),
            "CREATE INDEX on messages(message_id_header) must succeed: {:?}",
            result.err().map(|e| e.to_string())
        );
        // Idempotent: a second run must not fail (IF NOT EXISTS).
        assert!(ensure_message_id_header_index(&mut db).await.is_ok());
    }

    #[test]
    fn database_kind_is_chosen_by_url_scheme() {
        assert_eq!(
            database_kind("postgres://user:pass@db.example.com:5432/zonemail").unwrap(),
            DatabaseKind::Postgres
        );
        assert_eq!(
            database_kind("postgresql://user@db.example.com/zonemail").unwrap(),
            DatabaseKind::Postgres
        );
        assert_eq!(database_kind("turso:zonemail.db").unwrap(), DatabaseKind::Turso);
        assert_eq!(database_kind("turso:/var/lib/zonemail.db").unwrap(), DatabaseKind::Turso);
        assert_eq!(database_kind("zonemail.db").unwrap(), DatabaseKind::Turso);
        assert_eq!(database_kind(":memory:").unwrap(), DatabaseKind::Turso);
        // Remote libSQL must fail loudly instead of opening a local file
        // literally named after the URL.
        assert!(database_kind("libsql://example.turso.io?authToken=x").is_err());
    }

    #[tokio::test]
    async fn seeding_records_twice_does_not_fail() {
        // Regression: seeding used to `create!` unconditionally, so a second
        // boot with the same `records` in config died on the unique
        // (domain_id, record_type, value) constraint.
        let mut state = AppState::connect_in_memory().await.unwrap();
        let mut cfg = Config::default();
        cfg.domains = vec!["example.com".to_string()];
        cfg.records = vec![crate::db::RecordDTO {
            domain_id: "example.com".to_string(),
            name: None,
            record_type: crate::db::RecordType::A,
            value: "1.2.3.4".to_string(),
            ttl: 60,
        }];
        state.seed_from_config(&cfg).await.expect("first seed");
        state.seed_from_config(&cfg).await.expect("second seed is idempotent");
        let rows = toasty::query!(Record).exec(&mut state.db).await.unwrap();
        assert_eq!(rows.len(), 1, "exactly one record after two seeds");
    }

    // --- on_conflict seed contract -------------------------------------------

    /// Seed `cfg`, then read the stored `forward_to` of `mailbox_id` back.
    async fn stored_forward(state: &mut AppState, mailbox_id: &str) -> Option<String> {
        Mailbox::get_by_id(&mut state.db, mailbox_id)
            .await
            .expect("mailbox row")
            .forward_to
    }

    /// A config with one detailed-form mailbox forwarded to `forward`.
    fn forwarded_mailbox_cfg(forward: Option<&str>) -> Config {
        let mut cfg = Config::default();
        cfg.mailboxes = vec![crate::config::MailboxEntry::Detailed {
            id: "user@example.com".to_string(),
            forward_to: forward.map(String::from),
        }];
        cfg
    }

    #[tokio::test]
    async fn seed_warning_mode_leaves_existing_mailbox_forward_untouched() {
        let mut state = AppState::connect_in_memory().await.unwrap();
        state
            .seed_from_config(&forwarded_mailbox_cfg(Some("first@example.org")))
            .await
            .unwrap();

        let mut cfg = forwarded_mailbox_cfg(Some("second@example.org"));
        cfg.on_conflict = OnConflict::Warning;
        state.seed_from_config(&cfg).await.unwrap();

        assert_eq!(
            stored_forward(&mut state, "user@example.com").await.as_deref(),
            Some("first@example.org"),
            "warning mode must not apply config drift"
        );
    }

    #[tokio::test]
    async fn seed_update_mode_applies_mailbox_forward_drift() {
        let mut state = AppState::connect_in_memory().await.unwrap();
        state
            .seed_from_config(&forwarded_mailbox_cfg(Some("first@example.org")))
            .await
            .unwrap();

        let mut cfg = forwarded_mailbox_cfg(Some("second@example.org"));
        cfg.on_conflict = OnConflict::Update;
        state.seed_from_config(&cfg).await.unwrap();

        assert_eq!(
            stored_forward(&mut state, "user@example.com").await.as_deref(),
            Some("second@example.org"),
            "update mode must overwrite the declared field from config"
        );
    }

    #[tokio::test]
    async fn seed_bare_form_never_clears_stored_forward() {
        // The bare-string form declares no `forward_to`: even in update mode
        // it must not clear a target set by an earlier detailed-form seed.
        let mut state = AppState::connect_in_memory().await.unwrap();
        state
            .seed_from_config(&forwarded_mailbox_cfg(Some("first@example.org")))
            .await
            .unwrap();

        let mut cfg = Config::default();
        cfg.on_conflict = OnConflict::Update;
        cfg.mailboxes = vec![crate::config::MailboxEntry::Simple("user@example.com".to_string())];
        state.seed_from_config(&cfg).await.unwrap();

        assert_eq!(
            stored_forward(&mut state, "user@example.com").await.as_deref(),
            Some("first@example.org"),
            "a bare-form entry expresses no opinion and must not clear forward_to"
        );
    }

    /// A config with one apex A record at `ttl`.
    fn record_cfg(ttl: u32) -> Config {
        let mut cfg = Config::default();
        cfg.records = vec![crate::db::RecordDTO {
            domain_id: "example.com".to_string(),
            name: None,
            record_type: crate::db::RecordType::A,
            value: "1.2.3.4".to_string(),
            ttl,
        }];
        cfg
    }

    #[tokio::test]
    async fn seed_update_mode_applies_record_ttl_drift() {
        let mut state = AppState::connect_in_memory().await.unwrap();
        state.seed_from_config(&record_cfg(60)).await.unwrap();

        let mut cfg = record_cfg(300);
        cfg.on_conflict = OnConflict::Update;
        state.seed_from_config(&cfg).await.unwrap();

        let rows = toasty::query!(Record).exec(&mut state.db).await.unwrap();
        assert_eq!(rows.len(), 1, "ttl drift must update in place, not duplicate");
        assert_eq!(rows[0].ttl, 300, "update mode must apply the config ttl");
    }

    #[tokio::test]
    async fn seed_warning_mode_leaves_record_ttl_untouched() {
        let mut state = AppState::connect_in_memory().await.unwrap();
        state.seed_from_config(&record_cfg(60)).await.unwrap();

        let mut cfg = record_cfg(300);
        cfg.on_conflict = OnConflict::Warning;
        state.seed_from_config(&cfg).await.unwrap();

        let rows = toasty::query!(Record).exec(&mut state.db).await.unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].ttl, 60, "warning mode must not apply config drift");
    }

    /// The turnkey DKIM publication path: a key for a zone zonemail serves gets
    /// its public TXT seeded exactly once (a second pass — a restart — must not
    /// duplicate it), and the seeded value is the key's publishable record.
    #[tokio::test]
    async fn publish_dkim_keys_seeds_the_public_txt_once() {
        let mut db = AppState::connect_in_memory().await.unwrap().db;

        // A domain + zone we serve, mirroring what seeding creates.
        let normalized = crate::db::normalize_dns_name("example.com");
        toasty::create!(Domain { id: normalized.clone() })
            .exec(&mut db)
            .await
            .unwrap();
        let zone = Zone::defaults_for(&normalized);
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

        // A config-side key for that domain; the RSA key is generated in a
        // temp dir by `DkimSigner::build` (the hybrid key lifecycle).
        let dir = std::env::temp_dir()
            .join(format!("zonemail-publish-dkim-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut dkim_cfg = crate::config::DkimConfig::default();
        dkim_cfg.key_dir = dir.to_string_lossy().into_owned();
        dkim_cfg.keys = vec![crate::config::DkimKeyConfig {
            domain: "example.com".to_string(),
            key_path: None,
            selector: None,
        }];
        let signer =
            crate::dkim::DkimSigner::build(&dkim_cfg).unwrap().expect("signer built");
        let key = signer.lookup("example.com").unwrap();

        let domain = "example.com".to_string();
        let dkim_name = format!("{}.{}", key.record_name(), key.domain);
        let dkim_txt = |rows: Vec<Record>| {
            rows.into_iter()
                .filter(|r| {
                    r.record_type == crate::db::RecordType::TXT
                        && crate::db::record_owner_name(r) == dkim_name
                })
                .collect::<Vec<_>>()
        };

        AppState::publish_dkim_keys(&mut db, &signer, true).await.unwrap();
        let txt = dkim_txt(
            toasty::query!(Record filter .domain_id == #domain)
                .exec(&mut db)
                .await
                .unwrap(),
        );
        assert_eq!(txt.len(), 1, "exactly one DKIM TXT seeded");
        assert_eq!(txt[0].value, key.txt_record(), "the published value is the key's TXT");

        // Idempotent: a restart publishes the same record without duplicating.
        AppState::publish_dkim_keys(&mut db, &signer, true).await.unwrap();
        let domain_again = "example.com".to_string();
        let txt2 = dkim_txt(
            toasty::query!(Record filter .domain_id == #domain_again)
                .exec(&mut db)
                .await
                .unwrap(),
        );
        assert_eq!(txt2.len(), 1, "restart must not duplicate the TXT");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
