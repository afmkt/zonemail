use crate::config::Config;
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
    /// DNS query counters backing `GET /metrics`.
    pub dns_metrics: std::sync::Arc<crate::dns::DnsMetrics>,
    /// Whether the API serves RFC 8484 DoH at `/dns-query` (`[dns_tls]`).
    pub doh_enabled: bool,
}

impl AppState {
    pub async fn init(config: &Config) -> Result<Self, Box<dyn std::error::Error>> {
        let db = open_db_for_url(&config.database_url).await?;

        let mut ctx = Self {
            db,
            auth: crate::auth::AuthService::build(&config.auth)?,
            rate_limit: crate::rate_limit::ApiRateLimiter::new(&config.rate_limit),
            dns_metrics: std::sync::Arc::new(crate::dns::DnsMetrics::default()),
            doh_enabled: config.dns_tls.doh_enabled,
        };

        // 3. Seed data from config (idempotent: safe to restart with the same
        //    `domains`/`records`/`mailboxes` in the config file).
        ctx.seed_from_config(config).await?;

        Ok(ctx)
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
        })
    }
    async fn seed_from_config(
        &mut self,
        config: &Config,
    ) -> Result<(), Box<dyn std::error::Error>> {
        // Seed Domains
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

          // Seed Mailboxes
        for entry in &config.mailboxes {
            if let Ok(mut mailbox) = Mailbox::try_from(entry.address()) {
                   // Normalize to lowercase so the open-relay check in `handle_rcpt`
                   // (which lowercases the incoming address) matches provisioned mailboxes
                   // regardless of the case used in config.
                 mailbox.id = mailbox.id.to_lowercase();
                 let exists = Mailbox::get_by_id(&mut self.db, &mailbox.id).await.is_ok();
                 if !exists {
                     toasty::create!(Mailbox {
                         id: mailbox.id,
                         domain_id: mailbox.domain_id,
                         forward_to: entry.forward_to().map(String::from),
                       })
                       .exec(&mut self.db)
                       .await?;
                     info!(
                          "Seeded mailbox: {} (forward_to: {:?})",
                        entry.address(), entry.forward_to()
                       );
                   }
               }
           }
        // Seed DNS Records — idempotent, like domains/mailboxes above: a
        // record whose (domain_id, record_type, value) triple already exists
        // (from a previous boot, or the API) is skipped instead of failing on
        // the unique constraint. Seeding never updates an existing row, so a
        // config change to `ttl` takes effect only via PATCH /records.
        for record_dto in &config.records {
            let record: Record = record_dto.into();
            let domain_id = record.domain_id.clone();
            let existing = toasty::query!(Record filter .domain_id == #domain_id)
                .exec(&mut self.db)
                .await?;
            if existing.iter().any(|r| {
                crate::db::record_owner_name(r) == record.name
                    && r.record_type == record.record_type
                    && r.value == record.value
            }) {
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
}
