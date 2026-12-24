use crate::db::RecordDTO;
use crate::services::BootMode;
use config::{Config as ConfigLoader, ConfigError, Environment, File};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;

/// A config-level mailbox entry. Can be a bare address string or a table that
/// additionally sets a forward target.
///
/// ```toml
/// # store-only:
/// mailboxes = ["user@example.com"]
///
/// # with forward target:
/// mailboxes = [
///     "user@example.com",
///     { id = "user2@example.com", forward_to = "user2@gmail.com" }
/// ]
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum MailboxEntry {
     /// `"user@example.com"` — store-only, no forward target.
     Simple(String),
     /// `{ id = "user@example.com", forward_to = "user@gmail.com" }` — with an
     /// optional external forward target. `forward_to` defaults to `None`.
     Detailed { id: String, #[serde(default)] forward_to: Option<String> },
}

impl MailboxEntry {
      /// The bare address of this mailbox entry.
    pub fn address(&self) -> &str {
        match self {
            MailboxEntry::Simple(s) => s,
            MailboxEntry::Detailed { id, .. } => id,
          }
      }
      /// The forward target if set, or `None` for store-only entries.
    pub fn forward_to(&self) -> Option<&str> {
        match self {
            MailboxEntry::Simple(_) => None,
            MailboxEntry::Detailed { forward_to, .. } => forward_to.as_deref(),
          }
     }
}

/// What a seed entry does when its row already exists — the
/// `ON CONFLICT`-style policy knob (SQL's `DO UPDATE` / `DO NOTHING`
/// analogue), set once at the top level of `zonemail.toml` and applied
/// uniformly to every item seeded from the config: domains/zones, mailboxes,
/// and DNS records.
///
/// One contract, no per-item exceptions:
///
/// 1. A MISSING row is created, in both modes.
/// 2. An EXISTING row that differs from the config: `warning` (the default)
///    leaves it untouched and logs the differing fields as a boot `WARN`;
///    `update` overwrites the config-declared fields from the config.
///    Identical state is a silent no-op in both modes.
/// 3. Seeding never DELETES, and fields the config does not declare are
///    never touched — in either mode. A changed KEY field (a domain name, a
///    mailbox address, a record's owner name/type/value) is a different row —
///    the seed creates it and the old row survives, in both modes.
///
/// The config-declared (drift-comparable) fields per entity: a mailbox's
/// `forward_to` — only when the entry declares it (the detailed form with an
/// explicit `forward_to`; the bare-string form expresses no opinion and never
/// clears a stored target) — and a record's `ttl`. Domains/zones declare
/// nothing beyond their name (SOA parameters are derived defaults), so an
/// existing domain/zone is a no-op in both modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OnConflict {
    /// The config file is authoritative: an existing row's config-declared
    /// fields are overwritten from the config on every boot.
    Update,
    /// The existing row wins: left untouched, and config drift is logged as a
    /// boot `WARN` naming the differing fields. The default.
    #[default]
    Warning,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub host: String,
    pub dns: u16,
    pub smtp: u16,
    pub api: u16,
    pub database_url: String,
    pub domains: Vec<String>,
    pub records: Vec<RecordDTO>,
    pub mailboxes: Vec<MailboxEntry>,
    /// Seed-data conflict policy (the top-level `on_conflict` key): what
    /// happens when a row declared in `domains`/`records`/`mailboxes` already
    /// exists. `"warning"` (default) leaves existing rows untouched and logs
    /// drift at boot; `"update"` makes the config file authoritative.
    /// See [`OnConflict`].
    pub on_conflict: OnConflict,
      /// Which controllable listeners to bring up at boot
      /// (`full`/`api`/`smtp`/`dns`/`off`). `None` means "use the default",
      /// which is `full` (API + inbound SMTP + DNS) — the historical always-on
      /// behaviour. The HTTP API can override this at runtime.
    #[serde(default)]
    pub mode: Option<BootMode>,
    /// Curated protocol-level debug logging (see `crate::telemetry`). When
    /// true, the tracing filter gains targeted directives: DNS query/response
    /// traces, inbound SMTP session + envelope events, outbound delivery,
    /// auth condition evaluations, provider RRSet operations, and hickory
    /// server/resolver at debug. `RUST_LOG` remains the base and still
    /// composes. Never logs message bodies, `Authorization` headers, AUTH
    /// challenges, or key material — but envelope metadata (peers, qnames,
    /// MAIL FROM/RCPT TO) does: a troubleshooting switch, not a production
    /// posture. Env: `ZONEMAIL__PROTOCOL_DEBUG`.
    #[serde(default)]
    pub protocol_debug: bool,
    #[serde(default)]
    pub auth: AuthConfig,
    /// Per-client HTTP API rate limiting (`[rate_limit]`).
    #[serde(default)]
    pub rate_limit: RateLimitConfig,
    /// TLS settings for the inbound SMTP path: STARTTLS on the plaintext `smtp` port
    /// and an optional implicit-TLS (SMTPS) listener. Absent by default — an
    /// empty `[smtp_tls]` (or its omission) is exactly today's clear-text `:25`
    /// behaviour. See [`SmtpTlsConfig`].
      #[serde(default)]
    pub smtp_tls: SmtpTlsConfig,
     /// Outbound delivery posture: TLS posture + an optional fixed submission
     /// relay + credentials. Absent by default — omitting `[outbound]` is
     /// exactly today's clear-text, unauthenticated MX-to-MX handoff on
     /// `submission_port` (`:25`). See [`OutboundTransport`].
     #[serde(default)]
    pub outbound: OutboundTransport,
    /// DKIM signing of outbound mail ([`DkimConfig`]). Inert without
    /// `[[dkim.keys]]` entries.
    #[serde(default)]
    pub dkim: DkimConfig,
    /// External DNS providers the mail-records endpoint can push to
    /// ([[DnsProviderEntry]]). Empty by default — only `provider =
    /// "internal"` (zonemail's own DNS) is available until one is registered.
    #[serde(default)]
    pub dns_providers: Vec<DnsProviderEntry>,
    /// DNS server posture: AXFR allowlist, concurrency bound, per-source rate
    /// limiting, optional TSIG. Absent by default — loopback-only AXFR, 256
    /// concurrent handlers, 100 req/s per source. See [`DnsConfig`].
    /// (Field is `dns_server` in TOML: the bare `dns` key is the DNS port.)
    #[serde(default, rename = "dns_server")]
    pub dns_config: DnsConfig,
    /// DNS-over-TLS (DoT, 853) / DNS-over-HTTPS (DoH) settings. Absent by
    /// default — plaintext UDP+TCP only. See [`DnsTlsConfig`].
    #[serde(default)]
    pub dns_tls: DnsTlsConfig,
    /// DNSSEC signing settings. Disabled by default; unsigned zones keep
    /// working when `enabled` is false. See [`DnssecConfig`].
    #[serde(default)]
    pub dnssec: DnssecConfig,
    /// DNS migration settings ([`MigrationConfig`]) backing
    /// `POST /domains/{id}/migrate`.
    #[serde(default)]
    pub migration: MigrationConfig,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            host: "0.0.0.0".to_string(),
            dns: 53,
            smtp: 25,
            api: 8081,
            database_url: "turso:zonemail.db".to_string(),
            domains: Vec::new(),
            records: Vec::new(),
            mailboxes: Vec::new(),   // Vec<MailboxEntry> is empty by default
            on_conflict: OnConflict::default(),
            mode: None,            // default BootMode (full) applied via resolved_mode()
            protocol_debug: false,
            auth: AuthConfig::default(),
            rate_limit: RateLimitConfig::default(),
             smtp_tls: SmtpTlsConfig::default(),
             outbound: OutboundTransport::default(),
            dkim: DkimConfig::default(),
            dns_providers: Vec::new(),
            dns_config: DnsConfig::default(),
            dns_tls: DnsTlsConfig::default(),
            dnssec: DnssecConfig::default(),
            migration: MigrationConfig::default(),
         }
    }
}

impl Config {
    pub fn load() -> Result<Self, ConfigError> {
        let builder = ConfigLoader::builder()
            // 1. Optional config file (if it doesn't exist, it's ignored)
            .add_source(File::with_name("zonemail").required(false))
            // 2. Environment variable overrides (e.g., ZONEMAIL_SMTP=25)
            .add_source(Environment::with_prefix("ZONEMAIL").separator("__"));

        // Build and deserialize. If fields are missing in the file/env,
        // Serde falls back cleanly to values defined in `Config::default()`.
        let settings = builder.build()?;
        settings.try_deserialize()
    }
    pub fn api_addr(&self) -> Result<SocketAddr, std::net::AddrParseError> {
        format!("{}:{}", self.host, self.api).parse()
    }

    pub fn smtp_addr(&self) -> Result<SocketAddr, std::net::AddrParseError> {
        format!("{}:{}", self.host, self.smtp).parse()
    }

    pub fn dns_addr(&self) -> Result<SocketAddr, std::net::AddrParseError> {
        format!("{}:{}", self.host, self.dns).parse()
    }

    /// The boot mode to start with: an explicit `mode` if set, else the default
    /// (`full` = API + SMTP + DNS). This is the historical always-on behaviour.
    pub fn resolved_mode(&self) -> BootMode {
        self.mode.unwrap_or_default()
    }
}

// ===========================================================================
// API authentication & authorization
//
// When `auth.enabled` is `true` (the default), every request to the HTTP API
// must carry a JWT that (a) verifies against the configured key material,
// (b) satisfies every `[[auth.conditions]]` claim constraint, and (c) carries
// roles — read from the `roles_claim` path — the BUILT-IN resource-scoped
// catalog (`crate::auth::policy::BUILTIN_ROLES`) allows for the route. Boot
// fails closed when enabled without key material. `auth.enabled = false`
// makes the API fully open — local/dev only.
// ===========================================================================

/// One claim condition on a decoded JWT: `claim` (a literal JSON path, dotted
/// for nesting) must satisfy exactly one operator.
///
/// Conditions are validation constraints — ALL must hold (AND) for the token
/// to be accepted, or it is rejected 401. They are not authorization:
/// permissions come from the token's roles and the built-in catalog.
///
/// ```toml
/// [[auth.conditions]]
/// claim = "iss"
/// equals = "http://auth.local:8080"      # scalar: exact match
///
/// [[auth.conditions]]
/// claim = "aud"
/// equals = ["auth.local", "mail.local"] # list: the claim (or ANY element
///                                       # of an array claim) must equal one
///
/// [[auth.conditions]]
/// claim = "typ"
/// exists = true                         # presence (non-null) only
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthCondition {
    /// Literal claim path as it appears in the JWT; dotted for nested claims
    /// (e.g. `realm_access.roles`).
    pub claim: String,
    /// Accepted value(s): one string, or a list of alternatives. Passes when
    /// the claim's string form — or the string form of ANY element, when the
    /// claim is an array — equals one of these. Numbers/bools compare in
    /// canonical string form (`300`, `true`).
    #[serde(default, deserialize_with = "deserialize_str_or_list")]
    pub equals: Vec<String>,
    /// The claim must be present and non-null.
    #[serde(default)]
    pub exists: bool,
}

/// Top-level authentication/authorization configuration. Every field is
/// `#[serde(default)]`; a config with no `[auth]` table is therefore
/// *enabled* (with no key material), and boot fails closed until key
/// material is configured — see `AuthService::build`. Authorization needs
/// no configuration: roles are the built-in catalog in
/// `crate::auth::policy::BUILTIN_ROLES`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AuthConfig {
      /// Master switch. `true` (default) => every governed route requires a
      /// valid bearer JWT; `false` => the guard is a pure pass-through and the
      /// API is fully open. Only set `false` for local/dev use.
    pub enabled: bool,

      /// DEPRECATED: expected `iss` claim. Compiled at build time into an
      /// `iss` condition (with a boot WARN) — migrate to `[[auth.conditions]]`.
    pub issuer: Option<String>,
      /// DEPRECATED: expected `aud` value(s). Compiled at build time into an
      /// `aud` condition (with a boot WARN) — migrate to `[[auth.conditions]]`.
      #[serde(default, deserialize_with = "deserialize_str_or_list")]
    pub audience: Vec<String>,
      /// Clock skew (seconds) tolerated for `exp`/`nbf`. Default 30.
    pub clock_skew_secs: u64,
      /// Where the role list lives in the token: a literal claim path (dotted
      /// paths allowed), value a string or an array. Matched case-insensitively
      /// against the built-in catalog; unknown names are denied. Default
      /// `"roles"` (janux, Azure AD, …). Keycloak: `"realm_access.roles"`.
    #[serde(default = "default_roles_claim")]
    pub roles_claim: String,
      /// Claim conditions every token must satisfy (AND semantics). Empty =
      /// no claim constraints beyond signature/expiry/algorithm.
    #[serde(default)]
    pub conditions: Vec<AuthCondition>,
      /// Resource names that stay open regardless of `enabled`, matched against the
      /// governed resource of a route. `"health"` and `"doc"` are public by default.
    pub public: Vec<String>,
      /// Where the verification key material comes from.
    pub keys: KeyConfig,
}

fn default_roles_claim() -> String {
    "roles".to_string()
}

/// Serde helper: accept both `foo = "bar"` (bare string) and
/// `foo = ["bar", "baz"]` (array), normalising to `Vec<String>`.
#[derive(serde::Deserialize)]
#[serde(untagged)]
enum OneOrManyStrings {
    Single(String),
    Many(Vec<String>),
}

fn deserialize_str_or_list<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
      where
        D: serde::Deserializer<'de>,
   {
        match OneOrManyStrings::deserialize(deserializer)? {
             OneOrManyStrings::Single(s) => Ok(vec![s]),
             OneOrManyStrings::Many(v) => Ok(v),
        }
   }

impl Default for AuthConfig {
    fn default() -> Self {
        AuthConfig {
            enabled: true,
            issuer: None,
            audience: Vec::new(),
            clock_skew_secs: 30,
            roles_claim: default_roles_claim(),
            conditions: Vec::new(),
            public: AuthConfig::default_public(),
            keys: KeyConfig::default(),
        }
     }
}

impl AuthConfig {
      /// The resources that stay public by default. Exposed for testing and as the
      /// fallback the guard uses when config omits `public`. `dkim` is public
      /// because `GET /dkim/{domain}/public-key` serves key material that DNS
      /// publishes world-readable anyway.
    pub fn default_public() -> Vec<String> {
      ["health", "doc", "metrics", "dkim"].into_iter().map(String::from).collect()
     }
}

/// Where verification key material comes from and how it is kept fresh.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct KeyConfig {
      /// The key source. Exactly one applies, selected by this field.
    pub kind: KeysKind,

      /// - `kind = "secret"`: a literal HMAC secret. Prefer `secret_b64` or, to
      ///   keep the secret out of the config file, `secret_env` (the *name* of an
      ///   environment variable that holds the secret).
    pub secret: Option<String>,
     /// Base64-encoded HMAC secret, alternative to `secret`.
    pub secret_b64: Option<String>,
      /// Name of the environment variable holding the HMAC secret.
    pub secret_env: Option<String>,

      /// - `kind = "jwks"`: an inline JWKS (`JWK` set object) written directly in
      ///   the config. A key *set* with `kid`s, evaluated locally.
    pub jwks: Option<serde_json::Value>,

      /// - `kind = "jwks_remote"`: a URL serving a JWKS to fetch & refresh, e.g.
      ///   `"https://janux.example.com/.well-known/jwks.json"`.
    pub jwks_url: Option<String>,
      /// - `kind = "issuer"`: an auth-server issuer base URL; zonemail discovers
      ///   the JWKS via the standard OIDC discovery document (or a direct
      ///   `jwks_path`), e.g. `"https://janux.example.com"`.
    pub issuer: Option<String>,
      /// Override of the discovery document path. Default
      /// `/.well-known/openid-configuration`.
    pub discovery_path: Option<String>,
      /// A direct JWKS path on the issuer, bypassing discovery when set, e.g.
      /// `".well-known/jwks.json"`.
    pub jwks_path: Option<String>,

      /// Credential presented *to the auth server* (not to zonemail callers) so
      /// zonemail can pull a protected JWKS/discovery. Sent in `janux_auth_header`
      /// (`Authorization` by default); wrapped as `"Bearer ..."` when `janux_bearer`.
    pub janux_token: Option<String>,
      /// Header used to present `janux_token`. Default `"Authorization"`.
    pub janux_auth_header: Option<String>,
      /// Wrap `janux_token` as a `Bearer` credential. Default `true`.
#[serde(default = "default_janux_bearer")]
    pub janux_bearer: bool,

      /// Background refresh cadence for remote key material. Default 300s.
#[serde(default = "default_refresh_interval_secs")]
    pub refresh_interval_secs: u64,
      /// How long a fetched key set is trusted via an on-demand refetch after a
      /// cache miss. Default 300s.
#[serde(default = "default_cache_ttl_secs")]
    pub cache_ttl_secs: u64,
      /// When `true` (default), a remote fetch failure with an empty key cache
      /// denies the request (fail-closed). When `false`, it stays open
      /// (fail-open) until a key set is available.
#[serde(default = "default_fail_closed")]
    pub fail_closed: bool,

      /// Allowed signature algorithms, e.g. `["RS256"]`, `["HS256"]`,
      /// `["ES256", "ES384"]`. A token whose declared algorithm is not in this set
      /// is rejected -- this blocks the `alg=none` and HS<->RS confusion attacks.
    /// When empty the default for the chosen `kind` is used.
    pub algorithms: Vec<String>,
}

impl KeyConfig {
      /// Default per-key-source algorithm allow-list. Symmetric `secret` => HS256;
      /// every key-*set* source => the common RS/ES asymmetric set.
    pub fn default_algorithms(&self) -> Vec<String> {
        match self.kind {
            KeysKind::Secret => vec!["HS256".to_string()],
             _ => vec!["RS256".to_string(), "ES256".to_string()],
        }
     }
}

/// Default per-field values for the `KeyConfig` serde-missing fields; mirrored
/// by the per-field `#[serde(default = ...)]` so a partial `[keys]` table yields
/// the same secure values as an absent one.
const DEFAULT_JANUX_BEARER: bool = true;
const DEFAULT_CACHE_TTL_SECS: u64 = 300;
const DEFAULT_REFRESH_INTERVAL_SECS: u64 = 300;
const DEFAULT_FAIL_CLOSED: bool = true;

fn default_janux_bearer() -> bool { DEFAULT_JANUX_BEARER }
fn default_cache_ttl_secs() -> u64 { DEFAULT_CACHE_TTL_SECS }
fn default_refresh_interval_secs() -> u64 { DEFAULT_REFRESH_INTERVAL_SECS }
fn default_fail_closed() -> bool { DEFAULT_FAIL_CLOSED }

impl Default for KeyConfig {
    fn default() -> Self {
        KeyConfig {
            kind: KeysKind::default(),
            secret: None,
            secret_b64: None,
            secret_env: None,
            jwks: None,
            jwks_url: None,
            issuer: None,
            discovery_path: None,
            jwks_path: None,
            janux_token: None,
            janux_auth_header: None,
            janux_bearer: DEFAULT_JANUX_BEARER,
            refresh_interval_secs: DEFAULT_REFRESH_INTERVAL_SECS,
            cache_ttl_secs: DEFAULT_CACHE_TTL_SECS,
            fail_closed: DEFAULT_FAIL_CLOSED,
            algorithms: Vec::new(),
          }
      }
}

/// Which kind of key material the verifier uses. Exactly one applies, selected by
/// this field on [`KeyConfig`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum KeysKind {
      /// A single symmetric HMAC secret (`secret`/`secret_b64`/`secret_env`).
      #[default]
    Secret,
      /// An inline JWKS key set carried in the config file.
    Jwks,
      /// A JWKS fetched at runtime from `jwks_url` and periodically refreshed.
    JwksRemote,
      /// An OIDC-style auth-server issuer URL; JWKS is discovered at runtime.
    Issuer,
}

impl std::str::FromStr for KeysKind {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
              "secret" => Ok(KeysKind::Secret),
              "jwks" => Ok(KeysKind::Jwks),
              "jwks_remote" | "remote" => Ok(KeysKind::JwksRemote),
              "issuer" | "oidc" => Ok(KeysKind::Issuer),
            other => Err(format!(
                  "unknown auth keys.kind '{other}'; expected one of secret|jwks|jwks_remote|issuer"
              )),
       }
     }
}


// ===========================================================================
// DKIM outbound signing ([dkim])
//
// RFC 6376 signing of every outbound message, applied in the delivery worker
// (`crate::send::deliver_hosts`) — see `crate::dkim` for the pipeline. Keys
// are per sending domain (`d=` = the From header's domain, keeping the
// signature DMARC-aligned); the public half is published as a TXT record —
// seeded into zones zonemail itself serves, logged for third-party DNS.
// Inert by default in effect: with no `[[dkim.keys]]` entries nothing is
// signed and no key is ever generated.
// ===========================================================================

/// One `[[dkim.keys]]` entry: the signing key for a single sending domain.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DkimKeyConfig {
    /// The signing domain (`d=` tag). Matched case-insensitively against the
    /// From header domain of outbound messages.
    pub domain: String,
    /// PKCS#8 PEM private key (the same shape as `[smtp_tls]`). Omitted ⇒
    /// `<key_dir>/<domain>.pem`; a file that does not exist is generated
    /// (RSA-2048) and persisted there on first use. A file that exists but
    /// will not parse is an error — it is never silently replaced.
    #[serde(default)]
    pub key_path: Option<String>,
    /// Selector (`s=` tag), the `<selector>._domainkey` DNS label prefix.
    /// Omitted ⇒ the global `[dkim] selector`.
    #[serde(default)]
    pub selector: Option<String>,
}

/// `[dkim]` — DKIM signing of outbound mail. Every field defaults; an absent
/// table means "no DKIM keys configured", which is inert (mail flows unsigned,
/// exactly as before the feature existed).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DkimConfig {
    /// Master switch. `true` by default — harmless while no `[[dkim.keys]]`
    /// entries exist, and once they do, signing is what you asked for.
    pub enabled: bool,
    /// Default selector (`s=` tag) for keys that do not set their own.
    pub selector: String,
    /// Directory for auto-generated keys (`<key_dir>/<domain>.pem` when a
    /// key entry omits `key_path`). Mount it as a volume in containers:
    /// losing the private key orphans every published TXT record.
    pub key_dir: String,
    /// Fail boot when a configured key is missing/unreadable, instead of WARN
    /// + sending that domain's mail unsigned.
    pub strict: bool,
    /// Seed the public TXT record into zones zonemail itself serves. Domains
    /// whose DNS lives elsewhere are only logged (zonemail cannot publish
    /// into a third-party provider).
    pub publish: bool,
    /// One entry per sending domain.
    pub keys: Vec<DkimKeyConfig>,
}

impl Default for DkimConfig {
    fn default() -> Self {
        DkimConfig {
            enabled: true,
            selector: "zonemail".to_string(),
            key_dir: "dkim".to_string(),
            strict: false,
            publish: true,
            keys: Vec::new(),
        }
    }
}

// ===========================================================================
// DNS provider registry ([[dns_providers]])
//
// External DNS zones that `POST /domains/{id}/mail-records` can push the mail
// bundle to, alongside zonemail's own DNS (`provider = "internal"`). The
// engine is `dns-update` (Stalwart Labs): idempotent RRSet operations across
// ~70 providers, so one integration covers Cloudflare, Contabo, RFC 2136 and
// friends. The registry is CONFIG-ONLY by design — provider registration and
// credentials are operator decisions (env-var references, never values), and
// nothing about it is reachable through the API.
// ===========================================================================

/// One `[[dns_providers]]` entry: a named external DNS target. `name` is what
/// `POST /domains/{id}/mail-records` takes as `provider`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsProviderEntry {
    /// Registry name referenced by the `provider` field of the mail-records
    /// endpoint (and unique across entries).
    pub name: String,
    /// The provider kind + its credentials, flattened into the entry.
    #[serde(flatten)]
    pub kind: DnsProviderKind,
}

/// The supported provider kinds. Each carries the environment-variable NAMES
/// of its credentials (the values are read at build time — a secret never
/// lives in the config file).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DnsProviderKind {
    /// A Cloudflare zone. The API token needs `Zone · DNS · Edit` for the
    /// domain's zone.
    Cloudflare {
        /// Env var holding the Cloudflare API token.
        api_token_env: String,
    },
    /// A Contabo DNS zone (Cloud VPS/VDS DNS). Four credentials from
        // the Contabo control panel (api.contabo.com); the adapter handles
    /// the OAuth2 password grant and token refresh.
    Contabo {
        /// Env var holding the Contabo Client ID.
        client_id_env: String,
        /// Env var holding the Contabo Client Secret.
        client_secret_env: String,
        /// Env var holding the API user (the control-panel email).
        api_user_env: String,
        /// Env var holding the API password.
        api_password_env: String,
    },
}


// ===========================================================================
// DNS migration ([migration])
//
// Backs `POST /domains/{id}/migrate` (see `crate::migrate` and
// `docs/DNS_MIGRATION.md`). The only knob is the instance's public
// nameserver identity — the NS values the cutover instructions tell the
// operator to set at the registrar. Out-of-bailiwick nameservers (e.g.
// `ns1.zonemail.example`) need no glue records and are preferred.
// ===========================================================================

/// DNS migration settings. Every field defaults, so an absent `[migration]`
/// table is valid: with no `public_nameservers`, the cutover instructions fall
/// back to derived in-bailiwick `ns1.<domain>`/`ns2.<domain>` placeholders and
/// warn the operator to configure real nameservers.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct MigrationConfig {
    /// The nameservers to delegate the domain to after migration — what
    /// `POST /domains/{id}/migrate` reports as `cutover.nameservers_to_set`.
    /// Empty (default) ⇒ derived `ns1.<domain>`/`ns2.<domain>` placeholders
    /// (with a glue/in-bailiwick warning).
    pub public_nameservers: Vec<String>,
}


// ===========================================================================
// HTTP API rate limiting ([rate_limit])
//
// A per-client token bucket in front of the REST API. Enabled by default with
// generous limits; excess traffic is shed with `429 Too Many Requests` before
// any route handler — and before JWT verification — runs. See
// `crate::rate_limit` for the enforcement point.
// ===========================================================================

/// Per-client HTTP API rate limiting. Every field defaults, so an absent
/// `[rate_limit]` table is the same as the defaults below: on, 100 req/s per
/// client with a burst of 200.
///
/// ```toml
/// [rate_limit]
/// enabled = true               # master switch; false = pure pass-through
/// per_sec = 100                # token refill rate per client (requests/second)
/// burst = 200                  # per-client token-bucket capacity
/// trust_forwarded_for = false  # key by X-Forwarded-For (trusted proxies only)
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct RateLimitConfig {
    /// Master switch. `true` (default) => enforce the per-client token bucket;
    /// `false` => the guard is a pure pass-through (zero behaviour change).
    pub enabled: bool,
    /// Token refill rate per client (requests/second). Mirrors the DNS
    /// `[dns_server] rate_limit_per_sec` knob.
    pub per_sec: u32,
    /// Per-client token-bucket capacity (burst). Mirrors the DNS
    /// `[dns_server] rate_limit_burst` knob.
    pub burst: u32,
    /// Identify clients by the leftmost parseable `X-Forwarded-For` hop
    /// (then `X-Real-IP`) instead of the direct connection peer.
    ///
    /// **Only** enable this behind a trusted proxy that rewrites these headers:
    /// a client that can reach the API directly would otherwise spoof its way
    /// past the limiter by rotating `X-Forwarded-For` values.
    pub trust_forwarded_for: bool,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            per_sec: 100,
            burst: 200,
            trust_forwarded_for: false,
        }
    }
}

// ===========================================================================
// Inbound SMTP transport security (STARTTLS + SMTPS)
//
// These augment the plain `smtp` port with an optional implicit-TLS listener and
// the STARTTLS behaviour. Every field defaults, so an absent `[smtp_tls]` table
// is byte-for-byte the historical clear-text `:25` behaviour.
// ===========================================================================

/// STARTTLS behaviour advertised on the plaintext SMTP listener.
///
/// Maps onto `smtpd`'s `TlsMode`:
/// - `None` -> `TlsMode::Disabled` (no TLS; the historical default).
/// - `Optional` -> `TlsMode::Explicit` (advertise STARTTLS; clear-text still permitted
///   as an anti-relay-hardening default; RFC 3207 interoperable with every MTA).
/// - `Required` -> `TlsMode::Required` (STARTTLS mandatory: `MAIL`/`RCPT`/`DATA` are
///   rejected until after a TLS handshake).

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum StartTlsMode {
      /// No STARTTLS on the plaintext listener; mail is exchanged in the clear.
      #[default]
    None,
      /// Advertise `STARTTLS`; the client *may* upgrade, but clear-text commands
      /// remain permitted.
    Optional,
      /// Advertise `STARTTLS` and require it — no clear-text `MAIL`/`RCPT`/`DATA`.
     Required,
}

/// Where the SMTP TLS certificate + key come from. `Files` is implemented;
/// `Acme` is a documented, fail-fast stub for the planned DNS-01 issuance stage
/// (which will reuse zonemail's own authoritative DNS server as the challenge
/// provider). Selecting `Acme` today returns a hard error at load.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CertSource {
      /// Load a certificate + key from on-disk PEM files. The key must be a
      /// PKCS#8 PEM (`-----BEGIN PRIVATE KEY-----`), e.g. the output of
      /// `openssl genpkey` or a typical ACME/Let's Encrypt issuance.
    Files {
          /// Path to the leaf certificate, plus any intermediate chain certs
          /// concatenated after it, in PEM.
        cert_path: String,
          /// Path to the PKCS#8 PEM private key.
        key_path: String,
      },
      /// (Planned) issue and renew automatically via ACME DNS-01 through
      /// zonemail's own DNS server. Not implemented in this stage; every field is
      /// optional so the table can be pre-written, but selecting it fails at load.
     Acme {
          /// ACME CA directory URL, e.g.
          /// `"https://acme-v02.api.letsencrypt.org/directory"`.
          #[serde(default)]
        acme_server: Option<String>,
          /// Path to the ACME account key (JWK/JWS signing material).
          #[serde(default)]
        account_key_path: Option<String>,
          /// Domain whose `_acme-challenge` TXT record is published for DNS-01.
          #[serde(default)]
        dns_domain: Option<String>,
      },
}

/// TLS settings that augment the plain `smtp` port and optionally add an
/// implicit-TLS (SMTPS) listener.
///
/// ```toml
/// # Optional STARTTLS on :25 + an implicit-TLS (SMTPS) listener on :465.
/// [smtp_tls]
/// mode = "optional"
/// smtps_port = 465
/// cert_source = { kind = "files", cert_path = "/etc/zonemail/cert.pem", key_path = "/etc/zonemail/key.pem" }
/// ```
///
/// `cert_source` is required whenever `mode` is not `none` or `smtps_port` is
/// non-zero. When `None`, the whole SMTP path runs in the clear exactly as before.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct SmtpTlsConfig {
      /// STARTTLS behaviour on the plaintext `smtp` listener.
     pub mode: StartTlsMode,
       /// Implicit-TLS (SMTPS) listener port. `0` (default) disables it.
   pub smtps_port: u16,
        /// Where the cert + key come from. Used whenever `mode` is not `none` or
        /// `smtps_port` is non-zero.
       pub cert_source: Option<CertSource>,
}

impl SmtpTlsConfig {
     /// Whether any TLS listener needs a certificate identity (i.e. STARTTLS is
     /// advertised, or a SMTPS listener is configured).
    pub fn needs_cert(&self) -> bool {
        self.mode != StartTlsMode::None || self.smtps_port != 0
      }

     /// Whether the implicit-TLS (SMTPS) listener is configured to come up.
   pub fn smtps_enabled(&self) -> bool {
        self.smtps_port != 0
      }

       /// The SMTPS (implicit-TLS) bind address for the host in use, or `None`
      /// when SMTPS is disabled.
    pub fn smtps_addr(&self, host: &str) -> Option<std::net::SocketAddr> {
        if !self.smtps_enabled() {
            return None;
           }
        format!("{host}:{}", self.smtps_port).parse().ok()
       }

       /// Build the shared TLS identity from the configured [`CertSource`].
      ///
      /// Returns `Ok(None)` when no cert material is needed (`mode = none` and
      /// SMTPS disabled), or the ACME stub is selected (a not-yet-implemented
      /// error). The `Files` source reads both PEM files and builds a
      /// `native_tls::Identity`, failing fast with a descriptive error on any
      /// load/parse problem so a misconfiguration surfaces at boot rather than at
      /// the first inbound handshake.
    pub fn identity(&self) -> Result<Option<native_tls::Identity>, String> {
        // The ACME source is a deliberate, fail-fast stub: we don't silently fall
        // back to no-TLS when a user asked for ACME.
        if matches!(self.cert_source.as_ref(), Some(CertSource::Acme { .. })) {
            return Err(
                "smtp_tls cert_source 'acme' is not yet implemented; ACME/DNS-01 issuance is a planned feature".to_string(),
             );
        }
        if !self.needs_cert() {
            return Ok(None);
        }
        let cert_source = self.cert_source.as_ref().ok_or_else(|| {
            "smtp_tls requires a `cert_source` when `mode` is not `none` or `smtps_port` is non-zero".to_string()
   })?;
        let cert_source = match cert_source {
            CertSource::Files { cert_path, key_path } => {
                (cert_path.clone(), key_path.clone())
              }
              CertSource::Acme { .. } => {
                  return Err(
                      "smtp_tls cert_source 'acme' is not yet implemented".to_string()
                      );
              }
          };
        let (cert_path, key_path) = cert_source;
        let cert = std::fs::read(&cert_path).map_err(|e| {
             format!("failed to read smtp_tls cert '{cert_path}': {e}")
         })?;
        let key = std::fs::read(&key_path).map_err(|e| {
             format!("failed to read smtp_tls key '{key_path}': {e}")
         })?;
        native_tls::Identity::from_pkcs8(&cert, &key).map(Some).map_err(|e| {
             format!(
                 "failed to build TLS identity from '{cert_path}'/'{key_path}': {e} (key must be PKCS#8 PEM)"
             )
        })
      }
}


// ===========================================================================
// Outbound delivery
//
// The outbound counter-part of inbound's `[smtp_tls]`: `[outbound]` controls how
// zonemail *sends* — the TLS posture of the SMTP connection and an optional
// fixed submission relay (the production norm) instead of per-recipient MX.
// ===========================================================================

/// TLS/security posture for the **outbound** SMTP connection.
///
/// Maps onto `lettre`'s `Tls` selection: `Plain` is `Tls::None` (the current,
/// clear-text, zero-cost default), `Opportunistic`/`Required` are STARTTLS
/// (`Tls::Opportunistic`/`Tls::Required`), and `Implicit` is SMTPS
/// (`Tls::Wrapper`, conventionally port `465`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutboundTlsMode {
       /// Plaintext connection only. `Tls::None` — the default and the historical
       /// behaviour.
       #[default]
    Plain,
       /// Advertise and use `STARTTLS` when the peer supports it, otherwise fall
       /// back to plaintext. `Tls::Opportunistic`; exposed because the design
       /// asks for STARTTLS support, but MITM-risky — for testing/dev only.
    Opportunistic,
       /// Require a `STARTTLS` upgrade before any mail is transmitted; the attempt
       /// fails when the peer cannot TLS. `Tls::Required`; MITM-safe.
    Required,
       /// Implicit TLS from connect — SMTPS, conventionally port `465`.
       /// `Tls::Wrapper`.
    Implicit,
}

/// A fixed upstream submission relay. When set, outbound is handed to this one
/// host instead of doing a per-recipient MX lookup — the classic `submission`
/// (`:587`, STARTTLS + AUTH) or `smtps` (`:465`, implicit TLS) on a provider.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct OutboundRelay {
       /// Relay hostname, e.g. `"smtp.example.com"`.
    pub host: Option<String>,
       /// Port dialed on the relay. `0` ⇒ use the worker's `submission_port`.
#[serde(default)]
    pub port: u16,
       /// AUTH username. When present, SMTP `AUTH` is used (PLAIN).
      #[serde(default)]
    pub user: Option<String>,
       /// Inline AUTH password. Prefer
       /// [`password_env`](Self::password_env) to keep it out of the config file.
      #[serde(default)]
    pub password: Option<String>,
       /// Name of the process environment variable holding the AUTH password.
      #[serde(default)]
    pub password_env: Option<String>,
}

impl OutboundRelay {
       /// Whether this relay is actually usable (a host was given).
    pub fn is_configured(&self) -> bool {
        self.host.is_some()
       }

       /// Resolved AUTH credentials: the `user` paired with the password from
       /// `password_env` (preferred) or `password`, or `None` when AUTH is not
       /// configured. The env var is read at delivery time so a rotated secret
       /// doesn't require a restart.
    pub fn credentials(&self) -> Option<(String, String)> {
        let user = self.user.clone()?;
        let pass = if let Some(env) = &self.password_env {
            std::env::var(env).ok()?
       } else {
        self.password.clone()?
       };
      Some((user, pass))
     }
}

/// Outbound transport + security configuration — the outbound counter-part of
/// inbound's [`SmtpTlsConfig`].
///
/// ```toml
/// [outbound]
/// tls = "required"     # STARTTLS mandatory before any mail is sent
/// insecure = false     # accept untrusted peer certs — dev/localhost only
/// relay = { host = "smtp.example.com", port = 587, user = "postmaster",
///            password_env = "ZONEMAIL_SMTP_PASS" }
/// ```
///
/// Omitting `[outbound]` (or leaving `tls = "plain"` with no `relay`) yields
/// exactly today's behaviour: a clear-text, unauthenticated MX-to-MX handoff on
/// `submission_port` (`:25` by default).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct OutboundTransport {
       /// TLS posture of the outbound connection. `plain` keeps it clear-text.
       #[serde(default)]
    pub tls: OutboundTlsMode,
      /// Port dialed on a recipient MX host (or on a relay whose `port` is 0).
      /// `0` (the default) means "unset" and the worker falls back to 25.
      /// Set e.g. `587` for STARTTLS submission or `465` for SMTPS; a relay's
      /// own `port`, when non-zero, still wins over this.
      #[serde(default)]
    pub submission_port: u16,
       /// Route everything through one fixed upstream relay instead of
       /// per-recipient MX lookup. `None` (default) ⇒ MX-to-MX, the historical
       /// path.
      #[serde(default)]
    pub relay: Option<OutboundRelay>,
       /// Accept peer certificates that fail verification (trust and/or
       /// hostname). **Dev/localhost only** — never `true` in production.
      #[serde(default)]
    pub insecure: bool,
}

impl OutboundTransport {
       /// Whether any TLS is requested on the outbound connection at all.
    pub fn tls_enabled(&self) -> bool {
        self.tls != OutboundTlsMode::Plain
       }

       /// Whether a fixed submission relay is actually configured (a host given).
    pub fn relay_configured(&self) -> bool {
      self.relay.as_ref().is_some_and(OutboundRelay::is_configured)
       }

      /// The port the worker should dial when no relay `port` overrides it:
      /// the configured `submission_port`, or 25 when it is unset (0).
    pub fn resolved_submission_port(&self) -> u16 {
        if self.submission_port == 0 { 25 } else { self.submission_port }
    }
}

// ===========================================================================
// DNS server posture ([dns])
// ===========================================================================

/// TSIG shared-secret authentication for AXFR/IXFR (RFC 8945). When set,
/// zone transfers require a correctly signed request from a listed peer;
/// when unset, transfers are restricted to the `axfr_allowed_ips` allowlist
/// (loopback only by default).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TsigConfig {
    /// Key name, e.g. `axfr-key.example.com.`.
    pub key_name: String,
    /// Base64-encoded shared secret.
    pub secret_b64: String,
}

/// DNS server limits and transfer policy. Defaults preserve the historical
/// behaviour for ordinary queries while bounding flood damage.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsConfig {
    /// IPs allowed to request AXFR/IXFR. Empty (default) = loopback only.
    pub axfr_allowed_ips: Vec<String>,
    /// Bound on concurrent query handler tasks (UDP/TCP/DoT share it).
    pub max_concurrent: usize,
    /// Per-source-IP query rate (token bucket refill, queries/second).
    pub rate_limit_per_sec: u32,
    /// Per-source-IP token bucket capacity (burst).
    pub rate_limit_burst: u32,
    /// Optional TSIG key required for zone transfers.
    pub tsig: Option<TsigConfig>,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            axfr_allowed_ips: Vec::new(),
            max_concurrent: 256,
            rate_limit_per_sec: 100,
            rate_limit_burst: 200,
            tsig: None,
        }
    }
}

impl DnsConfig {
    /// Whether `ip` may request a zone transfer: explicit allowlist, else
    /// loopback only.
    pub fn axfr_allowed(&self, ip: std::net::IpAddr) -> bool {
        if self.axfr_allowed_ips.is_empty() {
            return ip.is_loopback();
        }
        self.axfr_allowed_ips.iter().any(|entry| {
            if let Ok(net) = entry.parse::<std::net::IpAddr>() {
                net == ip
            } else if let Some((base, prefix)) = entry.split_once('/') {
                // `a.b.c.d/prefix` — check by masking both addresses.
                let Ok(base) = base.parse::<std::net::IpAddr>() else { return false };
                let Ok(prefix) = prefix.parse::<u8>() else { return false };
                match (base, ip) {
                    (std::net::IpAddr::V4(b), std::net::IpAddr::V4(a)) => {
                        let mask = if prefix == 0 { 0 } else if prefix >= 32 { u32::MAX } else { u32::MAX << (32 - prefix) };
                        (u32::from_be_bytes(b.octets())) & mask == (u32::from_be_bytes(a.octets())) & mask
                    }
                    (std::net::IpAddr::V6(b), std::net::IpAddr::V6(a)) => {
                        let mask: u128 = if prefix == 0 { 0 } else if prefix >= 128 { u128::MAX } else { u128::MAX << (128 - prefix) };
                        (u128::from_be_bytes(b.octets())) & mask == (u128::from_be_bytes(a.octets())) & mask
                    }
                    _ => false,
                }
            } else {
                false
            }
        })
    }
}

// ===========================================================================
// DNS-over-TLS / DNS-over-HTTPS ([dns_tls])
// ===========================================================================

/// Encrypted DNS transports. `dot_port` (conventionally 853) starts a DoT
/// listener reusing the `[smtp_tls]` certificate machinery; `doh_enabled`
/// exposes `GET/POST /dns-query` (RFC 8484) on the API listener. Default:
/// both off — plaintext UDP+TCP only.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct DnsTlsConfig {
    /// DoT listener port. `0` (default) disables DoT.
    pub dot_port: u16,
    /// Whether the API serves RFC 8484 DoH at `/dns-query`.
    pub doh_enabled: bool,
    /// Certificate source, required when `dot_port` is non-zero.
    pub cert_source: Option<CertSource>,
}

impl DnsTlsConfig {
    pub fn dot_enabled(&self) -> bool { self.dot_port != 0 }

    pub fn dot_addr(&self, host: &str) -> Option<std::net::SocketAddr> {
        if !self.dot_enabled() {
            return None;
        }
        format!("{host}:{}", self.dot_port).parse().ok()
    }

    /// Build the TLS identity for DoT, mirroring `SmtpTlsConfig::identity`.
    pub fn identity(&self) -> Result<Option<native_tls::Identity>, String> {
        if matches!(self.cert_source.as_ref(), Some(CertSource::Acme { .. })) {
            return Err("dns_tls cert_source 'acme' is not yet implemented".to_string());
        }
        if !self.dot_enabled() {
            return Ok(None);
        }
        let Some(CertSource::Files { cert_path, key_path }) = &self.cert_source else {
            return Err("dns_tls requires a `cert_source` when `dot_port` is non-zero".to_string());
        };
        let cert = std::fs::read(cert_path).map_err(|e| format!("failed to read dns_tls cert '{cert_path}': {e}"))?;
        let key = std::fs::read(key_path).map_err(|e| format!("failed to read dns_tls key '{key_path}': {e}"))?;
        native_tls::Identity::from_pkcs8(&cert, &key).map(Some).map_err(|e| {
            format!("failed to build TLS identity from '{cert_path}'/'{key_path}': {e} (key must be PKCS#8 PEM)")
        })
    }
}

// ===========================================================================
// DNSSEC ([dnssec])
// ===========================================================================

/// DNSSEC signing. Disabled by default: the server stays unsigned and fully
/// functional. When enabled, a single ZSK (ECDSA P-256 by default) signs
/// answer/authority RRsets on the fly and publishes `DNSKEY`/`DS` at zone
/// apexes; private keys live in a PKCS#8 file outside the DB (generated on
/// first boot when the file is absent).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DnssecConfig {
    pub enabled: bool,
    /// Path to the PKCS#8 private key file (created when absent).
    pub key_path: String,
    /// Signing algorithm name, e.g. `ECDSAP256SHA256` (default) or `ED25519`.
    pub algorithm: String,
    /// RRSIG validity window in seconds.
    pub validity_secs: u32,
}

impl Default for DnssecConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            key_path: "dnssec-zsk.pk8".to_string(),
            algorithm: "ECDSAP256SHA256".to_string(),
            validity_secs: 604_800,
        }
    }
}


// ===========================================================================
// Tests
// ===========================================================================
//
// Pure tests for configuration parsing and the untagged `MailboxEntry` enum,
// which is loaded verbatim from `zonemail.toml`.
#[cfg(test)]
mod tests {
    use super::*;

    use crate::services::Service;

         #[test]
    fn mailbox_entry_simple_has_no_forward() {
        let entry = MailboxEntry::Simple("user@example.com".to_string());
        assert_eq!(entry.address(), "user@example.com");
        assert_eq!(entry.forward_to(), None);
        }

         #[test]
    fn mailbox_entry_detailed_carries_forward() {
        let entry =
             MailboxEntry::Detailed {
                id: "user@example.com".to_string(),
                forward_to: Some("user@gmail.com".to_string()),
             };
        assert_eq!(entry.address(), "user@example.com");
        assert_eq!(entry.forward_to(), Some("user@gmail.com"));
        }

         #[test]
    fn mailbox_entry_detailed_defaults_to_no_forward() {
         // `forward_to` is `#[serde(default)]`, so a bare `id` deserializes to None.
        let json = r#"{"id": "user@example.com"}"#;
        let entry: MailboxEntry = serde_json::from_str(json).expect("deserialize");
        match entry {
            MailboxEntry::Detailed { forward_to, .. } => assert!(forward_to.is_none()),
            MailboxEntry::Simple(_) => panic!("expected a Detailed entry"),
            }
        }

         #[test]
    fn mailbox_entry_untagged_json_picks_variant_by_shape() {
         // A bare string is `Simple`; a table is `Detailed`.
        let simple: Vec<MailboxEntry> =
             serde_json::from_str(r#"[ "a@example.com" ]"#).expect("array");
        assert!(matches!(simple[0], MailboxEntry::Simple(_)));
        assert_eq!(simple[0].address(), "a@example.com");

        let detailed: Vec<MailboxEntry> =
             serde_json::from_str(r#"[ {"id": "b@example.com", "forward_to": "b@ext.com"} ]"#)
                    .expect("array");
        match &detailed[0] {
            MailboxEntry::Detailed { id, forward_to } => {
                assert_eq!(id.as_str(), "b@example.com");
                assert_eq!(forward_to.as_deref(), Some("b@ext.com"));
               }
            MailboxEntry::Simple(_) => panic!("expected a Detailed entry"),
            }
        }

         #[test]
    fn config_default_ports_and_host() {
        let cfg = Config::default();
        assert_eq!(cfg.host, "0.0.0.0");
        assert_eq!(cfg.dns, 53);
        assert_eq!(cfg.smtp, 25);
        assert_eq!(cfg.api, 8081);
        assert_eq!(cfg.database_url, "turso:zonemail.db");
        assert!(cfg.domains.is_empty());
        assert!(cfg.records.is_empty());
        assert!(cfg.mailboxes.is_empty());
        }

        #[test]
    fn resolved_mode_defaults_to_full() {
               // No `mode` configured -> default is `full` (API + SMTP + DNS on), matching the
               // historical always-on behaviour.
        let cfg = Config::default();
        assert_eq!(cfg.resolved_mode(), BootMode::Full);
        assert!(cfg.resolved_mode().services().contains(&Service::Smtp));
        assert!(cfg.resolved_mode().services().contains(&Service::Dns));
          }

          #[test]
    fn resolved_mode_honors_explicit_choice_via_json() {
        let cfg: Config = serde_json::from_str(r#"{ "mode": "dns" }"#).expect("parse");
        assert_eq!(cfg.resolved_mode(), BootMode::Dns);
        assert!(cfg.resolved_mode().services().contains(&Service::Dns));
        assert!(!cfg.resolved_mode().services().contains(&Service::Smtp));

        let cfg: Config = serde_json::from_str(r#"{ "mode": "off" }"#).expect("parse");
        assert_eq!(cfg.resolved_mode(), BootMode::Off);
        assert!(cfg.resolved_mode().services().is_empty());
          }

         #[test]
    fn config_addr_helpers_join_host_and_port() {
        let mut cfg = Config::default();
        cfg.host = "127.0.0.1".to_string();
        cfg.dns = 5353;
        cfg.smtp = 1025;
        cfg.api = 8080;
        assert_eq!(cfg.dns_addr().unwrap(), "127.0.0.1:5353".parse().unwrap());
        assert_eq!(cfg.smtp_addr().unwrap(), "127.0.0.1:1025".parse().unwrap());
        assert_eq!(cfg.api_addr().unwrap(), "127.0.0.1:8080".parse().unwrap());
        }

         #[test]
    fn config_addr_helpers_reject_bad_host() {
        let mut cfg = Config::default();
        cfg.host = "not a valid host".to_string();
         // An invalid host makes the `SocketAddr` parse fail.
        assert!(cfg.api_addr().is_err());
        }

         #[test]
    fn config_deserializes_with_all_defaults() {
          // An empty JSON object fills every field from `#[serde(default)]`.
        let cfg: Config = serde_json::from_str("{}").expect("defaults");
           // `Config` has no `PartialEq`; check the key fields instead.
        assert_eq!(cfg.host, "0.0.0.0");
        assert_eq!(cfg.dns, 53);
        assert_eq!(cfg.smtp, 25);
        assert_eq!(cfg.api, 8081);
        assert!(cfg.domains.is_empty());
        assert!(cfg.records.is_empty());
        assert!(cfg.mailboxes.is_empty());
        }

        #[test]
    fn auth_section_defaults_to_enabled() {
           // A config with no `[auth]` table is enabled by default (fail-closed:
           // boot then requires key material). Roles need no configuration —
           // the built-in catalog is the policy — and `roles_claim` defaults to
           // the de-facto standard top-level `roles` path.
        let cfg: Config = serde_json::from_str("{}").expect("defaults");
        assert!(cfg.auth.enabled, "auth must be enabled by default");
        assert_eq!(cfg.auth.roles_claim, "roles");
        assert!(cfg.auth.conditions.is_empty());
          }

        #[test]
    fn on_conflict_defaults_to_warning_and_parses_lowercase() {
        // The platform key defaults to `warning` (existing rows win), and
        // both documented spellings parse.
        let cfg: Config = serde_json::from_str("{}").expect("defaults");
        assert_eq!(cfg.on_conflict, OnConflict::Warning);
        let cfg: Config = serde_json::from_str(r#"{ "on_conflict": "warning" }"#).expect("parse");
        assert_eq!(cfg.on_conflict, OnConflict::Warning);
        let cfg: Config = serde_json::from_str(r#"{ "on_conflict": "update" }"#).expect("parse");
        assert_eq!(cfg.on_conflict, OnConflict::Update);
        // An unknown policy is a boot error, not a silent fallback.
        assert!(serde_json::from_str::<Config>(r#"{ "on_conflict": "merge" }"#).is_err());
          }

        #[test]
    fn rate_limit_section_defaults_to_enabled() {
        // A config with no `[rate_limit]` table is enabled by default with
        // generous per-client limits (mirroring the DNS limiter's defaults).
        let cfg: Config = serde_json::from_str("{}").expect("defaults");
        assert!(cfg.rate_limit.enabled, "rate limiting must be enabled by default");
        assert_eq!(cfg.rate_limit.per_sec, 100);
        assert_eq!(cfg.rate_limit.burst, 200);
        assert!(!cfg.rate_limit.trust_forwarded_for);
          }

        #[test]
    fn rate_limit_section_parses_knobs() {
        let json = r#"{
            "rate_limit": {
                "enabled": false,
                "per_sec": 5,
                "burst": 10,
                "trust_forwarded_for": true
            }
        }"#;
        let cfg: Config = serde_json::from_str(json).expect("rate_limit config");
        assert!(!cfg.rate_limit.enabled);
        assert_eq!(cfg.rate_limit.per_sec, 5);
        assert_eq!(cfg.rate_limit.burst, 10);
        assert!(cfg.rate_limit.trust_forwarded_for);
          }

        #[test]
    fn dkim_section_defaults_and_parses() {
        // No `[dkim]` table: enabled but inert (no keys) — mail flows unsigned,
        // exactly as before the feature existed.
        let cfg: Config = serde_json::from_str("{}").expect("defaults");
        assert!(cfg.dkim.enabled);
        assert!(cfg.dkim.keys.is_empty());
        assert_eq!(cfg.dkim.selector, "zonemail");
        assert!(cfg.dkim.publish);
        assert!(!cfg.dkim.strict);
        // The public-key endpoint resource is public by default (world-readable
        // key material, mirrored from DNS).
        assert!(AuthConfig::default_public().contains(&"dkim".to_string()));

        // Full table: per-key selector override, global fallback, strict mode.
        let json = r#"{
            "dkim": {
                "selector": "s2026",
                "key_dir": "/etc/zonemail/dkim",
                "strict": true,
                "keys": [
                    { "domain": "example.com" },
                    { "domain": "other.com", "key_path": "/k/other.pem", "selector": "old" }
                ]
            }
        }"#;
        let cfg: Config = serde_json::from_str(json).expect("dkim config");
        assert_eq!(cfg.dkim.keys.len(), 2);
        assert_eq!(cfg.dkim.keys[0].domain, "example.com");
        assert!(cfg.dkim.keys[0].key_path.is_none());
        assert!(cfg.dkim.keys[0].selector.is_none());
        assert_eq!(cfg.dkim.keys[1].selector.as_deref(), Some("old"));
        assert_eq!(cfg.dkim.keys[1].key_path.as_deref(), Some("/k/other.pem"));
        assert!(cfg.dkim.strict);
        assert_eq!(cfg.dkim.key_dir, "/etc/zonemail/dkim");
    }

    #[test]
    fn protocol_debug_defaults_off_and_parses() {
        // Debug-only switch: off unless explicitly enabled.
        let cfg: Config = serde_json::from_str("{}").expect("defaults");
        assert!(!cfg.protocol_debug);
        let cfg: Config =
            serde_json::from_str(r#"{ "protocol_debug": true }"#).expect("parse");
        assert!(cfg.protocol_debug);
    }

        #[test]
    fn outbound_submission_port_parses_and_resolves() {
        // Unset (0) resolves to the historical MX port 25.
        let cfg: Config = serde_json::from_str(r#"{}"#).expect("defaults");
        assert_eq!(cfg.outbound.submission_port, 0);
        assert_eq!(cfg.outbound.resolved_submission_port(), 25);
        // An explicit port is honoured.
        let cfg: Config =
            serde_json::from_str(r#"{ "outbound": { "submission_port": 587 } }"#).expect("parse");
        assert_eq!(cfg.outbound.resolved_submission_port(), 587);
        let cfg: Config =
            serde_json::from_str(r#"{ "outbound": { "submission_port": 465 } }"#).expect("parse");
        assert_eq!(cfg.outbound.resolved_submission_port(), 465);
          }

        #[test]
    fn auth_conditions_and_deprecated_fields_parse() {
           // The conditions shape parses (`equals` as string or list, `exists`),
           // the deprecated `issuer`/`audience` fields still deserialize (they
           // compile into conditions at build), and leftovers from removed
           // models (`role_claims`, a `roles` table) are ignored, not fatal.
        let json = r#"{
             "auth": {
               "enabled": true,
               "issuer": "https://janux.example.com",
               "audience": ["zonemail-api"],
               "role_claims": ["role", "roles"],
               "roles_claim": "realm_access.roles",
               "conditions": [
                 { "claim": "iss", "equals": "https://janux.example.com" },
                 { "claim": "aud", "equals": ["zonemail-api", "other"] },
                 { "claim": "typ", "exists": true }
               ],
               "keys": {
                 "kind": "issuer",
                 "issuer": "https://janux.example.com",
                 "algorithms": ["RS256"],
                 "fail_closed": true
               },
               "roles": {
                 "admin":  { "grants": ["*"] }
               }
             }
           }"#;
        let cfg: Config = serde_json::from_str(json).expect("auth config");
        let a = &cfg.auth;
        assert_eq!(a.roles_claim, "realm_access.roles");
        assert_eq!(a.conditions.len(), 3);
        assert_eq!(a.conditions[0].equals, vec!["https://janux.example.com".to_string()]);
        assert_eq!(a.conditions[1].equals, vec!["zonemail-api".to_string(), "other".to_string()]);
        assert!(a.conditions[2].exists && a.conditions[2].equals.is_empty());
        // Deprecated fields still parse for the build-time migration.
        assert_eq!(a.issuer.as_deref(), Some("https://janux.example.com"));
        assert_eq!(a.audience, vec!["zonemail-api".to_string()]);
        assert_eq!(a.keys.kind, crate::config::KeysKind::Issuer);
        assert_eq!(a.keys.algorithms, vec!["RS256".to_string()]);
        assert!(a.keys.fail_closed);
          }

        #[test]
    fn auth_condition_typo_fails_parse() {
        // `deny_unknown_fields`: a typo'd operator (`equal`) must fail loudly
        // at parse time — never silently become a no-op condition.
        let err = serde_json::from_str::<Config>(
            r#"{ "auth": { "conditions": [ { "claim": "iss", "equal": "x" } ] } }"#,
        );
        assert!(err.is_err());
    }

     #[test]
    fn smtp_tls_defaults_to_plain() {
        let t = SmtpTlsConfig::default();
        assert_eq!(t.mode, StartTlsMode::None);
        assert_eq!(t.smtps_port, 0);
        assert!(t.cert_source.is_none());
        assert!(!t.needs_cert());
        assert!(!t.smtps_enabled());
        assert!(t.identity().is_ok());
     }

     #[test]
    fn smtp_tls_smtps_port_computes_addr() {
        let mut t = SmtpTlsConfig::default();
        t.smtps_port = 465;
        assert!(t.smtps_enabled());
        assert!(t.needs_cert());
        assert_eq!(t.smtps_addr("192.168.1.10").unwrap(), "192.168.1.10:465".parse().unwrap());
        t.smtps_port = 0;
        assert!(!t.smtps_enabled());
        assert!(t.smtps_addr("192.168.1.10").is_none());
     }

     #[test]
    fn smtp_tls_acme_source_fails_fast() {
        let mut t = SmtpTlsConfig::default();
        t.mode = StartTlsMode::Optional;
        t.cert_source = Some(CertSource::Acme {
                 acme_server: Some("https://acme-v02.api.letsencrypt.org/directory".into()),
                 account_key_path: None,
                 dns_domain: Some("mail.example.com".into()),
              });
        assert!(t.needs_cert());
        assert!(t.identity().is_err());
     }

     #[test]
    fn smtp_tls_files_missing_key_fails_fast() {
        use std::io::Write;

        let dir = std::env::temp_dir().join(format!("zonemail-tls-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let cert = dir.join("cert.pem");
        let key = dir.join("key.pem");

        let mut no_source = SmtpTlsConfig::default();
        no_source.mode = StartTlsMode::Optional;
        assert!(no_source.identity().is_err());

        std::fs::File::create(&cert).unwrap().write_all(b"---CERT---").unwrap();
        let files = SmtpTlsConfig {
                 mode: StartTlsMode::Required,
                 smtps_port: 465,
                 cert_source: Some(CertSource::Files {
                     cert_path: cert.to_string_lossy().into(),
                     key_path: key.to_string_lossy().into(),
                  }),
          };
        assert!(files.identity().is_err());

        let _ = std::fs::remove_dir_all(&dir);
     }

        #[test]
    fn smtp_tls_identity_builds_from_generated_cert() {
          // Exercises the real `native_tls::Identity::from_pkcs8` decode path. Skip
           // when `openssl` isn't on PATH (a hermetic environment) — the behaviour
           // of a *missing* cert is already covered by the fails-fast tests above.
        if std::process::Command::new("openssl").arg("--version").output().is_err() {
             return;
            }

        let dir = std::env::temp_dir().join(format!("zonemail-tls-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let cert = dir.join("cert.pem");
        let key = dir.join("key.pem");

          // A minimal self-signed cert + a PKCS#8 `-----BEGIN PRIVATE KEY-----` output,
           // which is exactly what `from_pkcs8` expects.
        let out = std::process::Command::new("openssl")
                .args([
                    "req",
                    "-x509",
                    "-newkey",
                    "rsa:2048",
                    "-nodes",
                    "-days",
                    "1",
                    "-subj",
                    "/CN=localhost",
                    "-keyout",
                    key.to_string_lossy().as_ref(),
                    "-out",
                    cert.to_string_lossy().as_ref(),
                ])
                .output()
                .expect("spawn openssl");
        assert!(out.status.success(), "openssl generated the cert");

         // Sanity: the key is PKCS#8 (not the legacy `--`/SEC1 form).
        let key_text = std::fs::read_to_string(&key).expect("read key");
        assert!(
            key_text.contains("BEGIN PRIVATE KEY"),
     "expected PKCS#8 key, got: {key_text:?}"
        );

         let tls = SmtpTlsConfig {
              mode: StartTlsMode::Required,
              smtps_port: 465,
              cert_source: Some(CertSource::Files {
                  cert_path: cert.to_string_lossy().into(),
                  key_path: key.to_string_lossy().into(),
              }),
       };
        assert!(tls.needs_cert());
         // The real decode succeeds.
        let id = tls.identity().expect("build identity from generated cert + key");
        assert!(id.is_some());

        let _ = std::fs::remove_dir_all(&dir);
      }

    #[test]
    fn smtp_tls_parses_from_json() {
          // Exercises the serde shape of `[smtp_tls]` (a TOML `[smtp_tls]` table maps
          // to the same fields); `serde_json` is always available in the lib tests.
        let json = r#"{
               "mailbox": [{ "domain": "example.com", "kind": "internal", "email": "a@example.com" }],
               "smtp_tls": {
                   "mode": "required",
                   "smtps_port": 465,
                   "cert_source": { "kind": "files", "cert_path": "/tmp/c.pem", "key_path": "/tmp/k.pem" }
               }
               }"#;
        let cfg: Config = serde_json::from_str(json).expect("parse");
        assert_eq!(cfg.smtp_tls.mode, StartTlsMode::Required);
        assert_eq!(cfg.smtp_tls.smtps_port, 465);
        assert!(matches!(cfg.smtp_tls.cert_source, Some(CertSource::Files { .. })));
          // A `cert_source` of `acme` deserializes and is flagged by `needs_cert`.
        let json2 = r#"{"smtp_tls":{"mode":"optional","cert_source":{"kind":"acme","acme_server":"https://ca/directory","dns_domain":"m.example.com"}}}"#;
        let cfg2: Config = serde_json::from_str(json2).expect("parse acme");
        assert!(cfg2.smtp_tls.needs_cert());
        assert!(matches!(cfg2.smtp_tls.cert_source, Some(CertSource::Acme { .. })));
      }

       #[test]
 fn outbound_transport_defaults_to_plain_no_relay() {
          // No `[outbound]` table -> exactly today's clear-text MX-to-MX behaviour.
        let json = r#"{}"#;
        let cfg = serde_json::from_str::<Config>(json).unwrap();
        assert!(!cfg.outbound.tls_enabled());
        assert!(!cfg.outbound.relay_configured());
        assert_eq!(cfg.outbound.tls, OutboundTlsMode::Plain);
        assert!(cfg.outbound.relay.is_none());
        }

       #[test]
 fn outbound_transport_parses_tls_and_relay() {
        let json = r#"{
          "outbound": {
            "tls": "required",
            "insecure": true,
            "relay": { "host": "smtp.example.com", "port": 587,
              "user": "postmaster", "password_env": "ZONEMAIL_OUT_PASS" }
          } }"#;
        let cfg = serde_json::from_str::<Config>(json).unwrap();
        assert_eq!(cfg.outbound.tls, OutboundTlsMode::Required);
        assert!(cfg.outbound.tls_enabled());
        assert!(cfg.outbound.relay_configured());
        let relay = cfg.outbound.relay.unwrap();
        assert_eq!(relay.host.as_deref(), Some("smtp.example.com"));
        assert_eq!(relay.port, 587);
        assert_eq!(relay.user.as_deref(), Some("postmaster"));
        assert_eq!(relay.password_env.as_deref(), Some("ZONEMAIL_OUT_PASS"));
        }

         #[test]
          fn outbound_relay_without_port_defaults_to_submission_port() {
                // With `#[serde(default)]` on `port`, a relay table that omits it
                // parses to 0, which the worker interprets as "use the configured
                // submission_port" (no extra knob for the common case).
               let json = r#"{
                  "outbound": {
                    "tls": "implicit",
                    "relay": { "host": "smtp.provider.net", "user": "me" }
                 } }"#;
               let cfg = serde_json::from_str::<Config>(json).unwrap();
               // Check the gate on the owned struct before unwrapping (unwrap moves).
               assert!(cfg.outbound.relay_configured());
               let relay = cfg.outbound.relay.unwrap();
               assert_eq!(relay.host.as_deref(), Some("smtp.provider.net"));
               assert_eq!(relay.port, 0, "absent port defaults to 0 => submission_port");
          }

        #[test]
         fn outbound_with_only_relay_defaults_to_plain_tls() {
                // `tls` now defaults, so a relay table without `tls` parses to
                // `Plain` (clear text to the relay). Only `relay` is required.
                let json = r#"{
                   "outbound": {
                     "relay": { "host": "smtp.example.com" }
                  } }"#;
                let cfg = serde_json::from_str::<Config>(json).unwrap();
                assert_eq!(cfg.outbound.tls, OutboundTlsMode::Plain);
                assert!(!cfg.outbound.tls_enabled());
                assert!(cfg.outbound.relay_configured());
            }

       #[test]
 fn outbound_transport_parses_all_modes() {
        for (val, want) in [("plain", OutboundTlsMode::Plain),
          ("opportunistic", OutboundTlsMode::Opportunistic),
          ("required", OutboundTlsMode::Required),
          ("implicit", OutboundTlsMode::Implicit)] {
          let json = format!(r#"{{ "outbound": {{ "tls": "{val}" }} }}"#);
          let c = serde_json::from_str::<Config>(&json).expect("parse");
          assert_eq!(c.outbound.tls, want, "mode {val}");
          assert_eq!(c.outbound.tls_enabled(), want != OutboundTlsMode::Plain);
          }
        }

       #[test]
 fn outbound_relay_credentials_env_then_none() {
          // No user -> no credentials, and the relay isn't usable.
        let none = OutboundRelay { user: None, ..Default::default() };
        assert!(none.credentials().is_none());
        assert!(!none.is_configured());

          // password_env is read at call time.
        unsafe { std::env::set_var("ZONE_OUT_PASS_TEST", "s3cret"); }
        let via_env = OutboundRelay {
        host: Some("r".into()),
        user: Some("u".into()),
        password_env: Some("ZONE_OUT_PASS_TEST".into()),
          ..Default::default()
           };
        assert_eq!(via_env.credentials(), Some(("u".to_string(), "s3cret".to_string())));
        assert!(via_env.is_configured());
        unsafe { std::env::remove_var("ZONE_OUT_PASS_TEST"); }

          // A missing env var yields no credentials (rather than erroring).
        let missing = OutboundRelay {
        user: Some("u".into()),
        password_env: Some("ZONE_OUT_DOES_NOT_EXIST".into()),
          ..Default::default()
           };
        assert!(missing.credentials().is_none());
        }

       #[test]
 fn outbound_relay_credentials_inline_password() {
        let relay = OutboundRelay {
        host: Some("smtp.example.com".into()),
        user: Some("u".into()),
        password: Some("p".into()),
          ..Default::default()
          };
        assert_eq!(relay.credentials(), Some(("u".to_string(), "p".to_string())));
        assert!(relay.is_configured());
        }
}
