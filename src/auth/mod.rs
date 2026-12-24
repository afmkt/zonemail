//! JWT bearer authentication with claim conditions and built-in
//! resource-scoped role authorization.
//!
//! When `auth.enabled = false` the [`guard::AuthGuard`] is a no-op; the API
//! behaves exactly as before. When enabled, a `Bearer` token presented on
//! `Authorization` is verified — signature, algorithm allow-list, expiry —
//! then matched against the `[[auth.conditions]]` claim constraints (every
//! condition must hold: AND semantics), and finally its roles are resolved
//! from the `roles_claim` path and matched against the built-in catalog
//! ([`policy::BUILTIN_ROLES`]): resource-scoped names like `mailbox-read` /
//! `mail-write`, unioned across multiple roles.
//!
//! Three concerns are kept separate:
//!
//! * **Validation** (`verify`) — is the token well-formed and does it satisfy
//!   every configured condition? `iss`/`aud`/`typ`/custom claims are all just
//!   conditions matched by literal claim path (dotted paths walk nesting).
//! * **Authentication** (`keys.rs`) — is the signature valid? The token is the
//!   source of truth for *who* is calling; no user is written to the database
//!   and no key material is changed through the API.
//! * **Authorization** (`policy.rs`) — does any role the token carries permit
//!   this `(verb, resource)`? Unknown roles are denied (default-deny).
//!
//! The deprecated `issuer`/`audience` config fields compile into equivalent
//! conditions at build time (with a boot WARN); nothing is dropped silently.
//!
//! The [`AuthService`] is cheap to clone (`Arc`-backed key material) and is held
//! on [`crate::AppState`].

pub mod guard;
pub mod keys;
pub mod policy;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use salvo::prelude::*;
use salvo::Request;

use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde_json::Value as JsonValue;

use crate::api::ApiProblem;
use crate::auth::policy::RouteTarget;
use crate::config::{AuthCondition, AuthConfig, KeysKind};

pub use guard::AuthGuard;

// ===========================================================================
// Errors
// ===========================================================================

/// A failure producing an `Authentication` rejection (HTTP 401).
#[derive(thiserror::Error, Debug)]
pub enum AuthError {
    /// The token's declared algorithm is not in the configured allow-list, or it
    /// is the confusing `alg=none`.
    #[error("algorithm {0} is not permitted")]
    AlgorithmDisallowed(String),
    /// The `kid` in the token matches no key in the key set.
    #[error("token key id matched no verification key")]
    UnknownKid,
    /// A remote key source could not be reached and no cached key was available.
    #[error("verification key source is unavailable")]
    SourceUnavailable,
    /// A configured `[[auth.conditions]]` constraint was not satisfied. The
    /// claim is logged at debug level (not in the HTTP body) so a misconfigured
    /// condition cannot leak claim names to unauthenticated callers.
    #[error("token did not satisfy the auth condition on claim `{claim}`")]
    ConditionFailed { claim: String },
    /// A token-header parse, `decode`, signature or expiry failure. All
    /// `jsonwebtoken` parse/verify errors funnel through here.
    #[error("token verification failed: {0}")]
    Verify(#[from] jsonwebtoken::errors::Error),
}

/// A build-time configuration error (surfaced when the service would start).
#[derive(thiserror::Error, Debug)]
pub enum AuthBuildError {
    #[error("`auth.enabled = true` but no verification key material is configured")]
    NoKeyMaterial,
    #[error("a configured algorithm `{0}` is unknown (expected e.g. `HS256`, `RS256`, `ES256`)")]
    UnknownAlgorithm(String),
    #[error("could not parse the inline JWKS set: {0}")]
    JwksParse(String),
    #[error(
        "the `secret` source did not resolve to bytes (check `secret`/`secret_b64`/`secret_env` and the environment)"
    )]
    NoSecret,
    #[error("invalid [[auth.conditions]] entry: {0}")]
    BadCondition(String),
}

// ===========================================================================
// Verified principal
// ===========================================================================

/// The authenticated principal, extracted from a successfully verified token.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerifiedClaims {
    /// Always read from the standard `sub` claim (informational only).
    pub subject: Option<String>,
    /// The role names found at the configured `roles_claim` path (deduplicated,
    /// sorted). Resolved case-insensitively against the built-in catalog.
    pub roles: Vec<String>,
}

impl VerifiedClaims {
    /// Extract `subject`/`roles` from the decoded claims. The subject is always
    /// the standard `sub` claim; the role list is read from `roles_claim` (a
    /// literal claim path, dotted for nesting — e.g. Keycloak's
    /// `realm_access.roles`) and may be a string or an array of strings.
    fn from_claims(raw: &JsonValue, roles_claim: &str) -> Self {
        let subject = field_str(raw, "sub");
        let mut roles: BTreeSet<String> = BTreeSet::new();
        collect_roles(raw, roles_claim, &mut roles);
        VerifiedClaims {
            subject,
            roles: roles.into_iter().collect(),
        }
    }
}

/// Read `path` (dotted) as a single string, if present.
fn field_str(value: &JsonValue, path: &str) -> Option<String> {
    walk(value, path).and_then(|v| v.as_str().map(str::to_string))
}

/// Append every string under `path` (a scalar or an array of scalars) to `out`.
fn collect_roles(value: &JsonValue, path: &str, out: &mut BTreeSet<String>) {
    match walk(value, path) {
        None => {}
        Some(s) => {
            if let Some(s) = s.as_str() {
                out.insert(s.to_string());
            }
            if let Some(arr) = s.as_array() {
                for item in arr {
                    if let Some(x) = item.as_str() {
                        out.insert(x.to_string());
                    }
                }
            }
        }
    }
}

/// Walk a dotted path through a JSON object (`a.b.c`); returns `None` at the first
/// non-object hop or an absent key.
fn walk<'a>(root: &'a JsonValue, path: &str) -> Option<&'a JsonValue> {
    path.split('.').try_fold(root, |cur, seg| cur.get(seg))
}

// ===========================================================================
// Conditions
// ===========================================================================

/// Evaluate one condition against decoded claims. `exists` asserts presence
/// (non-null); `equals` requires the claim's canonical string form — or the
/// form of ANY element when the claim is an array — to match one of the
/// configured values. Numbers and bools compare in canonical string form
/// (`300`, `true`). A missing or non-scalar claim never satisfies `equals`.
fn condition_satisfied(cond: &AuthCondition, claims: &JsonValue) -> bool {
    let value = walk(claims, &cond.claim);
    if cond.exists {
        return !matches!(value, None | Some(JsonValue::Null));
    }
    match value {
        None => false,
        Some(v) => string_forms(v)
            .into_iter()
            .any(|s| cond.equals.iter().any(|want| want == &s)),
    }
}

/// The comparable string forms of a claim value: scalars map to one canonical
/// string; arrays contribute every scalar element (objects and nulls contribute
/// nothing — they carry no comparable value).
fn string_forms(value: &JsonValue) -> Vec<String> {
    match value {
        JsonValue::Array(items) => items.iter().filter_map(scalar_str).collect(),
        other => scalar_str(other).into_iter().collect(),
    }
}

/// Canonical string form of a JSON scalar.
fn scalar_str(value: &JsonValue) -> Option<String> {
    match value {
        JsonValue::String(s) => Some(s.clone()),
        JsonValue::Number(n) => Some(n.to_string()),
        JsonValue::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

// ===========================================================================
// Service
// ===========================================================================

/// A decision the guard takes after running an inbound request through the
/// authenticator + authorizer.
#[derive(Debug)]
pub enum Decision {
    /// Continue handling. `Some(claims)` means the request was authenticated and
    /// its principal should be injected for downstream handlers; `None` means the
    /// route is public or authentication is disabled.
    Continue(Option<VerifiedClaims>),
    /// Reject with HTTP 401 (no / unreadable / unverified token).
    Unauthenticated(&'static str),
    /// Reject with HTTP 403 (authenticated but a role does not permit the target).
    Forbidden(&'static str),
}

/// The authenticator + authorizer. Cheap to clone (`Arc`-backed key material);
/// held on [`crate::AppState`].
#[derive(Clone)]
pub struct AuthService {
    enabled: bool,
    // Claim conditions every token must satisfy (AND semantics). Includes the
    // compiled forms of the deprecated `issuer`/`audience` fields.
    conditions: Vec<AuthCondition>,
    // Where the role list lives in the token (literal, dotted claim path).
    roles_claim: String,
    // Grace (seconds) for token clock skew (`leeway`).
    leeway: u64,
    // The algorithm allow-list; the token's `alg` must be a member.
    algorithms: Vec<Algorithm>,
    // The built-in resource-scoped role→route authorization policy.
    policy: policy::AuthPolicy,
    // How a token's signature is checked.
    key_material: keys::KeyMaterial,
    // When a remote key source is unreachable, deny (`true`) or open (`false`).
    fail_closed: bool,
}

impl AuthService {
    /// An always-passing no-op service used when authentication is not configured.
    /// It carries a dummy key and `enabled = false` so the guard early-returns.
    pub fn disabled() -> Arc<Self> {
        Arc::new(AuthService {
            enabled: false,
            conditions: Vec::new(),
            roles_claim: "roles".to_string(),
            leeway: 60,
            algorithms: vec![Algorithm::HS256],
            policy: policy::AuthPolicy::build(&crate::config::AuthConfig::default_public()),
            key_material: keys::KeyMaterial::Secret(Arc::new(empty_key())),
            fail_closed: true,
        })
    }

    /// Build an enabled service from a resolved [`AuthConfig`]. Returns an
    /// [`AuthBuildError`] if the config could not yield a usable key material
    /// or a malformed condition.
    pub fn build(cfg: &AuthConfig) -> Result<Arc<Self>, AuthBuildError> {
        // Auth disabled ⇒ no-op guard; skip key resolution entirely so the
        // image runs with no auth config (a default `secret` kind needs no
        // secret unless auth is actually enabled).
        if !cfg.enabled {
            return Ok(Self::disabled());
        }
        let algorithms = build_algorithms(&cfg.keys)?;
        let key_material = build_key_material(cfg, &algorithms)?;

        // Spawn a background refresh for remote/issuer key sets. For an inline
        // JWKS set this is a no-op.
        if let keys::KeyMaterial::Set(ks) = &key_material {
            if ks.is_remote() {
                ks.spawn_refresh();
            }
        }

        // Compile the deprecated `issuer`/`audience` fields into conditions.
        // Dropping them silently would remove a security check on upgrade;
        // failing boot outright would turn every upgrade into a migration
        // session. Compile + WARN keeps old configs working, loudly.
        let mut conditions = cfg.conditions.clone();
        if let Some(iss) = &cfg.issuer {
            tracing::warn!(
                "`auth.issuer` is deprecated — migrate to `[[auth.conditions]]` with `claim = \"iss\"`"
            );
            conditions.push(AuthCondition {
                claim: "iss".to_string(),
                equals: vec![iss.clone()],
                exists: false,
            });
        }
        if !cfg.audience.is_empty() {
            tracing::warn!(
                "`auth.audience` is deprecated — migrate to `[[auth.conditions]]` with `claim = \"aud\"`"
            );
            conditions.push(AuthCondition {
                claim: "aud".to_string(),
                equals: cfg.audience.clone(),
                exists: false,
            });
        }

        // Every condition must name a claim and set exactly one operator; a
        // no-op condition (typo'd operator, missing claim) would silently
        // weaken validation, so it fails boot instead.
        for cond in &conditions {
            let has_exactly_one_operator = !cond.equals.is_empty() ^ cond.exists;
            if cond.claim.trim().is_empty() || !has_exactly_one_operator {
                return Err(AuthBuildError::BadCondition(format!(
                    "condition on claim `{}` must set exactly one of `equals` or `exists`",
                    cond.claim
                )));
            }
        }

        let service = AuthService {
            enabled: cfg.enabled,
            conditions,
            roles_claim: cfg.roles_claim.clone(),
            leeway: cfg.clock_skew_secs,
            algorithms,
            policy: policy::AuthPolicy::build(&cfg.public),
            key_material,
            fail_closed: cfg.keys.fail_closed,
        };

        Ok(Arc::new(service))
    }

    /// Is authentication actually enforced? `false` ⇒ no-op.
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// The decision for one inbound request. Called by the guard.
    pub async fn enforce(&self, req: &Request) -> Decision {
        // Fast path: authentication is off ⇒ pass everything through.
        if !self.enabled {
            return Decision::Continue(None);
        }

        // Resolve the target. A route the policy never names (a static file, or a
        // path no handler owns) is not governed here: let the router handle it.
        let Some(target) = policy::route_target(req.uri().path(), req.method()) else {
            return Decision::Continue(None);
        };

        // Public routes are exempt from authentication entirely.
        if self.policy.is_public(&target.resource) {
            return Decision::Continue(None);
        }

        // Governed, non-public route: a Bearer token is required.
        let token = match extract_bearer(req) {
            None => return Decision::Unauthenticated("missing bearer token on `Authorization`"),
            Some(t) => t,
        };

        match self.verify(&token).await {
            Ok(claims) => {
                if self.policy.allows(&claims.roles, &target) {
                    Decision::Continue(Some(claims))
                } else {
                    Decision::Forbidden("authenticated roles do not permit this route")
                }
            }
            Err(AuthError::SourceUnavailable) =>
                // Fail-open vs. fail-closed on a source outage.
                if self.fail_closed {
                    Decision::Unauthenticated("verification key source is unavailable")
                } else {
                    tracing::warn!("auth key source unavailable; failing open");
                    Decision::Continue(None)
                },
            Err(AuthError::ConditionFailed { claim }) => {
                // Log the failed claim at debug level only: a typo'd condition
                // makes every token fail, and flooding info logs per request
                // would be noise. The HTTP body stays generic.
                tracing::debug!(claim = %claim, "token did not satisfy a configured auth condition");
                Decision::Unauthenticated("token did not satisfy the configured auth conditions")
            }
            Err(_) => Decision::Unauthenticated("invalid or expired token"),
        }
    }

    /// Parse the token header and reject an out-of-allow-list algorithm before
    /// touching any key (guards against `alg`-confusion attacks), then decode
    /// the token against the resolved key, evaluate the claim conditions, and
    /// extract the principal.
    pub async fn verify(&self, token: &str) -> Result<VerifiedClaims, AuthError> {
        let header = jsonwebtoken::decode_header(token)?;
        if !self.algorithms.contains(&header.alg) {
            return Err(AuthError::AlgorithmDisallowed(format!("{:?}", header.alg)));
        }

        // Resolve the signing key and decode the (already header-checked) token
        // against it into a generic claims map, then evaluate conditions.
        let key: DecodingKey = match &self.key_material {
            keys::KeyMaterial::Secret(k) => DecodingKey::clone(k),
            keys::KeyMaterial::Set(ks) => ks.resolve(&header).await?,
        };

        let mut validation = Validation::new(header.alg);
        validation.algorithms = self.algorithms.clone();
        validation.leeway = self.leeway;
        // `iss`/`aud` are owned by `[[auth.conditions]]`: jsonwebtoken 11
        // defaults `validate_aud` to TRUE, which would reject any token
        // carrying an `aud` claim before the conditions ever run. Leave both
        // checks to the conditions (an unset condition simply doesn't check).
        validation.validate_aud = false;

        let data = jsonwebtoken::decode::<JsonValue>(token, &key, &validation)?;
        for cond in &self.conditions {
            let satisfied = condition_satisfied(cond, &data.claims);
            // Condition-level trace (surfaced by `protocol_debug`): a typo'd
            // claim path manifests as every token failing here — this makes
            // it visible in one line.
            tracing::trace!(claim = %cond.claim, satisfied, "auth condition evaluated");
            if !satisfied {
                return Err(AuthError::ConditionFailed {
                    claim: cond.claim.clone(),
                });
            }
        }
        Ok(VerifiedClaims::from_claims(&data.claims, &self.roles_claim))
    }

    /// Does a set of roles permit the given `(verb, resource)` target? Public
    /// resource paths are always allowed; this is the authorization step that
    /// runs after authentication succeeds.
    pub fn authorize(&self, roles: &[String], target: &RouteTarget) -> bool {
        self.policy.allows(roles, target)
    }

    /// Inject the authenticated principal into the depot so downstream
    /// handlers may read it. No-op when there are no claims to inject.
    pub fn inject_principal(&self, depot: &mut Depot, claims: VerifiedClaims) {
        #[allow(deprecated)]
        depot.inject(claims);
    }
}

// ===========================================================================
// Construction helpers
// ===========================================================================

fn empty_key() -> DecodingKey {
    DecodingKey::from_secret("z".as_bytes())
}

/// Resolve the algorithm allow-list from config, falling back to the default
/// algorithm for the selected key source.
fn build_algorithms(keys: &crate::config::KeyConfig) -> Result<Vec<Algorithm>, AuthBuildError> {
    // Materialize the names first (owned) so both branches share one lifetime.
    let names: Vec<String> = if keys.algorithms.is_empty() {
        keys.default_algorithms()
    } else {
        keys.algorithms.clone()
    };
    names
        .iter()
        .map(|n| parse_algorithm(n).ok_or_else(|| AuthBuildError::UnknownAlgorithm(n.clone())))
        .collect()
}

/// Parse an algorithm name (`"HS256"`, `"RS256"`, ...) case-insensitively.
fn parse_algorithm(name: &str) -> Option<Algorithm> {
    let alg = match name.to_ascii_uppercase().as_str() {
        "HS256" => Algorithm::HS256,
        "HS384" => Algorithm::HS384,
        "HS512" => Algorithm::HS512,
        "ES256" => Algorithm::ES256,
        "ES384" => Algorithm::ES384,
        "RS256" => Algorithm::RS256,
        "RS384" => Algorithm::RS384,
        "RS512" => Algorithm::RS512,
        "PS256" => Algorithm::PS256,
        "PS384" => Algorithm::PS384,
        "PS512" => Algorithm::PS512,
        "EDDSA" => Algorithm::EdDSA,
        _ => return None,
    };
    Some(alg)
}

/// Resolve the configured key material into a [`keys::KeyMaterial`].
fn build_key_material(
    cfg: &AuthConfig,
    _algs: &[Algorithm],
) -> Result<keys::KeyMaterial, AuthBuildError> {
    use keys::{HttpKeysFetcher, KeySet};
    let tc = &cfg.keys;
    match &tc.kind {
        KeysKind::Secret => {
            let bytes = resolve_secret_bytes(tc)?;
            Ok(keys::KeyMaterial::Secret(Arc::new(DecodingKey::from_secret(
                &bytes,
            ))))
        }
        KeysKind::Jwks => {
            let value = tc.jwks.as_ref().ok_or(AuthBuildError::NoKeyMaterial)?;
            let set: jsonwebtoken::jwk::JwkSet =
                serde_json::from_value(value.clone())
                    .map_err(|e| AuthBuildError::JwksParse(e.to_string()))?;
            if set.keys.is_empty() {
                return Err(AuthBuildError::NoKeyMaterial);
            }
            Ok(keys::KeyMaterial::Set(KeySet::static_set(set)))
        }
        KeysKind::JwksRemote => {
            let url = tc.jwks_url.clone().ok_or(AuthBuildError::NoKeyMaterial)?;
            let fetcher = HttpKeysFetcher::jwks(
                url,
                tc.janux_token.as_deref(),
                tc.janux_auth_header.as_deref(),
                tc.janux_bearer,
            );
            let ttl = Duration::from_secs(tc.cache_ttl_secs);
            Ok(keys::KeyMaterial::Set(KeySet::remote(fetcher, ttl)))
        }
        KeysKind::Issuer => {
            let issuer = tc.issuer.clone().ok_or(AuthBuildError::NoKeyMaterial)?;
            let fetcher = HttpKeysFetcher::issuer(
                issuer,
                tc.discovery_path.as_deref(),
                tc.jwks_path.as_deref(),
                tc.janux_token.as_deref(),
                tc.janux_auth_header.as_deref(),
                tc.janux_bearer,
            );
            let ttl = Duration::from_secs(tc.cache_ttl_secs);
            Ok(keys::KeyMaterial::Set(KeySet::remote(fetcher, ttl)))
        }
    }
}

/// Resolve the symmetric secret bytes from `secret_env` → `secret_b64` → `secret`.
/// The first non-empty wins; `secret_b64` is base64-decoded.
fn resolve_secret_bytes(keys: &crate::config::KeyConfig) -> Result<Vec<u8>, AuthBuildError> {
    // `secret_env` names an environment variable holding the secret (the
    // documented contract). Resolve it only when that variable is set and
    // non-empty; otherwise fall through to the next source. Deliberately do
    // NOT fall back to using the variable's *name* as the secret — that would
    // silently turn a typo'd env name into a weak, guessable HMAC key.
    let from_env = keys
        .secret_env
        .as_deref()
        .and_then(|env| std::env::var(env).ok())
        .map(|raw| raw.trim().to_string())
        .filter(|v| !v.is_empty());
    if let Some(secret) = from_env {
        return Ok(secret.into_bytes());
    }

    // `secret_b64` is decoded from base64 (standard, then URL-safe).
    if let Some(b64) = &keys.secret_b64 {
        use base64::engine::general_purpose::{STANDARD, URL_SAFE};
        use base64::Engine as _;
        if let Ok(bytes) = STANDARD.decode(b64.trim()) {
            return Ok(bytes);
        }
        if let Ok(bytes) = URL_SAFE.decode(b64.trim()) {
            return Ok(bytes);
        }
        return Err(AuthBuildError::NoSecret);
    }

    // Plain `secret`.
    if let Some(s) = &keys.secret {
        return Ok(s.as_bytes().to_vec());
    }

    Err(AuthBuildError::NoSecret)
}

// ===========================================================================
// Bearer extraction
// ===========================================================================

/// Extract a `Bearer <token>` value from the `Authorization` header (case-insensitive
/// scheme). Returns `None` if the header is absent, malformed, or carries no token.
fn extract_bearer(req: &Request) -> Option<String> {
    let header = req.headers().get("authorization")?;
    let value = header.to_str().ok()?;
    // A compact JWT never contains whitespace, so a 2-part split with a
    // case-insensitive `bearer` scheme is exactly what we expect.
    let parts: Vec<&str> = value.trim().split_whitespace().collect();
    match parts.as_slice() {
        [scheme, token] if scheme.eq_ignore_ascii_case("bearer") => Some((*token).to_string()),
        _ => None,
    }
}

// ===========================================================================
// Rendering (used by the guard)
// ===========================================================================

/// Write a problem document as the response body with the given status. The
/// guard calls this on rejection; on `Continue` it returns without rendering so
/// the downstream handler runs.
/// Render an RFC-7807 problem document. Mirrors the fire-and-forget `res.render(..)`
/// used by the `api.rs` error handlers (`render` returns `&mut Self`, no `.await`).
pub(crate) fn write_rejection(res: &mut Response, status: StatusCode, detail: &str) {
    let problem = ApiProblem {
        status: status.as_u16(),
        r#type: "authentication_error".to_string(),
        detail: Some(detail.to_string()),
    };
    res.status_code(status);
    res.render(Json(problem));
}

// ===========================================================================
// Tests
// ===========================================================================
#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AuthCondition;

    /// A minimal, always-passing config for verification tests: auth enabled
    /// with a secret key source, no conditions, public health/doc only.
    fn permissive_config() -> AuthConfig {
        let mut cfg = AuthConfig::default();
        cfg.enabled = true;
        cfg.clock_skew_secs = 30;
        cfg.public = vec!["health".to_string(), "doc".to_string()];
        cfg.keys.kind = KeysKind::Secret;
        cfg
    }

    /// A real HS256 token signed with `secret`, carrying the given JSON claims
    /// (optional `iss`/`aud`/`kid`). `aud` is inserted as a single-element
    /// array (the array form is the more defensive one to exercise).
    fn hs256(secret: &[u8], claims: &str, iss: Option<&str>, aud: Option<&str>, kid: Option<&str>) -> String {
        use jsonwebtoken::{Algorithm, EncodingKey, Header as JwtHeader};
        let mut header = JwtHeader::new(Algorithm::HS256);
        if let Some(kid) = kid {
            header.kid = Some(kid.to_string());
        }
        let mut map: serde_json::Map<String, serde_json::Value> =
            serde_json::from_str(claims).unwrap();
        if let Some(iss) = iss {
            map.insert("iss".into(), serde_json::Value::String(iss.into()));
        }
        if let Some(aud) = aud {
            map.insert("aud".into(), serde_json::Value::Array(
                vec![serde_json::Value::String(aud.into())]));
        }
        jsonwebtoken::encode(&header, &map, &EncodingKey::from_secret(secret)).unwrap()
    }

    #[test]
    fn parse_algorithm_is_case_insensitive_including_eddsa() {
        // Regression guard: the match is over `to_ascii_uppercase()`, so
        // every arm (incl. the formerly broken "EdDSA") must be uppercase.
        use jsonwebtoken::Algorithm;
        assert_eq!(super::parse_algorithm("hs256"), Some(Algorithm::HS256));
        assert_eq!(super::parse_algorithm("RS256"), Some(Algorithm::RS256));
        assert_eq!(super::parse_algorithm("eddsa"), Some(Algorithm::EdDSA));
        assert_eq!(super::parse_algorithm("EDDSA"), Some(Algorithm::EdDSA));
        assert_eq!(super::parse_algorithm("nonsense"), None);
    }

    #[tokio::test]
    async fn verification_roundtrip_with_subject_and_roles() {
        let mut cfg = permissive_config();
        cfg.keys.secret = Some("0123456789abcdefsecretstuff!".to_string());
        let svc = AuthService::build(&cfg).unwrap();

        // The token carries `aud` (janux-style) but no condition asks for it —
        // `validate_aud = false` keeps it from being rejected library-side.
        let claims = r#"{"sub":"alice","roles":["domain-read","mail-write"],
                      "aud":"auth.local","exp":9999999999}"#;
        let token = hs256(b"0123456789abcdefsecretstuff!", claims, None, None, None);
        let verified = svc.verify(&token).await.expect("verify must succeed");
        assert_eq!(verified.subject.as_deref(), Some("alice"));
        assert_eq!(verified.roles, vec!["domain-read", "mail-write"]);
    }

    #[tokio::test]
    async fn roles_claim_path_reads_nested_role_lists() {
        // Keycloak-style nesting: the role list lives at `realm_access.roles`.
        let mut cfg = permissive_config();
        cfg.keys.secret = Some("s3cr3t-value!!".to_string());
        cfg.roles_claim = "realm_access.roles".to_string();
        let svc = AuthService::build(&cfg).unwrap();

        let claims = r#"{"sub":"kc","realm_access":{"roles":["domain-read","mail-write"]},"exp":9999999999}"#;
        let token = hs256(b"s3cr3t-value!!", claims, None, None, None);
        let verified = svc.verify(&token).await.expect("verify must succeed");
        assert_eq!(verified.roles, vec!["domain-read", "mail-write"]);
    }

    #[tokio::test]
    async fn conditions_are_evaluated_and_fail_closed() {
        // A token must satisfy EVERY condition (AND): `typ` must equal the
        // configured value and `sub` must be present.
        let mut cfg = permissive_config();
        cfg.keys.secret = Some("s3cr3t-value!!".to_string());
        cfg.conditions = vec![
            AuthCondition {
                claim: "typ".to_string(),
                equals: vec!["api_key+jwt".to_string()],
                exists: false,
            },
            AuthCondition {
                claim: "sub".to_string(),
                equals: vec![],
                exists: true,
            },
        ];
        let svc = AuthService::build(&cfg).unwrap();

        // Correct shape: verifies.
        let claims = r#"{"sub":"svc","typ":"api_key+jwt","roles":["domain-read"],"exp":9999999999}"#;
        let token = hs256(b"s3cr3t-value!!", claims, None, None, None);
        assert!(svc.verify(&token).await.is_ok());

        // Missing `typ` (e.g. a browser session token): rejected, naming the
        // failed claim.
        let claims = r#"{"sub":"svc","roles":["domain-read"],"exp":9999999999}"#;
        let token = hs256(b"s3cr3t-value!!", claims, None, None, None);
        let err = svc.verify(&token).await.unwrap_err();
        assert!(
            matches!(err, AuthError::ConditionFailed { ref claim } if claim == "typ"),
            "got {err:?}"
        );

        // Wrong `typ` value: rejected the same way.
        let claims = r#"{"sub":"svc","typ":"session+jwt","roles":["domain-read"],"exp":9999999999}"#;
        let token = hs256(b"s3cr3t-value!!", claims, None, None, None);
        let err = svc.verify(&token).await.unwrap_err();
        assert!(
            matches!(err, AuthError::ConditionFailed { ref claim } if claim == "typ"),
            "got {err:?}"
        );
    }

    #[tokio::test]
    async fn equals_matches_arrays_and_value_lists() {
        // `equals = ["a", "b"]` passes when the claim is the string "a", or
        // an array containing "a"/"b" (membership). A foreign value fails.
        let mut cfg = permissive_config();
        cfg.keys.secret = Some("s3cr3t-value!!".to_string());
        cfg.conditions = vec![AuthCondition {
            claim: "aud".to_string(),
            equals: vec!["auth.local".to_string(), "mail.local".to_string()],
            exists: false,
        }];
        let svc = AuthService::build(&cfg).unwrap();

        // Single-string claim (janux's form): matches.
        let claims = r#"{"sub":"a","aud":"auth.local","roles":["domain-read"],"exp":9999999999}"#;
        let token = hs256(b"s3cr3t-value!!", claims, None, None, None);
        assert!(svc.verify(&token).await.is_ok());

        // Array claim with a matching element (the hs256 helper stamps aud as
        // a single-element array): matches.
        let claims = r#"{"sub":"a","roles":["domain-read"],"exp":9999999999}"#;
        let token = hs256(b"s3cr3t-value!!", claims, None, Some("mail.local"), None);
        assert!(svc.verify(&token).await.is_ok());

        // Foreign audience: rejected.
        let claims = r#"{"sub":"a","roles":["domain-read"],"exp":9999999999}"#;
        let token = hs256(b"s3cr3t-value!!", claims, None, Some("evil.example"), None);
        let err = svc.verify(&token).await.unwrap_err();
        assert!(
            matches!(err, AuthError::ConditionFailed { ref claim } if claim == "aud"),
            "got {err:?}"
        );
    }

    #[tokio::test]
    async fn deprecated_issuer_audience_compile_to_conditions() {
        // Old-style config still works: `issuer`/`audience` become conditions.
        let mut cfg = permissive_config();
        cfg.keys.secret = Some("s3cr3t-value!!".to_string());
        cfg.issuer = Some("https://janux.example/auth".to_string());
        cfg.audience = vec!["zonemail-api".to_string()];
        let svc = AuthService::build(&cfg).unwrap();

        // A token matching both compiles-through checks: verifies.
        let claims = r#"{"sub":"a","roles":["domain-read"],"exp":9999999999}"#;
        let token = hs256(b"s3cr3t-value!!", claims,
                 Some("https://janux.example/auth"), Some("zonemail-api"), None);
        assert!(svc.verify(&token).await.is_ok());

        // Wrong issuer -> ConditionFailed naming `iss`.
        let token = hs256(b"s3cr3t-value!!", claims,
                 Some("https://evil.example"), Some("zonemail-api"), None);
        let err = svc.verify(&token).await.unwrap_err();
        assert!(
            matches!(err, AuthError::ConditionFailed { ref claim } if claim == "iss"),
            "got {err:?}"
        );

        // Wrong audience -> ConditionFailed naming `aud`.
        let token = hs256(b"s3cr3t-value!!", claims,
                 Some("https://janux.example/auth"), Some("other-api"), None);
        let err = svc.verify(&token).await.unwrap_err();
        assert!(
            matches!(err, AuthError::ConditionFailed { ref claim } if claim == "aud"),
            "got {err:?}"
        );
    }

    #[test]
    fn invalid_conditions_fail_boot() {
        // A no-op condition (zero operators), a contradictory one (two
        // operators), and an empty claim path must all fail boot — they would
        // silently weaken validation otherwise.
        let mut cfg = permissive_config();
        cfg.keys.secret = Some("s3cr3t-value!!".to_string());

        cfg.conditions = vec![AuthCondition {
            claim: "iss".to_string(),
            equals: vec![],
            exists: false,
        }];
        assert!(matches!(
            AuthService::build(&cfg),
            Err(AuthBuildError::BadCondition(_))
        ));

        cfg.conditions = vec![AuthCondition {
            claim: "iss".to_string(),
            equals: vec!["x".to_string()],
            exists: true,
        }];
        assert!(matches!(
            AuthService::build(&cfg),
            Err(AuthBuildError::BadCondition(_))
        ));

        cfg.conditions = vec![AuthCondition {
            claim: "  ".to_string(),
            equals: vec!["x".to_string()],
            exists: false,
        }];
        assert!(matches!(
            AuthService::build(&cfg),
            Err(AuthBuildError::BadCondition(_))
        ));

        // A well-formed condition builds cleanly.
        cfg.conditions = vec![AuthCondition {
            claim: "typ".to_string(),
            equals: vec!["api_key+jwt".to_string()],
            exists: false,
        }];
        assert!(AuthService::build(&cfg).is_ok());
    }

    #[test]
    fn disabled_config_builds_without_secret() {
        // An explicitly disabled config must not require a secret, even
        // though auth is enabled by default.
        let mut cfg = AuthConfig::default();
        cfg.enabled = false;
        let svc = AuthService::build(&cfg)
            .expect("disabled auth must build without any secret");
        assert!(!svc.is_enabled());
    }

    #[test]
    fn enabled_default_config_fails_closed_without_key_material() {
        // Auth is enabled by default, so a bare `AuthConfig::default()`
        // (no secret) must fail to build rather than silently
        // run an open API.
        let cfg = AuthConfig::default();
        assert!(cfg.enabled);
        assert!(AuthService::build(&cfg).is_err());
    }

    #[test]
    fn enabled_config_builds_with_builtin_roles_only() {
        // No role definitions exist in config anymore — the built-in
        // catalog is the policy — so key material alone builds cleanly.
        let mut cfg = AuthConfig::default();
        cfg.enabled = true;
        cfg.keys.secret = Some("a-long-enough-secret-value".to_string());
        assert!(AuthService::build(&cfg).is_ok());
    }

    #[test]
    fn secret_env_resolves_from_environment() {
        // SAFETY: the test owns this uniquely-named variable for its duration.
        unsafe { std::env::set_var("ZONEMAIL_TEST_SECRET_ENV_OK", "from-env") };
        let mut cfg = AuthConfig::default();
        cfg.enabled = true;
        cfg.keys.kind = KeysKind::Secret;
        cfg.keys.secret_env = Some("ZONEMAIL_TEST_SECRET_ENV_OK".to_string());
        let res = AuthService::build(&cfg);
        unsafe { std::env::remove_var("ZONEMAIL_TEST_SECRET_ENV_OK") };
        assert!(res.is_ok(), "a set secret_env variable must resolve");
    }

    #[test]
    fn secret_env_missing_var_is_not_used_as_secret() {
        // Regression: a `secret_env` whose variable is unset must NOT silently
        // fall back to using the variable's *name* as the HMAC secret (a weak,
        // guessable key). With no other secret source configured it must fail.
        unsafe { std::env::remove_var("ZONEMAIL_TEST_SECRET_ENV_ABSENT") };
        let mut cfg = AuthConfig::default();
        cfg.enabled = true;
        cfg.keys.kind = KeysKind::Secret;
        cfg.keys.secret_env = Some("ZONEMAIL_TEST_SECRET_ENV_ABSENT".to_string());
        let res = AuthService::build(&cfg);
        assert!(res.is_err(), "an unset secret_env variable must not become the secret");
    }

    #[tokio::test]
    async fn wrong_alg_is_rejected() {
        let mut cfg = permissive_config();
        cfg.keys.secret = Some("secret-value!!".to_string());
        cfg.keys.algorithms = vec!["HS512".to_string()];
        let svc = AuthService::build(&cfg).unwrap();

        // An HS256 token is not in an `HS512`-only allow-list.
        let token = hs256(b"secret-value!!", r#"{"sub":"x"}"#, None, None, None);
        let err = svc.verify(&token).await.unwrap_err();
        assert!(
            matches!(err, AuthError::AlgorithmDisallowed(_)),
            "got {err:?}"
        );
    }

    #[tokio::test]
    async fn mismatched_secret_is_rejected() {
        let mut cfg = permissive_config();
        cfg.keys.secret = Some("right-secret-value".to_string());
        let svc = AuthService::build(&cfg).unwrap();

        // A token signed with the wrong secret.
        let token = hs256(b"wrong-secret-value!!", r#"{"sub":"x"}"#, None, None, None);
        let err = svc.verify(&token).await.unwrap_err();
        assert!(matches!(err, AuthError::Verify(_)), "got {err:?}");
    }

    #[tokio::test]
    async fn expired_token_is_rejected() {
        let mut cfg = permissive_config();
        cfg.keys.secret = Some("s3cr3t-value!!".to_string());
        let svc = AuthService::build(&cfg).unwrap();

        // `exp` in the past by far more than the leeway.
        let claims = r#"{"sub":"x","roles":["admin"],"exp":0}"#;
        let token = hs256(b"s3cr3t-value!!", claims, None, None, None);
        assert!(svc.verify(&token).await.is_err());
    }

    #[tokio::test]
    async fn role_policy_denies_unauthorized_target() {
        let mut cfg = permissive_config();
        cfg.keys.secret = Some("secret-value!!".to_string());
        let svc = AuthService::build(&cfg).unwrap();

        // `mailbox-read` reads mailboxes but never writes them; a
        // `mail-write` token sends mail yet stays out of mailboxes.
        let read_target = policy::route_target("/mailboxes", &salvo::http::Method::GET).unwrap();
        assert!(svc.authorize(&vec!["mailbox-read".to_string()], &read_target));
        let write_target = policy::route_target("/mailboxes", &salvo::http::Method::POST).unwrap();
        assert!(!svc.authorize(&vec!["mailbox-read".to_string()], &write_target));
        let send_target = policy::route_target("/mail", &salvo::http::Method::POST).unwrap();
        assert!(svc.authorize(&vec!["mail-write".to_string()], &send_target));
        assert!(!svc.authorize(&vec!["mail-write".to_string()], &read_target));
    }

    #[test]
    fn bearer_extraction_and_disabled_pass_through() {
        // A request with no `Authorization` header yields no token; a disabled
        // service enforces nothing. These are exercised end-to-end via the guard in
        // the integration tests; here we just assert the disabled service builds.
        let _ = AuthService::disabled();
        let _ = policy::AuthPolicy::build(&[]);
    }

    /// Drives `AuthService::enforce` directly with hand-built requests — the
    /// authoritative decision matrix without any router reuse concerns.
    #[tokio::test]
    async fn enforce_decision_matrix() {
        use salvo::http::{HeaderName, HeaderValue, Method, Request};
        use http::Uri;
        use std::str::FromStr;
        use salvo::http::header::AUTHORIZATION;

        let mut cfg = permissive_config();
        cfg.keys.secret = Some("s3cr3t-value!!".to_string());
        let svc = AuthService::build(&cfg).unwrap();

        // Build a GET request to `path`, optionally carrying a Bearer token.
        let req = |path: &str, token: Option<&str>| {
            let mut r = Request::default();
            r.set_uri(Uri::from_str(path).unwrap());
            if let Some(t) = token {
                r.headers_mut()
                    .insert(AUTHORIZATION, HeaderValue::from_str(&format!("Bearer {t}")).unwrap());
            }
            r
        };

        // 1. No token on a governed route -> Unauthenticated (401).
        let d = svc.enforce(&req("/domains", None)).await;
        assert!(matches!(d, Decision::Unauthenticated(_)), "no token must 401");

        // 2. The public health probe with no token -> Continue(None).
        let d = svc.enforce(&req("/health", None)).await;
        assert!(matches!(d, Decision::Continue(None)), "public must bypass");

        // 3. A valid `domain-read` token -> Continue(claims) on GET /domains.
        let token = hs256(b"s3cr3t-value!!",
                 r#"{"sub":"a","roles":["domain-read"],"exp":32503680000}"#,
                 None, None, None);
        let d = svc.enforce(&req("/domains", Some(&token))).await;
        assert!(matches!(d, Decision::Continue(Some(_))), "domain-read must pass GET /domains");

        // 4. `mailbox-read` reaches mailboxes but not domains -> Forbidden (403).
        let token = hs256(b"s3cr3t-value!!",
                 r#"{"sub":"r","roles":["mailbox-read"],"exp":32503680000}"#,
                 None, None, None);
        let d = svc.enforce(&req("/domains", Some(&token))).await;
        assert!(matches!(d, Decision::Forbidden(_)), "reader must 403 on /domains");
        let d = svc.enforce(&req("/mailboxes", Some(&token))).await;
        assert!(matches!(d, Decision::Continue(_)), "reader may read mailboxes");

        // 5. An expired token is rejected.
        let token = hs256(b"s3cr3t-value!!",
                 r#"{"sub":"x","roles":["admin"],"exp":1}"#,
                 None, None, None);
        let d = svc.enforce(&req("/domains", Some(&token))).await;
        assert!(matches!(d, Decision::Unauthenticated(_)), "expired must 401");

        // 6. A disabled service enforces nothing, even with no token.
        let d = AuthService::disabled().enforce(&req("/domains", None)).await;
        assert!(matches!(d, Decision::Continue(_)), "disabled must pass-through");

        // 7. A wrong secret (invalid signature) is rejected -> Unauthenticated.
        let token = hs256(b"some-other-secret-value!!",
                 r#"{"sub":"x","roles":["admin"],"exp":32503680000}"#,
                 None, None, None);
        let d = svc.enforce(&req("/domains", Some(&token))).await;
        assert!(matches!(d, Decision::Unauthenticated(_)), "bad sig must 401");

        // 8. Multiple roles union: mail-write may send, mailbox-read may
        //    browse mailboxes; neither touches domains.
        let token = hs256(b"s3cr3t-value!!",
                 r#"{"sub":"m","roles":["mail-write","mailbox-read"],"exp":32503680000}"#,
                 None, None, None);
        let mut send = req("/mail", Some(&token));
        *send.method_mut() = Method::POST;
        let d = svc.enforce(&send).await;
        assert!(matches!(d, Decision::Continue(Some(_))), "mail-write may POST /mail");
        let d = svc.enforce(&req("/mailboxes", Some(&token))).await;
        assert!(matches!(d, Decision::Continue(Some(_))), "mailbox-read may read mailboxes");
        let d = svc.enforce(&req("/domains", Some(&token))).await;
        assert!(matches!(d, Decision::Forbidden(_)), "no domain grant");

        // 9. A token whose roles are ALL unknown is denied (default-deny).
        let token = hs256(b"s3cr3t-value!!",
                 r#"{"sub":"u","roles":["banana"],"exp":32503680000}"#,
                 None, None, None);
        let d = svc.enforce(&req("/domains", Some(&token))).await;
        assert!(matches!(d, Decision::Forbidden(_)), "unknown roles must 403");

        // Silence unused-import lints if a variant above omits one arm.
        let _ = (Method::GET, HeaderName::from_static("authorization"));
    }
}