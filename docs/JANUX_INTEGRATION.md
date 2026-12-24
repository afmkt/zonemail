# Zonemail ↔ Janux Integration — Findings & Proposal

> **Status:** findings document for review. **No code changes were made.**
> **Date:** 2026-12-24
> **Pinned references:**
> - zonemail `6e717e1` (2026-12-23, "fix DNS") — this repo
> - janux `e2c15c0` (2026-12-24, "add scim outbound") — `../janux`
>
> All `file:line` citations below were verified against those commits.
> **§2–§5 are verified facts. §6 onward is the proposed design. §11 lists the
> open decisions for review.**

---

## 1. Executive summary

The two projects already contain first-class integration seams for each other;
this is a **wiring and policy problem, not a design-from-scratch problem**:

- **Zonemail is built as a JWT *verifier* for an upstream auth server.** Its
  `[auth]` module supports remote JWKS / OIDC-discovery key sources, configurable
  issuer/audience/role-claim checks, and its example config uses Janux URLs
  throughout (`zonemail.example.toml:82–126`). Its API response envelope is
  "borrowed verbatim from the janux project" (`zonemail/src/api.rs:8–10`).
- **Janux ships a `ZonemailMailer`** that POSTs to Zonemail's `POST /mail`
  with an optional Bearer token (`janux/src/mailer.rs:113–171`), selectable via
  `[seed.zonemail]` + `mail_backend = "zonemail"`.
- **Janux's forward-auth machinery** (`GET/POST /api/v1/auth/verify`, designed
  for Caddy `forward_auth` / nginx `auth_request`) can gate browser access to
  Zonemail's UI/docs, while Zonemail's native JWT verification gates API access.

The proposed integration is therefore two lanes:

- **Lane A (protection):** Janux authenticates principals; Zonemail authorizes
  them against mail resources. Two complementary enforcement points:
  **A1** offline JWT verification against Janux's JWKS (primary, all API traffic)
  and **A2** forward-auth through a reverse proxy (optional, browser/human traffic).
- **Lane B (mail):** Janux's magic-link / OTP emails are delivered by Zonemail's
  durable outbound queue via `POST /mail`.

Key risks found (detailed in §5, §7): a **port discrepancy** in janux's own docs
(8787 vs zonemail's default 8081), an **audience mismatch** (zonemail's example
`audience = "zonemail-api"` would reject every Janux token), and a **revocation
gap** (Janux revocations are invisible to Zonemail's offline verification).

---

## 2. Verified facts — Janux (`../janux` @ `e2c15c0`)

### 2.1 Mail backends (the Lane B seam)

- Pluggable `Mailer` trait (`janux/src/mailer.rs:51–56`) with three backends,
  selected by `build_mailer` (`mailer.rs:262`):
  | Backend | Struct | Transport | Config table |
  |---|---|---|---|
  | Resend (SaaS) | `ResendMailer` | HTTP to `api.resend.com` (overridable `base_url`) | `[seed.resend]` |
  | **Zonemail** | `ZonemailMailer` | **HTTP `POST {base_url}/mail`** | `[seed.zonemail]` |
  | SMTP relay | `SmtpRelayMailer` | `lettre`, relay `host:port` only — never MX lookup | `[seed.smtp]` |
- `ZonemailMailer.send` (`mailer.rs:127–169`): POSTs JSON
  `{ "from", "to": [addr], "subject", "body": <html>, "content_type": "text/html" }`
  to `{base_url}/mail`; adds `Authorization: Bearer {api_token}` when configured
  (`mailer.rs:139–141`). Response handling:
  - `ok: false` (even on 2xx) → error carrying the body's `detail` (`mailer.rs:148–162`)
  - non-2xx → error carrying HTTP status + raw body (`mailer.rs:163–166`)
- `ZonemailDTO` (`janux/src/config.rs:99–109`):
  `{ base_url, from, template, verify_url, api_token: Option<String> }`. The
  `api_token` doc-comment: "Bearer token presented when Zonemail's API auth is
  enabled. Absent by default."
- Backend selection (`docs/config-guide.md:269–274`, `mailer.rs:244–260`):
  `mail_backend` (per-tenant, inside `[[seed]]`) forces `"resend"` / `"zonemail"` /
  `"smtp"`; otherwise the **first configured backend wins, priority
  resend → zonemail → smtp**. Selection is **static config, not health-based** —
  there is no automatic failover between backends.
- No backend configured → the email factor errors with "No mail backend
  configured (set [seed.resend], [seed.zonemail], or [seed.smtp])"
  (`janux/src/email.rs:708`, `email.rs:1506`).
- Usage: the email factor's magic-link send and the add-email confirmation
  ceremony (`email.rs:705–730`, `email.rs:1503–1549`). Subjects come from locale
  files ("Janux login" / "Confirm your email").
- `verify_url` gotcha (`mailer.rs:36–41`): only the **PATH** is honored; the
  origin is replaced with the requesting domain's issuer at send time (the
  ceremony is domain-bound). One `verify_url` serves every registered domain.
- `template` resolves through the `pages_dir` chain
  (`{root}/{domain-id}/email-template.html → {root}/file → embedded`).
- `SmtpRelayDTO` (`config.rs:115–132`): `{ host, port (default 587), from,
  template, verify_url, user?, password?, tls, insecure? }`; `SmtpTls` =
  `plain | opportunistic | required (default) | implicit` (`config.rs:70–82`).
- Mail backends are **file-based config, per tenant, never stored in the DB** —
  edit `janux.toml` and restart (`docs/config.md:15`, `docs/config.md:43–47`).
- Janux's own docs already reference Zonemail as a first-class backend:
  `docs/config-guide.md:261–266`, `examples/janux.example.toml:241–247`
  (commented `[seed.zonemail]` template), migration export emits backend
  `"zonemail"` (`src/dump.rs:513–532`), seed parsing (`src/seed.rs:47,126,131,593`).

### 2.2 JWTs, keys, and JWKS (the Lane A1 seam)

- **RS256**, per-tenant keys with `kid` in the header (`janux/src/jwt.rs:160–161`);
  keys rotate with a drain window and the JWKS **publishes every key including
  retired ones** (`janux/src/key.rs:171–175`).
- Public endpoints (no auth) (`janux/src/router.rs:842–864`, `public_routes`):
  - `GET /.well-known/openid-configuration` — discovery; advertises
    `jwks_uri = {base}/.well-known/jwks.json` (`oidc.rs:870`)
  - `GET /.well-known/jwks.json` — the key set (`key.rs:567` `jwks_endpoint`)
  - Both are **tenant-scoped by the request `Host`** (tenancy resolves from the
    Host header, `utils.rs:428` `resolve_host`), so a verifier must fetch the
    JWKS **at the tenant's origin**.
- Wire format of every Janux token (`janux/src/jwt.rs:20–40`, `Claim<T>`):

  ```json
  {
    "iss": "<tenant-visible origin>",   // get_issuer (utils.rs:584); compared byte-for-byte
    "sub": "<user UUID>",               // = JwtData.user
    "aud": "<string>",                  // single string, NOT an array
    "exp": …, "iat": …, "nbf": …,
    "nonce"?, "auth_time"?, "acr"?, "amr"?, "at_hash"?,
    // ── #[serde(flatten)] JwtData — these land at TOP LEVEL on the wire ──
    "user": "<UUID>", "username": "…", "domain": "…",
    "mfa": [ … ],                        // array of strings
    "roles": [ … ],                      // array of strings (HashSet → JSON array)
    "typ"?: "api_key+jwt"                // only on API keys; absent for sessions
  }
  ```

  `JwtData` is `janux/src/db.rs:157–175`; `API_KEY_TYP = "api_key+jwt"` at
  `db.rs:180`. **Important:** because `data` is `#[serde(flatten)]`, `roles` is
  a **top-level claim on the wire** even though Rust code reads it as
  `claims.data.roles`.
- Audience semantics (`jwt.rs:101`: "aud = client_id — not the issuer!";
  `jwt.rs:196–203`: janux leaves `validate_aud = false` and pushes audience
  checks to callers):
  - **Session tokens & API keys:** `aud` = the tenant **domain**
    (`db.rs:262–284`, `db.rs:396–434` — `mint_api_key` passes
    `client_id: domain.to_string()`).
  - **OIDC `/token` ID tokens:** `aud` = registered `client_id`.
  - **client_credentials machine tokens:** `aud` = domain when the client has
    `aud_is_domain` (the default), else `client_id` (`oidc.rs:436–448`).
- Clock grace on janux's own verification paths: `VERIFICATION_GRACE_MINUTES = 2`
  (`jwt.rs:179`).
- `janux jwks [domain]` CLI prints the tenant JWKS to stdout explicitly for
  "PostgREST-style" offline verifiers (`README.md:59`, `main.rs:114–118`,
  `db.rs:1660–1712` `export_jwks`).

### 2.3 API keys (machine credentials)

- An API key **is a session-shaped RS256 JWT** stamped `typ = "api_key+jwt"`,
  carrying the minting identity, `mfa` frozen at mint time, and an **optional
  role subset** (`janux/src/apikey.rs:1–45`, `db.rs:396–434`). It "verifies like
  every other Janux token" — including through `/api/v1/auth/verify`.
- Role subsets are enforced: requested roles must be a subset of the owner's
  current roles — no escalation (`apikey.rs:370–386` `resolve_api_key_roles`).
- Lifetime: clamped to **[1 hour, 1 year]** (`utils::API_KEY_MIN/MAX_LIFETIME_SECS`,
  `db.rs:404`); API keys are never refreshed (`db.rs:442–446`).
- Mint paths:
  - `POST /api/v1/auth/api-key` (session-gated) (`apikey.rs:467–579`)
  - `janux mint <domain> <username> [roles...] [--issuer <url>] [--lifetime <secs>] [--label <name>]`
    (cold CLI, `main.rs:82–113`, `apikey.rs:1151–1263`). `--issuer` is
    canonicalized and **compared byte-for-byte at verification** — it must be
    the client-visible origin (`apikey.rs:1175–1177`, test at `apikey.rs:1421–1446`).
  - Seed: `[[seed.api_keys]]` (`examples/janux.example.toml:362–369`).
- **Revocation:** an API key is a stateless JWT; the revocation store (token
  string blacklist) is its **only kill switch**, and *janux's own verification
  paths* consult it (`README.md:64–71`). Verification never consults the user
  row. Deleting/deactivating the owner poisons the keys.

### 2.4 Forward-auth (the Lane A2 seam)

- Verify endpoint: **`GET|POST /api/v1/auth/verify`** (`router.rs:161–168`,
  `verify.rs:7–64`) — "Verify JWT, entry for forward-auth".
- Proxy contract: the reverse proxy rewrites the request line to this endpoint
  and reports the original request via `X-Forwarded-Uri` / `X-Forwarded-Method` /
  `X-Forwarded-Host`. Those headers steer the policy decision **only when
  `trust_forwarded_headers = true`**; otherwise the real request is evaluated, so
  a forged header cannot authorize anything (`verify.rs:15–20`, `utils.rs:547`
  `forwarded_origin`, `server.rs:335–353`).
- Decision semantics (`verify.rs:37–63`): `200` allow · `401` deny (with
  `WWW-Authenticate: Bearer`) · `403` + `X-MFA-Required: true` for MFA step-up.
- `forward_auth_redirect = true` (config, `server.rs:353`): an **unauthenticated
  forwarded probe** gets `303 → /login` (tenant-scoped `redirect_url`,
  `domain.rs:23–24`) instead of a bare 401 — the bounce lives on the auth side so
  it works for Caddy and nginx alike (`examples/oauth2-provider-client/Caddyfile:27–35`).
- Policy engine: default-deny RBAC; `[[seed]] policies = [{ domain, resource,
  role, source?, target?, mfa?, allowed? }]`; **exact path match — no wildcards**
  (`docs/config-guide.md:88–110`). `source`/`target` enable conditional
  self-scoping grants.
- Janux has **no built-in reverse proxy**; the examples use Caddy
  `forward_auth` / nginx `auth_request`:
  ```
  # examples/oauth2-provider-client/Caddyfile:45–55
  @appName path /app
  handle @appName {
      forward_auth auth:8080 { uri /api/v1/auth/verify }
      reverse_proxy app:80
  }
  ```
- The verify path accepts **both** cookie sessions and Bearer JWTs (API keys
  included), so a proxy gate works for humans and machines alike.

### 2.5 OIDC provider surface (relevant extras)

- Full IdP: authorization code + PKCE, refresh rotation with reuse detection,
  `/userinfo`, discovery, **introspection (RFC 7662, `/introspect`,
  `router.rs:903`, response shape `oidc.rs:3955–3979`)**, revocation (RFC 7009),
  DCR (RFC 7591), device flow, back-channel logout.
- **client_credentials** mints a long-lived, session-shaped JWT bound to the
  client's service identity; **roles come from the effective scope** (requested
  ∩ admin-registered machine scopes; a client can never exceed its registration
  consent) (`oidc.rs:425–435`). Public clients are refused.
- Multi-tenancy: tenants resolve from the request `Host`; each has its own
  signing keys, policies, and provider config, isolated by `tenant_id` in one
  shared DB (`README.md:20`, `utils.rs:428`).

### 2.6 Config shape (top level)

```toml
data_dir / database_url / encryption_key / on_conflict
trust_forwarded_headers = true      # required for forward-auth gating
forward_auth_redirect   = true      # 303 → /login on unauth probes
[bind] address, port
[[seed]]                            # one per tenant
  name, domains = [{ id, cors, cookie_scope?, redirect_url? }], pages_dir
  roles = [...], users = [...], policies = [...]
  mail_backend = "zonemail"         # forces resend|zonemail|smtp
  [seed.zonemail] base_url, from, template, verify_url, api_token?
  [seed.smtp]    host, port, from, template, verify_url, user?, password?, tls, insecure?
  [seed.resend]  from, resend_key, template, verify_url, base_url?
  [seed.alisms]  (Aliyun SMS OTP)
  [seed.social]  presets, providers
  [[seed.oauth2_clients]] / [[seed.api_keys]]
```
Layering: `janux.toml` (or `JANUX_CONFIG_FILE`), repeatable `--config` (later
wins), `JANUX__*` env overrides everything.

---

## 3. Verified facts — Zonemail (this repo @ `6e717e1`)

### 3.1 API authentication (`src/auth/`)

- `AuthService` is a **verifier, not an authz server**: "roles, grants, and the
  verification key material are declared in the `[auth]` config table" and "the
  upstream auth server (e.g. Janux) mints the JWTs"
  (`src/auth/policy.rs:1–8`, `src/auth/mod.rs:1–19`, `docs/DESIGN.md` §5).
  There is **no login endpoint and no token minting**.
- Wired as a Salvo `AuthGuard` hoop over the whole API router
  (`src/runtime.rs:81–84`, `src/app.rs:40`).
- **Enabled by default, fails closed at boot:** `auth.enabled = true` is the
  default; boot errors with `NoKeyMaterial` / `NoRoles` rather than running an
  open API (`src/auth/mod.rs:207–229`). `health` / `doc` / `metrics` stay public
  (`src/config.rs:235–237`).
- Verification (`src/auth/mod.rs:298–328`):
  - Bearer extraction, case-insensitive scheme (`mod.rs:484–494`).
  - **Algorithm allow-list checked before any key is touched** — blocks
    `alg=none` and HS↔RS confusion (`mod.rs:298–302`). Defaults per key kind:
    `secret` → HS256; JWKS/issuer kinds → **RS256, ES256** (`config.rs:336–341`).
  - `iss` (optional, `set_issuer`), `aud` (optional, `set_audience`),
    `exp`/`nbf` with `clock_skew_secs` leeway (default 30).
- **Role claims are configurable and flexible** (`mod.rs:96–142`):
  `role_claims` names one or more fields; each may be a **string, an array, or
  a dotted path** (`metadata.roles` walked by `split('.')`); all are unioned.
  Default is `["role"]`.
- Key sources (`src/config.rs:384–394` `KeysKind`):
  | kind | material | notes |
  |---|---|---|
  | `secret` | inline / env / b64 HMAC secret | dev or shared-secret deployments |
  | `jwks` | inline JWKS object in config | static |
  | `jwks_remote` | `jwks_url`, background refresh | `refresh_interval_secs` 300, `cache_ttl_secs` 300 defaults |
  | `issuer` | OIDC discovery `<issuer><discovery_path>` → `jwks_uri` | `discovery_path` default `/.well-known/openid-configuration`; `jwks_path` bypasses discovery |
  - For `jwks_remote` / `issuer`, zonemail can present a credential **to the auth
    server when fetching the JWKS**: `janux_token` / `janux_auth_header`
    (default `Authorization`) / `janux_bearer` (default true)
    (`config.rs:290–311`, `keys.rs:252–296` `HttpKeysFetcher`).
  - `fail_closed = true` (default): source unreachable + empty cache ⇒ 401;
    `false` ⇒ fail-open with a warning (`mod.rs:283–290`).
- Rejections render an RFC-7807-style problem document
  `{status, type: "authentication_error", detail}` with 401/403
  (`mod.rs:505–513`, `src/auth/guard.rs`).
- Governed resources = **first path segment, lowercased**: `domains`,
  `mailboxes`, `records`, `mail`, `services`, `messages` (`policy.rs:12–20`).
  Paths outside the governed surface (static files, unknown paths) are not
  gated by the policy but are handled by the router.

### 3.2 Roles & grants

- Config-only model: `[auth.roles.<name>]` with `grants: [...]` and
  `extends: [...]` (transitive, cycle-safe) (`config.rs:253–267`).
- Grant grammar (`policy.rs:70–122`): `"*"` / `"*:*"` · `"res:*"` · `"*:verb"` ·
  `"res:verb"`. Verbs: `read` (GET/HEAD/OPTIONS), `write` (POST/PUT/PATCH +
  anything else), `delete` (DELETE). Unknown grants ignored, **unknown roles
  denied (default-deny)**.
- No built-in roles — every grant is operator-defined.

### 3.3 REST API, envelope, and `POST /mail` (the Lane B seam)

- Success envelope `{ "ok": true, "data": … }` — explicitly "borrowed verbatim
  from the `janux` project so the two services speak the same wire contract"
  (`api.rs:8–10`, `api.rs:113–124`). Errors: `ApiProblem {status, type, detail}`.
  Lists paginate with `limit`/`offset` (default 50, cap 200) returning
  `Page<T> {items, limit, offset, next_offset}` (`api.rs:126–171`).
- `POST /mail` DTO (`api.rs:1424–1440`):

  ```rust
  pub struct SendEmail {
      pub from: String,                    // MUST be a provisioned mailbox → 409 otherwise
      pub to: Vec<String>,
      #[serde(default)] pub cc: Vec<String>,
      #[serde(default)] pub bcc: Vec<String>,   // metadata-only; stripped from the wire
      pub subject: Option<String>,
      pub body: String,                    // text or HTML
      #[serde(default)] pub content_type: Option<String>,  // default text/plain
  }
  ```

  Response: `{ message_id, outbound_ids }` — one durable outbound job per
  de-duplicated recipient; first recipient stores the `Message`, the rest reuse
  it via `enqueue_forward`. Empty recipients ⇒ 400; unprovisioned sender ⇒ 409.
  **No raw-MIME input, no attachments** (single-part body built with `lettre`).
- Enqueue is **fast and non-blocking**: `enqueue_outbound` does no network I/O —
  it writes one `Message` row (lossless raw MIME) + one `Outbound` row
  (`Queued`) (`src/send.rs:153–231`). The background worker polls every ~5 s,
  claims jobs in a `BEGIN IMMEDIATE` transaction (no double-send across
  workers), resolves recipient MX by priority, delivers via `lettre`, retries
  with exponential backoff (base 60 s, max 1 h, 8 attempts; 5xx ⇒ permanent
  fail), appends a `DeliveryStatus` audit row per attempt, and reclaims
  crash-stale `InProgress` jobs after 5 min (`send.rs:285+`).
- Other routes: domains / mailboxes / records CRUD (create-domain idempotent),
  message history (`/mailboxes/{id}/messages`, `/inbox`, `/sent`, single-message
  GET includes `raw_base64`), service control (`/services`, start/stop/mode),
  public `/health`, `/metrics`, `/doc/openapi.json`, `/doc` (Scalar UI)
  (`api.rs:2194–2283`).

### 3.4 SMTP inbound — **not** a submission service

- All listeners run `require_auth: false` — **there is no SMTP AUTH at all**
  (`src/email.rs:284,300,318`).
- `handle_rcpt` accepts **only provisioned mailboxes**; everything else is
  rejected — deliberately not an open relay (`email.rs:57–78`).
- Inbound: lossless storage, `Message-ID` de-duplication, and `forward_to`
  re-enqueues the same stored `Message` for delivery (`email.rs:201–218`).
- ⇒ **Janux cannot submit mail to Zonemail over SMTP.** The only programmatic
  send path is `POST /mail` — which is exactly what `ZonemailMailer` uses.

### 3.5 Outbound delivery config (`[outbound]`)

- `tls = "plain"` (default, MX-to-MX :25) | `"opportunistic"` (STARTTLS,
  MITM-risky) | `"required"` (STARTTLS mandatory) | `"implicit"` (SMTPS :465);
  `submission_port` (0/omitted ⇒ 25; 587 ⇒ STARTTLS; 465 ⇒ SMTPS);
  `relay = { host, port?, user, password | password_env }` fixes a single
  authenticated upstream and **skips MX resolution entirely**; `insecure`
  (dev-only) accepts unverified certs (`config.rs:661–700`,
  `send.rs:500–520,584–595,617–621`, `zonemail.example.toml:190–236`).
- **No DKIM signing exists** in the feature set (README capability list; nothing
  in `src/`). SPF/PTR are operator DNS concerns; DKIM would have to come from a
  `[outbound] relay` provider.

### 3.6 Misc operational facts

- Single binary/process: API + outbound worker always on; SMTP/DNS/SMTPS are
  controllable listeners (`src/services.rs:107–121`; modes
  `full|api|smtp|dns|off`). Storage: Toasty over Turso/libSQL file or
  PostgreSQL (`database_url` scheme).
- Privileged ports: DNS 53 / SMTP 25 need `--cap-add NET_BIND_SERVICE` or
  `ZONEMAIL__DNS` / `ZONEMAIL__SMTP` overrides (`README.md:138–140`).
- Config: `zonemail.toml` optional in CWD + `ZONEMAIL__*` env overrides
  (`__` separator) (`src/config.rs:118–129`).
- **No built-in rate limiting / CSRF middleware**; the unauthenticated SMTP port
  should be gated at the network layer (`README.md:163–164`).
- Default API port **8081** (`zonemail.example.toml:19`; Docker docs
  `-p 8081:8081`).
- Existing Janux references in this repo: envelope borrowing (`api.rs:8–10`),
  router mirroring (`api.rs:2270`), "upstream auth server (e.g. Janux)"
  (`policy.rs:5–6`), `janux_*` JWKS-fetch credential fields
  (`config.rs:290–311`), janux-URL examples in `zonemail.example.toml:82–126`,
  and test fixtures using issuer `https://janux.example/auth` / audience
  `zonemail-api` (`src/auth/mod.rs:526–527,734–735`).

---

## 4. Compatibility matrix (wire contracts, verified)

| Contract point | Janux side | Zonemail side | Verdict |
|---|---|---|---|
| Send endpoint | `ZonemailMailer` POSTs `{base_url}/mail` (`mailer.rs:129`) | `POST /mail` route (`api.rs`) | ✅ match |
| Send DTO | `{from, to:[addr], subject, body, content_type:"text/html"}` (`mailer.rs:132–138`) | `SendEmail {from, to[], cc[], bcc[], subject?, body, content_type?}` (`api.rs:1424–1440`) | ✅ subset-compatible; `cc`/`bcc` simply omitted |
| Success envelope | parses `{ok, data}` | emits `{ok:true, data}` (`api.rs:113–124`, borrowed from janux) | ✅ match |
| Error envelope | `ok:false` → reads `detail`; non-2xx → status + raw body (`mailer.rs:148–166`) | errors are RFC-7807 `{status, type, detail}` on non-2xx | ✅ handled via the non-2xx branch (the `ok:false` branch is effectively dead code for zonemail, harmless) |
| Auth to the API | optional `Authorization: Bearer {api_token}` (`mailer.rs:139–141`) | Bearer JWT verification when `auth.enabled` | ✅ match |
| Signature algorithm | RS256 + `kid` (`jwt.rs:160`) | allow-list incl. RS256; JWKS kinds default RS256/ES256 (`config.rs:336–341`) | ✅ match (pin explicitly) |
| Role claim location | top-level `roles` array (serde flatten, `jwt.rs:38`) | `role_claims` configurable, dotted paths supported (`mod.rs:96–142`) | ✅ `role_claims = ["roles"]` works as-is |
| Subject claim | `sub` = user UUID | `subject_claim` default `"sub"` | ✅ match |
| Key distribution | public `/.well-known/jwks.json` + OIDC discovery, tenant-scoped by Host (`router.rs:863–864`) | `jwks_remote` / `issuer` kinds with background refresh + cache (`keys.rs`) | ✅ match (single-tenant-origin caveat, §5.7) |
| Key rotation | retired keys published during drain (`key.rs:171–175`) | refresh 300 s + cache TTL 300 s | ✅ compatible |
| Audience | `aud` = tenant domain (keys/sessions) or client_id (OIDC) — single string | optional `audience` check via `set_audience` | ⚠️ **mismatch with zonemail's example** (§5.2) |
| Revocation | janux revocation store, consulted **only by janux** | offline JWKS verification only | ⚠️ **gap** (§5.4, §7) |
| Sender identity | `from` configurable per tenant | `from` **must be a provisioned mailbox** (409) | ⚠️ provisioning prerequisite (§6.6) |

---

## 5. Discrepancies & gaps found

1. **Port discrepancy in janux's docs.** `janux/examples/janux.example.toml:243`
   and `janux/docs/config-guide.md:262` show `base_url = "http://…:8787"`, but
   Zonemail's default API port is **8081** (`zonemail.example.toml:19`).
   Whichever is canonical, the docs should agree; otherwise the first
   integration attempt gets connection-refused. (Fix: use zonemail's real port,
   or set `ZONEMAIL__API=8787`.)
2. **Audience mismatch.** `zonemail.example.toml:83` suggests
   `audience = "zonemail-api"`, but Janux never emits that value: API keys and
   sessions carry `aud` = tenant domain; OIDC `/token` and (by default)
   client_credentials tokens carry `aud` = client_id/domain (§2.2). Setting that
   audience in zonemail would **reject every Janux token**. Decision needed:
   omit `audience`, or pin it to the tenant domain (§11.1).
3. **`typ` is not enforced by zonemail.** A user *session* JWT and an
   `api_key+jwt` both verify identically at zonemail (signature + claims). The
   practical boundary is the role→grant mapping, so least-privilege role
   hygiene (§6.5) matters more than usual. A `typ`/claim filter in zonemail is a
   possible future hardening.
4. **Revocation visibility gap.** Janux's revocation store is consulted only by
   janux's own verify paths. Zonemail verifies offline, so a revoked `api_token`
   **remains valid at zonemail until `exp`**. See §7 for mitigations.
5. **No DKIM in zonemail.** Outbound is unsigned MX-to-MX (or via `[outbound]
   relay`). Magic-link mail to Gmail/Yahoo (bulk-sender rules) will increasingly
   spam-folder without DKIM — a relay provider supplies it; direct MX does not.
6. **No health-based mail failover in janux.** Backend selection is static
   priority (resend → zonemail → smtp) or forced; a downed zonemail does not
   reroute to `[seed.smtp]`. The email ceremony simply surfaces the send error.
7. **JWKS/discovery are tenant-scoped by `Host`.** A zonemail instance configured
   with one issuer trusts one tenant's keys. Multi-tenant janux + one zonemail =
   zonemail must point at the specific tenant origin it cares about.
8. **Janux policies are exact-path (no wildcards).** Forward-auth policy rows
   must enumerate each protected path (e.g. `/doc` and `/doc/openapi.json`
   separately if both are gated).
9. **`ZonemailMailer` has no token-refresh flow.** It presents a static
   `api_token` forever; there is no client_credentials fetch/refresh loop. Fine
   for API keys (they are long-lived by design); a future OIDC-native variant
   would need code.
10. **Zonemail has no rate limiting / CSRF middleware** (`README.md:163–164`) —
    relevant if the API or the SMTP port is exposed; gate at the proxy/firewall.

---

## 6. Proposed integration design

```
                        ┌──────────────────────────────────────────────┐
                        │                  Janux                       │
  browser ──HTTPS──► Caddy ──forward_auth──► /api/v1/auth/verify       │
   (cookie)            │            (policy: role × exact path)        │
                        │                                              │
                        │   OIDC IdP · RS256 keys · JWKS               │
                        │   /.well-known/jwks.json (public)            │
                        │   janux mint → API-key JWT                   │
                        └───────▲──────────────────┬───────────────────┘
                 JWKS refresh   │                  │  POST /mail
                 (bg, 300s,     │                  │  Bearer <api-key JWT>
                  fail-closed)  │                  │  {from,to[],subject,
                        ┌───────┴──────────────────▼───────────────────┐
   machine caller ───►  │                 Zonemail                     │
   Bearer <JWT>          │  REST API (verifies iss/aud/roles offline)  │
                        │  SMTP :25 in · queue worker → MX/relay out   │
                        │  authoritative DNS :53                      │
                        └─────────────────────────────────────────────┘
```

### 6.1 Lane A1 — offline JWT verification (primary; all API/machine traffic)

Zonemail verifies RS256 signatures against a cached Janux JWKS and maps the
`roles` claim to its own grant policy. No per-request dependency on Janux:
a Janux outage does not take the Zonemail API down (until the JWKS cache goes
stale with `fail_closed = true`).

```toml
# zonemail.toml
[auth]
enabled         = true
issuer          = "https://auth.example.com"   # Janux tenant origin, byte-for-byte
clock_skew_secs = 30
subject_claim   = "sub"
role_claims     = ["roles"]                    # top-level array (serde flatten)
public          = ["health", "doc"]           # defaults; metrics also public

[auth.keys]
kind        = "issuer"                        # OIDC discovery → jwks_uri
issuer      = "https://auth.example.com"
algorithms  = ["RS256"]                       # pin explicitly
fail_closed = true
# refresh_interval_secs = 300 / cache_ttl_secs = 300 — defaults are fine

[auth.roles.zonemail-admin]    grants = ["*"]
[auth.roles.zonemail-operator] grants = ["mailboxes:*", "domains:read", "records:read", "*:read"]
[auth.roles.zonemail-viewer]   grants = ["domains:read", "records:read", "mailboxes:read", "messages:read"]
[auth.roles.zonemail-mailer]   grants = ["mail:write"]   # least privilege for Janux itself
```

`kind = "issuer"` is the OIDC-native choice (janux publishes discovery +
`jwks_uri`, both public). `kind = "jwks_remote"` straight at
`/.well-known/jwks.json` is equivalent. The `janux_token` /
`janux_auth_header` / `janux_bearer` fields only matter if discovery is ever
put behind auth.

### 6.2 Lane A2 — forward-auth proxy (optional; browser/human traffic)

For humans (Scalar docs UI, any future admin console), reuse janux's existing
forward-auth machinery exactly as `examples/oauth2-provider-client` does:

```
mail.example.com {
    @ui path /doc /doc/*
    handle @ui {
        forward_auth auth:8080 { uri /api/v1/auth/verify }
        reverse_proxy zonemail:8081
    }
    handle {
        reverse_proxy zonemail:8081     # API: Bearer JWT is the gate (A1)
    }
}
```

with janux config `trust_forwarded_headers = true`,
`forward_auth_redirect = true` (303 → `/login` for browsers), and exact-path
policy rows, e.g. `{ domain = "auth.example.com", resource = "/doc", role = "admin" }`
(remember: exact match, enumerate paths — §5.8).

**Why keep both lanes rather than proxying everything through janux:**

1. *They authorize different things.* Janux policies answer "may this session
   reach this path" (with MFA step-up). Zonemail grants answer "may this
   principal do this verb on this resource" (`mail:write`, `mailboxes:*`).
   Replicating zonemail's grant grammar in janux policies would be duplication
   with worse ergonomics.
2. *Defense in depth.* If the API is reachable off-proxy (internal networks,
   debugging), A1 still holds. Never "fix" a 401 with `auth.enabled = false`.
3. *Resilience.* A1 survives Janux outages; a proxy-only gate does not.

The proxy gate also works for Bearer tokens (janux `verify` accepts API keys),
so double-gating the API through the proxy is possible for deployments that
want per-request revocation checks — at the cost of a Janux round-trip per
request. Reserve that for what needs it.

### 6.3 Claim alignment (the details that bite)

| Claim | Janux emits (API key / session) | Zonemail config | Note |
|---|---|---|---|
| `alg` | RS256, per-tenant key + `kid` | `algorithms = ["RS256"]` | JWKS kinds default RS256/ES256 — compatible; pin anyway |
| `iss` | canonical tenant origin | `auth.issuer` = same | **byte-for-byte**; `janux mint --issuer` must be the origin clients reach |
| `aud` | tenant **domain** (single string) | *omit* `audience`, or pin to the domain | ⚠️ never `"zonemail-api"` (§5.2) |
| `roles` | top-level string array | `role_claims = ["roles"]` | no dotted path needed (§2.2) |
| `sub` | user UUID | `subject_claim = "sub"` (default) | identity/audit only |
| `typ` | `api_key+jwt` on keys; absent on sessions | not checked | session JWTs also verify (§5.3) |
| `exp` | unix secs | `clock_skew_secs = 30` | janux allows 2 min grace; NTP on both hosts is the real fix |

### 6.4 Role mapping & least privilege

Mapping is **name-matching**: Janux role strings in `roles` ↔ Zonemail
`[auth.roles.*]` names. Recommended convention: dedicated, Zonemail-scoped
Janux roles rather than reusing `admin`/`user`.

```bash
# janux seed: dedicated machine user with a single role
#   users = [{ external_id = "zonemail-mailer", roles = ["zonemail-mailer"], … }]
#   roles = ["root", "admin", "user", "zonemail-mailer"]

janux mint auth.example.com zonemail-mailer zonemail-mailer \
  --issuer https://auth.example.com --lifetime 7776000   # 90 days
```

The minted key goes into janux's `[seed.zonemail] api_token` (Lane B) and
nowhere else. `janux mint` enforces subset-of-owner-roles (no escalation), and
the key carries only `zonemail-mailer`, which Zonemail maps to `mail:write` —
the mailer can enqueue sends but cannot provision domains/mailboxes or read
message history. Human operators get separate keys/roles
(`zonemail-operator`, `zonemail-admin`).

### 6.5 Lane B — Zonemail delivers Janux mail (config + provisioning only)

```toml
# janux.toml, inside the tenant's [[seed]]
mail_backend = "zonemail"          # force it; default priority is resend → zonemail → smtp

[seed.zonemail]
base_url   = "http://zonemail:8081"   # ⚠️ zonemail's real API port — janux docs say 8787 (§5.1)
from       = "noreply@example.com"    # MUST be provisioned in zonemail, else 409
template   = "email-template.html"
verify_url = "https://auth.example.com/login"   # only PATH honored; origin swapped per domain
api_token  = "<output of janux mint>"
```

Why this seam is right: `POST /mail` returns as soon as Zonemail **enqueues**
(durable in-DB queue, no network I/O on the request path — §3.3), so the login
ceremony never blocks on SMTP; delivery, retries, and audit are Zonemail's
problem. The alternative — pointing `[seed.smtp]` at Zonemail's port 25 —
**cannot work**: Zonemail's inbound SMTP has no AUTH and only accepts
provisioned mailboxes (§3.4). It is deliberately not a submission service.

**Zonemail-side provisioning checklist:**

1. `domains = ["example.com"]` + the `noreply@example.com` mailbox
   (config seed or `POST /mailboxes`).
2. MX for `example.com` — Zonemail is authoritative DNS, so it can serve its own
   MX/TXT records (`records = [...]` or `POST /records`).
3. **SPF** TXT record for the sending path.
4. Delivery posture decision (§11.3): `[outbound] relay` through an
   authenticated provider (production norm; provider supplies DKIM/reputation)
   vs. direct MX-to-MX with a clean IP + SPF + PTR (fully self-hosted; no DKIM —
   §5.5 — deliverability risk with major providers).

**Reply path (bonus):** because Zonemail also *receives* mail for provisioned
mailboxes, a `support@example.com` address can capture replies to
notifications. Janux does not consume inbound mail today, but the address space
is there.

### 6.6 Deployment sketch

A docker-compose stack mirroring janux's `examples/oauth2-provider-client`
pattern (Caddy + services), or two hosts with the same trust relationships:

- `auth.example.com` → Janux. **HTTPS mandatory** (session cookie is `Secure`;
  needed for the forward-auth lane and magic links).
- `mail.example.com` (or `zonemail.internal:8081`) → Zonemail API. TLS at Caddy
  if exposed; private-network HTTP is acceptable for the machine lane (the API
  is not the trust anchor; Janux→Zonemail carries a Bearer token).
- Zonemail SMTP :25 / DNS :53 are privileged ports —
  `--cap-add NET_BIND_SERVICE` or `ZONEMAIL__SMTP=2525` / `ZONEMAIL__DNS=5353`.
- DNS: if `example.com` (the mail domain) is served by Zonemail, delegate its NS
  to Zonemail and let it answer MX/SPF itself.
- No rate limiting in zonemail (§5.10) — throttle/expose deliberately at the
  proxy or firewall.

---

## 7. Token lifecycle & the revocation gap

The one place the clean design has a real caveat — it should be a documented
decision, not a surprise:

- **Janux API-key revocation is invisible to Zonemail.** Janux's revocation
  store is only consulted by Janux's own verify paths (`README.md:64–71`).
  Zonemail verifies offline (signature + `exp`), so a revoked `api_token` keeps
  working at Zonemail **until `exp`**.
- Mitigations, in order of cleanliness:
  1. **Short lifetimes + rotation runbook** (30–90 days; `janux mint` clamps
     1 h–1 y). Revoke in Janux *and* re-mint; the old key still verifies at
     Zonemail until expiry, so rotation discipline matters more than revocation.
  2. Route sensitive Zonemail traffic through the forward-auth proxy (live
     Janux check per request) — heavier; reserve the strong guarantee for what
     needs it.
  3. **Future code change:** Zonemail calls Janux's RFC 7662 introspection
     endpoint (`/introspect` exists, `oidc.rs:3955–3979`) with a short cache.
     Not supported today; roadmap item if revocation latency becomes a
     requirement.
- **Key rotation is handled well:** per-tenant rotation + JWKS drain publishing
  retired keys (`key.rs:171–175`) + Zonemail's 300 s background refresh absorb
  rotation transparently.
- **`typ` not enforced** (§5.3): session JWTs and API keys both verify; the
  role→grant mapping is the real boundary.

---

## 8. Failure-mode matrix

| Failure | Janux impact | Zonemail impact | Behavior / mitigation |
|---|---|---|---|
| Janux down | login ceremonies stop (it *is* the IdP) | API keeps verifying offline from cached JWKS | After cache TTL with `fail_closed = true`: new verifications ⇒ 401. Inbound SMTP + outbound queue **unaffected** (no JWT involvement) |
| Zonemail down | `POST /mail` fails; magic-link ceremony surfaces the error | — | OIDC provider, sessions, passkeys fine. Backend selection is static (§5.6) — no auto-failover to `[seed.smtp]` |
| JWKS endpoint unreachable | — | background refresh fails | `fail_closed = true` (default) denies when cache empty **and** stale; cached keys keep serving meanwhile |
| Clock skew | tokens rejected early/late | same | `clock_skew_secs = 30`; janux grace 2 min; NTP on both hosts |
| Stolen `api_token` | revoke + re-mint | **still valid until `exp`** | §7 |
| Unprovisioned `from` | mailer logs status + body from 409 | — | provisioning checklist (§6.5); fail loudly at first ceremony in staging |
| Janux key rotation | — | transparent | JWKS drain + 300 s refresh (§7) |

---

## 9. What is config-only today vs. what would need code

**Config-only (ships as-is):**
- Both lanes end to end: `ZonemailMailer` + `[seed.zonemail]`; Zonemail `[auth]`
  with `kind = "issuer"`/`jwks_remote`, `role_claims = ["roles"]`; forward-auth
  policies + Caddy; `janux mint` keys; role→grant mapping.

**Known gaps / future candidates (all small, none blocking):**
1. **Audience binding** — decide omit vs. pin-to-domain (§11.1); alternatively
   Janux could grow a per-client audience for machine tokens.
2. **Revocation visibility** at offline verifiers — introspection or a `typ`
   filter in Zonemail (§7).
3. **DKIM signing** in Zonemail, or rely on `[outbound] relay` (§5.5).
4. **Health-based mail-backend failover** in Janux (§5.6).
5. **Docs/example alignment** — fix the 8787-vs-8081 discrepancy (§5.1); add an
   `examples/zonemail-integration/` scenario in Janux (compose + Caddyfile +
   seeded config + a smoke test that a magic link arrives) and a "running behind
   Janux" section in Zonemail's docs. Both repos already hint at each other;
   making it concrete is cheap.
6. **Client_credentials refresh in `ZonemailMailer`** — today it presents a
   static `api_token` only (§5.9).

---

## 10. Reference index (verified citations)

**Janux (`e2c15c0`)**
- `src/mailer.rs` — Mailer trait (51–56); ZonemailMailer (113–171);
  SmtpRelayMailer (173–242); TenantMailConfig/build_mailer (244–262);
  verify_url PATH-only (36–41); zonemail tests (510–572)
- `src/config.rs` — ZonemailDTO (99–109); SmtpRelayDTO (115–132);
  SmtpTls (70–82); SessionDTO redirect_url (27)
- `src/jwt.rs` — Claim<T> + serde flatten (20–40); RS256+kid (160–161);
  grace 2 min (179); validate_aud=false (196–203); aud=client_id (101)
- `src/db.rs` — JwtData (157–175); API_KEY_TYP (180); mint_api_key (396–434);
  jwt_authenticate client_id=domain (262–284); export_jwks (1660–1712)
- `src/apikey.rs` — role subset (36–39, 370–386); mint handler (467–579);
  CLI mint + issuer canonicalization (1151–1263); byte-for-byte iss test (1421–1446)
- `src/verify.rs` — verify endpoint (7–64); X-Forwarded-* trust gate (15–20);
  303 redirect (47–53); WWW-Authenticate (58–63)
- `src/router.rs` — auth/verify GET+POST (161–168); public discovery/JWKS (842–864);
  /introspect (903)
- `src/oidc.rs` — aud_from_client (436–448); client_credentials roles-from-scope (425–435);
  jwks_uri (870); introspection response (3955–3979)
- `src/key.rs` — build_jwks publishes retired keys (171–175); jwks_endpoint (567)
- `src/utils.rs` — resolve_host (428); forwarded_origin (547); get_issuer (584)
- `src/email.rs` — no-backend error (708, 1506); ceremony sends (705–730, 1503–1549)
- `examples/oauth2-provider-client/Caddyfile` — forward_auth flow (20–35, 45–55)
- `examples/janux.example.toml` — [seed.zonemail] template (241–247); [[seed.api_keys]] (362–369)
- `docs/config.md` (15, 43–47); `docs/config-guide.md` (88–110, 261–283)

**Zonemail (`6e717e1`)**
- `src/auth/mod.rs` — verifier doc (1–19); role-claim extraction + dotted paths (96–142);
  AuthService (164–183); fail-closed build (207–244); enforce decision matrix (252–293);
  verify + alg allow-list (298–328); key material per kind (389–437); secret resolution (441–476);
  bearer extraction (484–494); problem rendering (505–513)
- `src/auth/policy.rs` — "upstream auth server (e.g. Janux)" (1–8); resources (12–20);
  grant grammar (70–122)
- `src/auth/keys.rs` — HttpKeysFetcher + janux_* credential fields (252–296)
- `src/config.rs` — AuthConfig (165–331); public defaults (235–237); RoleConfig (253–267);
  janux_* fields (290–311); default algorithms (336–341); KeysKind (384–394);
  OutboundConfig (661–700); env overrides (118–129)
- `src/api.rs` — envelope borrowed from janux (8–10); ApiResponse (113–124);
  Page (126–171); SendEmail (1424–1440); raw_base64 (1649–1654, 1842–1846);
  routes (2194–2283); router mirrors janux (2270)
- `src/send.rs` — enqueue_outbound (153–231); enqueue_forward (250–275);
  worker (285+); relay skips MX (500–520, 584–595); AUTH PLAIN (617–621)
- `src/email.rs` — provisioned-only RCPT (57–78); inbound flow (201–218);
  require_auth:false (284, 300, 318)
- `src/services.rs` — BootMode (107–121); `src/runtime.rs` — AuthGuard wiring (81–84)
- `zonemail.example.toml` — api=8081 (19); [auth] janux examples (62–143);
  audience="zonemail-api" (83); [smtp_tls] (146–188); [outbound] (190–236)
- `README.md` — capabilities (24–111); exclusions incl. no rate limiting (146–164);
  privileged ports (138–140)

---

## 11. Open decisions for review

1. **Audience strategy** — omit `audience` in Zonemail (simplest; works with
   every Janux token kind), or pin it to the tenant domain (tighter binding,
   couples config to Janux tenancy)? *Recommendation: omit initially; revisit if
   tokens from other issuers must be excluded.*
2. **Proxy or not** — run the Caddy forward-auth lane (gates `/doc` and any
   future UI for humans), or keep it API-only with Bearer tokens?
   *Recommendation: run it — it is cheap and gives browsers the 303→login UX.*
3. **Delivery posture** — `[outbound] relay` through a provider (DKIM/reputation
   handled) vs. direct MX-to-MX with SPF/PTR (fully self-hosted; deliverability
   risk with Gmail/Yahoo, no DKIM in zonemail)?
   *Recommendation: relay for any audience outside your own domain.*
4. **Role naming** — dedicated `zonemail-*` roles in Janux (recommended) vs.
   mapping existing Janux roles (`admin` → `*`)?
5. **API-key lifetime & rotation runbook** — proposed 90 days with calendar
   rotation; confirm acceptable given the revocation gap (§7).
6. **Where the integration documentation lives** — new Janux
   `examples/zonemail-integration/` scenario, a Zonemail docs section, or both?
7. **Port canonicalization** — fix janux docs to 8081, or standardize on 8787?
   (§5.1)