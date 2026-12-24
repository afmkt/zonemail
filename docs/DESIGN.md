# Zonemail - System Design

Zonemail is a lightweight, custom-built email service and provisioning
microservice written in Rust. It combines a JSON API for dynamic email-address
provisioning, a minimal authoritative DNS server, and an inbound/outbound SMTP
pipeline into a single deployable that owns its own data and control plane.

---

## 1. System Architecture

```text
  Client / Frontend
    |  (HTTP provision + /services control)    |  (SMTP send / receive)
    v                                        v
 +---------------------+           +-----------------------------+
 | API + Services       |           | Inbound SMTP (smtpd)          |
 | salvo, :8081         |           |  STARTTLS (:25) + SMTPS (:465) |
 +----+----------------+           +-------------+----------------+
      |                                    |
      +-------------------+--------------------+
                                v
            +-----------------------------------------+
            | Data: toasty -> Turso / libsql  (JWT opt) |
            +-----------------------------------------+
                                 ^   lookups / audit
      +----------------------+---------------------------------+
      v                                           v
 +-----------------------+           +-------------------------+
 | DNS server (hickory)    |           | Outbound worker (lettre)|
 | authoritative UDP        |           | background in-DB queue   |
 +-----------------------+           +-------------------------+
```

The API owns two responsibilities: provisioning (`domains`, `mailboxes`,
`records`, `messages`) **and** service control (`/services`). DNS and inbound
SMTP also live in-process as controllable listeners.

---

## 2. Core Components

### A. API & Persistence Layer (`salvo` + `toasty` + `toasty-driver-turso`)

* **Purpose**: A JSON HTTP API (built on `salvo`) that dynamically provisions
    domains, mailboxes, and DNS records, controls the service listeners, and
    reads/writes stored mail.
* **Storage**: `toasty` — backend chosen by `database_url` scheme: a local
    Turso/libSQL file (`turso:zonemail.db`, the default) or PostgreSQL
    (`postgres://`/`postgresql://`). Remote `libsql://` is not supported.
* **Control plane**: The API is itself a *service* (see §4). The same router is
    either bound to a port by the `ServiceManager` or mounted by an embedding
    host via `Daemon::routes()` when `BootMode` omits `Api`.
* **Authz**: The router is gated by an enabled-by-default `AuthGuard` (§5). Every
    endpoint wraps its payload in a uniform success/error envelope.

### B. Custom DNS Server (`hickory-proto` + `tokio`)

* **Purpose**: A lightweight authoritative UDP DNS server for the instance's
    provisioned domains.
* **Functionality**: Answers `A`, `AAAA`, `MX`, `TXT`, `PTR`, `CNAME`, `NS`,
    `SOA`, `SRV`, `HINFO`, `CAA`, `DNSKEY`, and `DS` by looking the owner
    name up in the database. Provisioned domains are authoritative **zones**
    (longest-suffix match, SOA/NS parameters on the `Zone` row); records
    carry an owner FQDN (`name`) separate from the provisioning `domain_id`.
    Matching is case-insensitive; empty non-terminals answer NODATA, CNAMEs
    are chased one hop, and `*.` wildcards match a single label. It is
    authoritative (no recursion) and is itself a controllable `Service::Dns`.
* **Transport**: UDP + TCP on the configured port (RFC 1035 §4.2), with a
    per-source rate limiter and a bound on concurrent handlers. Optional
    DNS-over-TLS (DoT, 853) and DNS-over-HTTPS (`/dns-query`) behind a
    `[dns_tls]` table reusing the SMTP certificate machinery.
* **DNSSEC** (opt-in, `[dnssec]`): a single ECDSA P-256 ZSK (PKCS#8 file,
    generated on first boot) signs answer/authority RRsets on the fly and
    publishes `DNSKEY`/`DS`; negative answers carry signed `NSEC` denial.
    Unsigned zones work unchanged when disabled.
* **Transfers**: `AXFR`/`IXFR` over TCP, loopback-only by default
    (`[dns_server] axfr_allowed_ips`, optional TSIG). `GET /metrics` exposes
    DNS query counters. DNS UPDATE (RFC 2136) is refused: the HTTP API is
    the only write path.

### C. Inbound Mail Server (`smtpd` + `tokio`)

* **Purpose**: Listens for incoming SMTP traffic on the `smtp` service and
     accepts mail for provisioned addresses.
* **Functionality**: Performs session-level verification — `RCPT TO` validation
    through `Mailbox::get_by_id` (a recipient is accepted only if a matching
    mailbox exists; otherwise it is rejected with a 5xx `Abort`). Accepted
    payloads are parsed and stored.
* **Parsing**: Raw MIME bytes are parsed using `mail-parser` to extract headers,
    subject, text/HTML bodies, and attachments; the raw payload is kept
    losslessly regardless of parse success.
* **Forwarding**: For a mailbox with a `forward_to`, the message is additionally
    enqueued for outbound delivery; a forwarding failure is logged but never
    aborts the SMTP session or discards the stored copy.
* **Transport security**: STARTTLS on the `smtp` port and a separate SMTPS
    listener (implicit TLS, conventionally :465) are **opt-in** via a
    `[smtp_tls]` table (see §6). With no `[smtp_tls]` table the listener is
    plaintext — the historical behaviour, at zero cost.

### D. Outbound Mail System (`lettre` + in-DB queue)

* **Purpose**: Handles outgoing email delivery, decoupled into a *producer* and a
    *worker* so accepting a message is cheap and durable.
* **Producer** (`enqueue_outbound`): stores one `Message` row (the shared
    content and `raw` MIME payload) plus one `Outbound` row per recipient
    carrying the delivery job. It performs **no** network I/O and returns
    immediately with the job id. `Outbound` *is* the queue row
    (`Queued` -> `InProgress` -> `Delivered`/`Failed`); no separate table is
    needed.
* **Worker** (`run_outbound_worker`): a background `tokio` task — **not** a
    `Service`, driven independently by the runtime — that each tick reclaims any
    job a previous cycle left `InProgress`, then delivers every due `Queued`
    job via `deliver_hosts`: MX lookup, `lettre` SMTP handoff per MX host,
    exponential backoff on failure, and terminal `Failed` after
    `max_attempts`. Each MX attempt appends a `DeliveryStatus` audit row.
* **Atomic claim**: before touching the network the worker *claims* a job
    (`claim`), flipping `Queued` -> `InProgress` **inside a `BEGIN IMMEDIATE`
    transaction** (`TransactionMode::Immediate`). `Immediate` acquires the write
    lock at begin time, so two workers on the shared database cannot both claim
    the same job: the loser blocks until the winner commits, then re-reads the
    now-`InProgress` row and backs off. This prevents a double-send under
    concurrent workers. `concurrent_writes()` (Turso MVCC) is enabled so the
    per-claim write locks don't stall readers.
* **Transport security** (`[outbound]` in the config; `OutboundTransport`):
     the *outbound* counter-part of the inbound `[smtp_tls]`. `tls` selects the
     connection posture on delivery — `plain` (clear text on port 25, the
     default), `opportunistic`/`required` (STARTTLS, via `lettre``'s
     `Tls::Opportunistic` / `Tls::Required`), or `implicit` (SMTPS / `Tls::Wrapper`,
     conventional port 465). A `relay` table fixes a single authenticated
     upstream (`host` / `port` / `user` / `password(_env)`) instead of a
     per-recipient MX lookup, and `insecure` accepts a dev/localhost
     self-signed peer. Omitting `[outbound]` is exactly today's clear-text,
     unauthenticated MX-to-MX handoff — zero cost.
* **DKIM signing** (`[dkim]`; `crate::dkim`): `deliver_hosts` signs each
     message once per delivery attempt — a `DKIM-Signature` header
     (`rsa-sha256`, relaxed/relaxed canonicalization, `h=from:to:subject:date`)
     is prepended to the stored `raw` bytes before the SMTP handoff. The
     signing domain is the From header's domain (DMARC alignment); the stored
     `Message.raw` stays unsigned, so retries re-sign with the current key.
     Keys are per-domain PKCS#8 PEM files — loaded when present, generated
     (RSA-2048, mode 0600) when absent. The public half is published as the
     `<selector>._domainkey` TXT: seeded into zones zonemail serves
     (`publish = true`), logged verbatim for third-party DNS, and served by
     `GET /dkim/{domain}/public-key`. Failure posture is deliverability-first:
     an unusable key WARNs once per domain and the mail goes unsigned
     (`zonemail_dkim_unsigned_total` on `/metrics`); `strict = true` fails
     boot instead.

---

## 3. Core Workflows

1. **Provisioning Flow**:
     * Client sends an HTTP request — `POST /domains`, `POST /mailboxes`, or
         `POST /records` — to create the resource.
     * The API handler validates the request, enforces unique-name guards, and
         stores it via `toasty`; the response is the created/patched resource in
         the uniform success envelope.
     * `POST /domains/{id}/mail-records` (`crate::mail_records`) is the
       onboarding shortcut: it derives the standard mail set (MX, mail-host
       A/AAAA, SPF, the DKIM TXT of the loaded key, DMARC), returns it when no
       `provider` is given (manual provisioning), applies it to the domain's
       own zone with `provider = "internal"`, or pushes it to a registered
       `[[dns_providers]]` target (Cloudflare/Contabo via `dns-update`,
       `crate::dns_providers`) — idempotent and conflict-safe everywhere
       (differing records are reported; `force` replaces; nothing is ever
       deleted; providers that cannot list degrade to additive writes).
2. **Inbound Mail Flow**:
    * An external mail server connects to the `smtp` service (optionally over
        STARTTLS / SMTPS).
    * The handler validates each recipient against the database
        (`Mailbox::get_by_id`); unknown recipients are rejected.
    * If valid, the email is accepted, parsed via `mail-parser`, and stored; a
        forwarded mailbox re-enqueues the message for delivery.
3. **Outbound Mail Flow**:
    * Business logic enqueues a send via `enqueue_outbound`, which stores the
        message and a `Queued` job and returns — no network I/O on the request
        path.
    * The background worker claims the job atomically (`BEGIN IMMEDIATE`), looks
        up the recipient's MX hosts, performs the SMTP handoff through `lettre`,
        then marks the job `Delivered`, or re-queues it with an exponential
        backoff (or `Failed` once the attempt cap is exceeded). When an
        `[outbound]` `relay` is configured the MX lookup is replaced by a single
        fixed upstream, and `tls` / `insecure` govern the STARTTLS/SMTPS posture
        of the connection; with no `[outbound]` table the send is a clear-text
        MX-to-MX handoff, exactly as before.

---

## 4. Service Control Plane

The listeners are **services** — `Api`, `Smtp`, `Smtps`, and `Dns` (`enum
Service`) — tracked by a `ServiceManager` with a `Status` of `Idle`/`Running`.
Each service maps to a `Listener` bound in a single `ServiceManager::Inner`:

* At boot a `BootMode` decides which listeners come up: `full` (default; API +
    SMTP + DNS), `api`, `smtp`, `dns`, or `off`. `Smtps` is **not** a mode
    entry: it auto-follows `Smtp` when a `smtps_port` is configured.
* At runtime the control plane is driven through the API — `GET /services`,
    `POST /services/{service}/start|stop`, and `POST /services/mode` — a first
    class capability of the instance rather than a re-deploy.
* A service that isn't configured for the current state (e.g. `Smtps` with no
    `smtps_port`, or a mode that omits `Api`) is dormant and errors cleanly on
    `start`, rather than binding a default address.

The **outbound worker is not a service** — there is no `Service::Outbound`
route — because it is not a listener. It is a fire-and-forget poll loop the
runtime owns independently.

---

## 5. Authentication & Authorization

The API router is wrapped by an enabled-by-default `AuthGuard` (`src/auth`):

* Auth is **enabled by default**: `AuthService::build` fails closed at boot
    when key material is missing. `auth.enabled = false` (explicit)
    makes the guard a pure pass-through — local/dev only.
* When enabled, every governed route requires a valid bearer token; `health` and
    the `/doc` routes stay public. The instance is a **verifier**, not an authz
    server: the upstream auth server mints the JWTs, each token must satisfy
    every configured `[[auth.conditions]]` claim constraint (`iss`/`aud`/
    `typ`/custom claims, matched by literal field name, AND semantics; the
    deprecated `issuer`/`audience` fields compile into conditions with a boot
    WARN), and authorization runs against a **built-in, resource-scoped role
    catalog** (`BUILTIN_ROLES` in `src/auth/policy.rs`) — roles like
    `mailbox-read` / `mail-write`, read from the token's `roles_claim` path
    (default: top-level `roles`; multiple roles union). No roles are declared
    in configuration.
* Token sources cover symmetric `secret`, inline `jwks`, fetched `jwks_remote`,
    and `issuer`/OIDC discovery. Decisions come from `AuthService` and are
    recorded as `Decision` allow/deny results; unknown role names are denied
    (default-deny).

---

## 6. Transport Security (STARTTLS / SMTPS)

When a `[smtp_tls]` table is present, Zonemail builds a single
`native_tls::Identity` from the configured certificate/key and shares it across
two listeners:

* the `smtp` port negotiates **STARTTLS** (`TlsMode::Explicit` for `optional`,
    `TlsMode::Required` for `required`, i.e. 530 "Must STARTTLS first" for the
    `required` policy),
* an additional first-class `Smtps` service on `smtps_port` (implicit TLS,
    conventionally `:465`) via `TlsMode::Implicit`, controllable through
    `/services` and auto-following `Smtp` at boot.

The certificate source `CertSource` is a tagged union: `kind = "files"` loads
PEM files at boot (the implemented path), while `kind = "acme"` is a **fail-fast
stub** for future automated certificates via an ACME DNS-01 challenge — issued
by this server's own authoritative DNS. Selecting `acme` today surfaces a clear,
actionable error at boot (rather than silently falling back to plaintext) so a
deploy fails loudly and closes over plaintext.

**Status note**: the `smtpd` 0.1.x inline STARTTLS upgrade over
`native-tls` has known rough edges; the implicit-TLS (SMTPS / `TlsMode::Implicit`)
path is the well-tested one, so `mode = "optional"` is the recommended STARTTLS
setting. **Outbound** delivery is governed in parallel by an independent
`[outbound]` table (below).

**Outbound transport security (`[outbound]`)** is the outbound counter-part of
`[smtp_tls]`: it governs how Zonemail *sends*, via `lettre`'s `Tls` selector
(independent of the inbound `native_tls::Identity` shared across the `smtp` / `Smtps`
listeners). `tls` picks the posture — `plain` (clear text on port 25, the default),
`opportunistic` / `required` (`Tls::Opportunistic` / `Tls::Required`, i.e. STARTTLS,
RFC 3207), or `implicit` (`Tls::Wrapper`, i.e. SMTPS / implicit TLS on the conventional
port 465). An optional `relay` table fixes a single authenticated upstream
(`host` / `port` / `user` / `password` / `password_env`) instead of a per-recipient
MX lookup — the production norm of sending through one provider — and `insecure`
accepts a dev/localhost self-signed peer certificate (never in production). Omitting
[outbound] leaves delivery exactly as before: a clear-text, unauthenticated MX-to-MX
handoff on `:25`, with zero cost.
