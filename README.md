# Zonemail

Zonemail is a lightweight, custom-built email and DNS service written in Rust.
It bundles a REST **API**, an authoritative **DNS** server, an inbound **SMTP**
listener, and an outbound **SMTP** delivery worker into a single, self-contained
binary. Provision an address through the API and zonemail answers for it over
DNS, accepts mail for it over SMTP, stores it durably, and (optionally)
forwards it onward — all in one process.

This guide focuses on **what zonemail can and cannot do**, so you can decide
whether it fits before you install it.

---

## When to reach for zonemail

It is a good fit when you want a small, dependency-light, API-driven
mailcatcher / forwarder / MX host that you can run yourself as a single
container, backed by a SQLite-compatible database. It is *not* a hosted mailbox
provider: there are no accounts, passwords, POP/IMAP, or a webmail UI.

---

## Supported features

### REST API (always on)

A JSON API (Salvo) for provisioning and administering the service.
Every endpoint returns a uniform `{ "ok": true, "data": … }` envelope or an
RFC-7807-style error document, and list endpoints are paginated (`limit`/`offset`).

- **Domains** — `GET|POST /domains`, `GET|PATCH|DELETE /domains/{id}`
- **Mailboxes** (a provisioned email address) —
  `GET|POST /mailboxes`, `GET|PATCH|DELETE /mailboxes/{id}`
- **DNS records** — `GET|POST /records`, `GET|PATCH|DELETE /records/{id}`
  (a record's `domain_id` must reference a provisioned domain; records can also
  be pre-seeded via config)
- **Mail record bundle** — `POST /domains/{id}/mail-records` derives the
  standard mail set for a domain in one call (MX, mail-host A/AAAA, SPF, the
  DKIM TXT from `[dkim]`, DMARC). Omit `provider` to get the set **returned**
  for manual provisioning (nothing written); `provider: "internal"` applies it
  to zonemail's own DNS; a registered `[[dns_providers]]` name (Cloudflare,
  Contabo — via `dns-update`) pushes it to that provider's zone. Every target:
  idempotent and conflict-safe (differing records are reported, not
  overwritten; `force` replaces them; `dry_run` previews; nothing is ever
  deleted).
- **DNS migration** — `POST /domains/{id}/migrate` moves an **existing**
  domain onto zonemail's DNS (the domain must be provisioned first): checks
  readiness (RDAP registration/expiry/hold, live NS lookup — including naming
  the registrar to go to), copies the current records from a zone-file export,
  explicit records, or DNS probing of the current host (conflict-safe, never
  deletes), and **always** returns the records plus the nameserver delegation
  to set at the registrar with step-by-step instructions. The NS cutover is a
  registrar operation and is deliberately not automated; coverage is reported
  honestly (probing cannot see names it does not know — a zone-file import is
  the completeness path). See `docs/DNS_MIGRATION.md`.
- **Protocol debug logging** — `protocol_debug = true` overlays curated
  trace/debug directives on the working `RUST_LOG` filter (`crate::telemetry`):
  DNS query/response pairs, inbound SMTP sessions + envelopes, outbound
  delivery, auth condition evaluations, provider RRSet ops, hickory
  server/resolver. Never message bodies, `Authorization` headers, AUTH
  challenges, or key material — but envelope metadata does land in logs:
  debug-only, not a production posture.
- **Send mail** — `POST /mail` (enqueues one delivery job per recipient)
- **Message history** — list a mailbox's messages
  (`/mailboxes/{id}/messages`, `/inbox`, `/sent`, filterable by direction),
  and `GET|DELETE /messages/{id}`
- **Service control** (at runtime, no restart) — `GET /services`,
  `POST /services/{service}/start|stop`, `POST /services/mode`
- **Health probe** — `GET /health`
- **Rate limiting** — a per-client token bucket (`[rate_limit]`, on by
  default): floods are shed with `429` + `Retry-After` before any handler —
  and before JWT verification — runs; rejections are counted at `GET /metrics`
- **Interactive docs** — a generated OpenAPI spec at `/doc/openapi.json` and a
  browser UI at `/doc/scalar`

### Email addresses

- An address is either **store-only** (mail is captured and kept) or **forwarded**
  to a configured external address (`forward_to`).
- Address is the identity; case is normalized on write so lookups are stable.
- **No** user accounts, passwords, webmail, POP3/IMAP, or per-user
  authentication of the mail itself.

### Inbound SMTP

- Listens on a configurable port (default `25`) using `smtpd`.
- **Recipient validation**: only a provisioned mailbox is accepted; unknown
  recipients are rejected, so the server is **not an open relay**.
- **Lossless storage**: the raw MIME payload is always kept, even if headers
  fail to parse.
- **De-duplication** by `Message-ID` header so a relayed duplicate isn't
  stored twice.
- **Automatic forwarding**: mail delivered to a forwarded mailbox is re-enqueued
  for delivery to its `forward_to` address.
- **No SMTP authentication on inbound** — public MX senders connect unauthenticated;
  gate the port at the network layer. **Transport security is opt-in**: by default
  the `smtp` listener is plaintext, but a `[smtp_tls]` config table enables
  STARTTLS on the standard port and a separate SMTPS (implicit-TLS, usually 465)
  listener as a first-class, controllable service.

### Outbound SMTP & mail forwarding

- A **durable, in-database queue** decouples "accept a message" (fast, no network
  I/O) from "deliver a message" (a background worker).
- The worker resolves the recipient's **MX hosts by priority**, performs the
  SMTP handoff (`lettre`), and records a **delivery audit row per attempt**.
- **Automatic retries with exponential backoff**; a job becomes terminal
  `Failed` after the attempt cap. Stale jobs (left `InProgress` by a crash) are
  reclaimed on the next tick — nothing is silently lost.
- **Concurrency-safe**: jobs are claimed inside a write-locked transaction, so
  two workers on one database never double-send the same message.
- Outbound can be redirected to a local sink/relay (e.g. Mailpit) by
  overriding the submission port for testing.
- **Opt-in transport security** via an `[outbound]` table: `tls =` `plain` |
  `opportunistic` | `required` | `implicit` selects clear text, STARTTLS, or
  SMTPS (implicit TLS on :465); an optional `relay` routes every send through a
  single authenticated upstream instead of per-recipient MX. Omitting `[outbound]`
  is exactly the historical clear-text, unauthenticated MX-to-MX handoff — see
  `zonemail.example.toml`.
- **DKIM signing (RFC 6376)** via `[dkim]`: per-sending-domain keys (`d=` is
  the From domain, so signatures stay DMARC-aligned), `rsa-sha256` with
  relaxed/relaxed canonicalization, signed once per delivery attempt (the
  stored copy stays unsigned; retries re-sign with the current key). Keys are
  generated and persisted on first use if absent; the public TXT is auto-seeded
  into zones zonemail serves and served at `GET /dkim/{domain}/public-key` for
  third-party DNS. A missing key never blocks mail (WARN + `/metrics`
  counters; `strict = true` makes it a boot failure). Inert until a
  `[[dkim.keys]]` entry exists.

### DNS

- A custom **authoritative DNS server** (`hickory`), answering queries
  directly from the database over **UDP + TCP**, with optional **DoT (853)**
  and **DoH** (`/dns-query`) via `[dns_tls]`.
- Zone model: provisioned `Domain`s are authoritative `Zone`s (SOA/NS
  parameters); records carry an owner FQDN (`name`), so subdomain records
  resolve without a separate `Domain` per host. Case-insensitive matching,
  empty non-terminals (NODATA), one-hop CNAME chasing, and `*.` wildcards.
- Returns `NXDOMAIN` for names absent from the zone, `NODATA` for a known
  name queried for a type it has no records of, `REFUSED` out of zone,
  `SERVFAIL` on DB errors, and `FORMERR` for multi-question packets.
- **Answered record types**: `A`, `AAAA`, `MX`, `TXT`, `PTR`, `CNAME`, `NS`,
  `SOA`, `SRV`, `HINFO`, `CAA`, `DNSKEY`, `DS` (plus `RRSIG`/`NSEC` when
  DNSSEC is enabled). `AXFR`/`IXFR` over TCP (loopback by default, optional
  TSIG); query counters at `GET /metrics`.
- **DNSSEC** is opt-in via `[dnssec]` (ECDSA P-256 ZSK, on-the-fly RRSIG
  signing, `NSEC` denial, `DNSKEY`/`DS` at apexes); unsigned zones work
  unchanged when disabled.

### Configuration

- A `zonemail.toml` file (every field has a default, so an empty/missing file is
  fine) plus **environment overrides** (`ZONEMAIL__FIELD`, `__` separator).
- **Pre-seed** at boot: domains, DNS records, and mailboxes (including
  forwarding targets). Seeded rows follow the top-level `on_conflict` policy:
  `"warning"` (default) leaves existing rows untouched and logs config drift
  at boot; `"update"` makes the file authoritative and overwrites declared
  fields (a mailbox's `forward_to`, a record's `ttl`). Seeding never deletes.
- **Boot modes** select which listeners start: `email` = API + inbound
  SMTP(+SMTPS), `dns` = API + DNS, `full` = all three (the default when
  `mode` is unset), `off` = none (embedding). The API listener rides along
  in every mode except `off`; `smtp` is still accepted as an alias for `email`.

### Storage

- **Toasty ORM** over **Turso/libSQL** (SQLite-compatible) or **PostgreSQL** —
  the backend is chosen from `database_url` by scheme: `turso:<path>` (or a
  bare path) for a local file, `postgres://`/`postgresql://…` for PostgreSQL.
  Remote `libsql://` URLs are not supported.
- Schema is pushed automatically at boot and tolerates an existing database.
- Concurrent writes (MVCC) are enabled so the outbound queue's per-claim write
  locks don't stall readers.

### Operations & packaging

- **Single binary, single process**: the API server and outbound worker are
  always on; SMTP and DNS are optional and can be started/stopped at runtime.
- **Containerized**: a `Dockerfile` builds a multi-arch image that runs
  **non-root** with a `/health` `HEALTHCHECK`.
- **Privileged ports note**: DNS `53` and SMTP `25` need
  `--cap-add NET_BIND_SERVICE` in a container, or override to unprivileged ports
  via `ZONEMAIL__DNS`/`ZONEMAIL__SMTP`.
- **Tested**: in-memory-DB unit/integration suites plus a local TCP SMTP sink for
  the delivery worker, and an `./scripts/e2e.sh` end-to-end smoke test.

---

## What zonemail does **not** include

Set expectations so you can decide whether it covers your use case:

- **No** accounts, authentication, or passwords.
- **No** POP3/IMAP and **no** webmail UI — access mail through the API.
- Inbound transport is **plaintext by default**; STARTTLS / SMTPS are opt-in via
  a `[smtp_tls]` table, and **outbound** transport security is opt-in via a
  parallel `[outbound]` table (STARTTLS / SMTPS + an optional authenticated
  relay). No TLS on the DNS listener.
- **No catch-all / wildcard mailboxes** — forwarding is configured per address.
- **Authoritative only**: no recursive resolution, no DNS UPDATE (writes go
  through the HTTP API), and DNSSEC uses a single ZSK with `NSEC` denial
  (no `NSEC3`, no KSK/ZSK split or rollover yet).
- **API authentication is enabled by default** (JWT bearer, default-deny;
  `health`/`doc` stay public). Boot fails closed without key material; set
  `auth.enabled = false` explicitly only for local/dev use. Claim
  constraints (`iss`/`aud`/`typ`/custom, AND semantics) are declared as
  `[[auth.conditions]]`, matched against literal JWT field names; the role
  list is read from `roles_claim` (default `roles`) and resolved against a
  **built-in resource-scoped role catalog** (`domain-read` …
  `service-write`, multiple roles union) — so authorization itself needs no
  config: the upstream auth server mints tokens naming those roles.
  The API also has a **built-in per-client rate limiter** (`[rate_limit]`,
  on by default — tunable `per_sec`/`burst`, `429` + `Retry-After` on excess,
  counter at `/metrics`), but there is still **no CSRF middleware** — protect
  the (unauthenticated) SMTP port with your own firewall/proxy if exposed.

---

## Project structure

- `src/main.rs` — entry point: loads config, then runs the API server, the
  outbound delivery worker, and any opted-in listeners concurrently via
  `tokio::select!`.
- `src/api.rs` — REST API routes, DTOs, and envelope/problem conventions.
- `src/email.rs` — inbound SMTP listener and the MIME parse/forward path.
- `src/send.rs` — the outbound queue producer and the delivery worker.
- `src/dns.rs` / `src/dnssec.rs` — the authoritative DNS server and DNSSEC signing.
- `src/db.rs` — data model (domains, records, mailboxes, messages, queue).
- `src/services.rs` — start/stop control plane for the optional listeners.
- `src/config.rs` — TOML + environment configuration loading.
- `docs/DESIGN.md`, `docs/TEST.md`, `docs/DNS_ROADMAP.md` — architecture,
  testing, and the DNS improvement roadmap.

## Getting Started

1. Clone the repository and navigate into the project directory.
2. Build and run the project using Cargo:

   ```bash
   cargo run
   ```

   Or use a config file: copy `zonemail.example.toml` to `zonemail.toml`, edit it
   (or leave it empty for all defaults), and run again.
3. Or run the container:

   ```bash
   docker build . -t zonemail
   # Auth is enabled by default: configure [auth] (key + roles) in a mounted
   # zonemail.toml, or set ZONEMAIL__AUTH__ENABLED=false for local-only use.
   docker run --rm -p 8081:8081 --cap-add NET_BIND_SERVICE \
     -e ZONEMAIL__AUTH__ENABLED=false zonemail
   ```

   Override `ZONEMAIL__DNS`/`ZONEMAIL__SMTP` to use unprivileged ports.

## Requirements

- Rust (stable; edition 2024, i.e. toolchain ≥ 1.85 — see `rust-toolchain.toml`)
- Cargo
- System OpenSSL (`libssl`/`pkg-config`) for TLS-backed dependencies
