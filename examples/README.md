# Zonemail ↔ Janux integration demo

A one-command Docker Compose stack wiring the two services together the way
[`docs/JANUX_INTEGRATION.md`](../docs/JANUX_INTEGRATION.md) describes:

- **janux** (auth server) seeds a tenant `auth.local` with demo users and two
  machine API keys — an **operator** and a **mailer**.
- **zonemail** (mail stack) verifies janux-minted JWTs **offline** against
  janux's JWKS (OIDC discovery, RS256) and resolves its role names against a
  built-in resource-scoped catalog (`mailbox-read`/`mail-write`/…). This is **Lane A1**.
- janux's mail backend is zonemail (`POST /mail` with the mailer key), and
  zonemail relays **all** outbound mail to **Mailpit** — so the whole mail path
  is self-contained and visible at <http://localhost:8025>. This is the
  **Lane B** wiring.

```
            JWTs (roles claim)                 POST /mail + Bearer token
  janux ─────────────────────────▶ zonemail ─────────────────────▶ mailpit
 (auth.local:8080)   ▲                (zone:8081)     SMTP relay      (web inbox
                     │                                      :8025)   per recipient)
                     └── JWKS discovery (host: auth.local:8080)
```

## Quick start

Prerequisites: Docker with Compose v2. Both images are pulled from
`ghcr.io/afmkt/*` (janux, zonemail) — nothing is built locally.

```bash
docker compose up -d
docker compose logs -f           # watch both boot + seed
```

## 1. Wait for health, then grab the seeded machine keys

API keys are **mint-once**: each token is printed to janux's stdout exactly
once, at the boot that creates it (then stored encrypted, never re-exposed):

```bash
docker compose logs janux | grep "seeded api key"
# seeded api key: tenant=zonemail-demo user=zonemail-operator ... label=zonemail-operator ... token=eyJhbGci...
# seeded api key: tenant=zonemail-demo user=zonemail-mailer ... label=zonemail-mailer ... token=eyJhbGci...

export OPERATOR_TOKEN="<token from the zonemail-operator line>"
export MAILER_TOKEN="<token from the zonemail-mailer line>"
```

> Lost a token but kept the volume? It is never re-printed on later boots —
> `docker compose down -v` and restart to mint fresh ones (wipes both DBs).

## 2. Walk the API with janux-issued JWTs (Lane A1)

Zonemail's API is on <http://localhost:8081> (interactive docs — public — at
<http://localhost:8081/doc/scalar>).

```bash
# No token -> 401 (auth is enabled by default, default-deny)
curl -s http://localhost:8081/domains

# Operator key -> carries the built-in operator roles (mailbox CRUD + reads):
# list the seeded demo domain
curl -s -H "Authorization: Bearer $OPERATOR_TOKEN" http://localhost:8081/domains

# ...and provision a mailbox (mailbox-write)
curl -s -X POST http://localhost:8081/mailboxes \
  -H "Authorization: Bearer $OPERATOR_TOKEN" -H 'Content-Type: application/json' \
  -d '{"id": "alice@example.com"}'

# Mailer key -> carries `mail-write` ONLY (send + delete history):
# it may send ...
curl -s -X POST http://localhost:8081/mail \
  -H "Authorization: Bearer $MAILER_TOKEN" -H 'Content-Type: application/json' \
  -d '{"from": "noreply@example.com", "to": ["alice@example.com"],
       "subject": "hello from the demo", "body": "janux minted this credential."}'

# ...but is refused on admin resources (403, not 401 — it IS authenticated)
curl -s -H "Authorization: Bearer $MAILER_TOKEN" http://localhost:8081/domains
```

## 3. Watch the mail land

The send above is enqueued in zonemail's durable outbound queue and relayed to
Mailpit (no MX lookups — see `[outbound]` in `zonemail.toml`). After a worker
tick (a few seconds), open <http://localhost:8025> — the message is in the
inbox. Every delivery attempt is also audited in zonemail's queue.

The message is **DKIM-signed** on the way out (`[dkim]` in `zonemail.toml`):
open it in Mailpit and you will see a `DKIM-Signature` header (`d=example.com`,
`rsa-sha256`). The public key receivers verify against is published
automatically — check it with
`curl -s http://localhost:8081/dkim/example.com/public-key` or
`dig @localhost -p 5354 TXT zonemail._domainkey.example.com`.

## 4. Optional: the full Lane B (janux's own mail through zonemail)

Steps 2–3 exercised the exact credential path janux uses; to make janux itself
deliver its transactional mail (magic links, confirmations) through zonemail:

1. Paste the **mailer** token into `config/janux.toml`:
   `[seed.zonemail] api_token = "<token>"` (replaces the placeholder).
2. `docker compose restart janux` (the mail backend config is read at boot).
3. Trigger a janux mail ceremony (e.g. an email-factor login for a user with
   an email address) — the mail flows janux → `POST /mail` → zonemail queue →
   Mailpit, authorized by the same `mail-write` role.

Browser note: completing janux's *login UI* in a browser needs HTTPS (its
session cookies are `Secure` + host-only), which is why janux's own examples
front it with Caddy. Add `127.0.0.1 auth.local` to `/etc/hosts` and open
<http://auth.local:8080> to browse the UI/discovery endpoints; the machine
integration demonstrated here needs no browser at all. See
`../janux/examples/oauth2-provider-client` for the TLS + forward-auth (Lane
A2) pattern.

## How it fits together

| Piece | Where | Why |
|---|---|---|
| `auth.local` network alias = tenant domain | `compose.yml` / `config/janux.toml` | janux resolves tenants by request `Host` and derives the issuer from it — so the alias **is** the issuer origin, `http://auth.local:8080` |
| `[[auth.conditions]]` for `iss`/`aud`/`typ` | `zonemail.toml` + `config/janux.toml` | conditions compare literal payload claims **byte-for-byte**: `iss` = janux's derived issuer origin (the seeded key issuers there must agree); `aud` = tenant domain, never `"zonemail-api"` (integration doc §5.2); `typ = "api_key+jwt"` keeps browser sessions out of the API (janux stamps `typ` in the payload on API keys only) |
| `roles_claim` left at its default | `zonemail.toml` | janux emits a top-level `roles` string array (serde flatten of `JwtData`) — zonemail's default role path, so nothing to declare |
| Role name-matching | both `.toml` files | janux roles carry zonemail's built-in names (`mail-write`, `mailbox-read`, …); unknown roles are denied |
| DKIM signing | `zonemail.toml` | every outbound message is signed at delivery (`rsa-sha256`, `d=` = From domain); the key is generated into the `zonemail_data` volume on first boot and the public TXT is seeded into the demo zone — `GET /dkim/{domain}/public-key` serves it |
| `kind = "issuer"` + RS256 + `fail_closed` | `zonemail.toml` | OIDC discovery → cached JWKS with background refresh; RS256 pinned; unreachable key source ⇒ 401, never open |
| Outbound relay → mailpit | `zonemail.toml` | demo mail never touches real MX hosts |

**Revocation caveat:** zonemail verifies offline, so janux-side revocations
(the API-key blacklist) are invisible to it until token expiry — mint keys with
suitable lifetimes (7d operator / 90d mailer here), or add Lane A2's
per-request proxy verify where revocation must be instant.

## Reset

```bash
docker compose down -v   # removes containers AND both data volumes
```