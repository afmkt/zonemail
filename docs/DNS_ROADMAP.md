# DNS Roadmap

> **Status (implemented):** Phases 0, 1, 2, and 4 are implemented, and
> Phase 3 (DNSSEC) is implemented in its opt-in form (single ZSK,
> ECDSA P-256, on-the-fly RRSIG, `NSEC` denial, `DNSKEY`/`DS`).
> Known follow-ups: `NSEC3`, KSK/ZSK split + rollover, `CDS`/`CDNSKEY`
> synthesis (blocked by hickory-proto 0.24's private `CDNSKEY`/`CDS`
> constructors), and the hickory 0.26 upgrade (still pinned: 0.26.3 does
> not compile on rustc 1.95 per the `Cargo.toml` note). The text below
> records the original plan.

This roadmap turns the current DNS server — a UDP-only, exact-name-match
authoritative responder that serializes four record types — into a
production-grade authoritative server. It is ordered so each phase is
independently shippable and leaves the server strictly more correct than
before. Items marked **must** are correctness bugs, not enhancements.

## Current state (baseline)

Verified against `src/dns.rs` on the day this roadmap was written:

| Aspect | Today |
|---|---|
| Transport | UDP only, 512-byte receive buffer, no TCP fallback |
| Lookup | Exact `Record.domain_id == queried name`; no zone/subdomain model |
| Serialized types | `A`, `MX`, `TXT`, `PTR` only; stored `AAAA`/`CNAME`/`NS`/`SOA`/… silently answer NODATA |
| Authority | `AA` set, but no SOA/NS authority section; multi-question packets: last question wins |
| EDNS | Client OPT echoed, answers TC-truncated to the advertised payload — good |
| Robustness | Unbounded per-packet `tokio::spawn`, `info!` per query, no rate limiting |

The good foundations to keep: NXDOMAIN vs NODATA distinction (RFC 2308),
EDNS payload clamping, TC truncation, and DB-driven answers (no zone-file
reload needed).

---

## Phase 0 — Correctness fixes (do first)

Small, high-impact. No new data model required.

1. **must** Raise the receive buffer from 512 to 4096 bytes so EDNS queries
   are not silently truncated on input (the response side already handles
   EDNS correctly).
2. **must** Serialize `AAAA` (parse `Ipv6Addr` like `A`), `CNAME`, `NS`,
   and `SOA`. Add a dedicated `Record` value format for `SOA`
   (`mname rname serial refresh retry expire minimum`) and `NS`/`CNAME`
   (a name). `DESIGN.md` already claims AAAA — make it true.
3. **must** Serve an `SOA` in the authority section for every in-zone
   answer (including NXDOMAIN/NODATA), per RFC 2308 negative caching.
   Generate the SOA from the provisioned `Domain` (serial from a new
   `updated_at`-derived counter or a per-domain `serial` column).
4. **must** Reject or properly handle multi-question packets: respond
   `REFUSED`/`FORMERR` instead of letting the last question win.
5. Emit `SERVFAIL` on DB errors instead of `unwrap_or_else(vec![])`
   (which currently masquerades as NODATA/NXDOMAIN).

**Acceptance:** `dig AAAA`/`CNAME`/`NS`/`SOA` return real answers; NXDOMAIN
responses carry SOA; a DB failure yields `SERVFAIL`, never a false NXDOMAIN.

## Phase 1 — Zone model & name handling

The current `domain_id` conflates "owning domain" and "queried name".
Introduce an explicit zone model:

1. Add `Zone` (apex name, SOA parameters, NS set) as the authoritative
   unit; `Record` gains a `name` (the owner name, FQDN) separate from
   `zone_id`. Keep `domain_id` only as the provisioning domain.
2. Case-insensitive matching everywhere (DNS names are case-insensitive;
   today a stored `Example.com` and a query for `example.com` miss).
3. Longest-suffix zone selection: a query for `mail.example.com` answers
   from the `example.com` zone; empty non-terminals (a name that exists
   only as a parent of stored records) answer NODATA, not NXDOMAIN.
4. CNAME chasing: when a CNAME is stored, answer with the CNAME plus the
   target's records in the same response (one hop is enough for v1;
   document the limit).
5. Wildcards (`*.example.com`) — decide and document: either supported
   (RFC 1034 §4.3.3) or explicitly rejected at record creation. Prefer
   support, since wildcard MX/SPF use is common for mail.

**Acceptance:** subdomain and wildcard queries resolve from a zone; a
record created via the API for `mail.example.com` answers for that name
without a separate `Domain` row per host.

## Phase 2 — Transport completeness

1. **TCP listener** on the same port (RFC 1035 §4.2): resolvers retry
   over TCP on TC, and large responses (e.g. DNSSEC RRSIG sets) require it.
2. DNS-over-TLS (DoT, 853) and/or DNS-over-HTTPS (DoH, 443) behind a
   `[dns_tls]` config table, reusing the `[smtp_tls]` certificate
   machinery. Default stays UDP+TCP plaintext.
3. Query-source rate limiting (token bucket per source IP) and a bound on
   concurrent handler tasks, so a packet flood cannot spawn unbounded
   tasks. Replace per-query `info!` with `debug!`; keep counters instead.

**Acceptance:** `dig +tcp` works; a flood of queries cannot exhaust tasks;
DoT answers identically to UDP.

## Phase 3 — DNSSEC signing

1. Key management: generate/rotate ZSK+KSK (ECDSA P-256 first), store
   private keys outside the DB (file or KMS), publish `DNSKEY` records.
2. Sign RRsets on the fly (or pre-sign on record write and cache the
   RRSIGs): `RRSIG` for every answer, `NSEC`/`NSEC3` denial for
   NXDOMAIN/NODATA, `DS` at delegations.
3. `CDS`/`CDNSKEY` for parent-side automation, `CAA` already stored —
   just serialize it (Phase 0/1 makes this free).

**Acceptance:** `delv`/`dig +dnssec` validates a signed zone; unsigned
zones keep working when signing is disabled.

## Phase 4 — Operations

1. Zone transfer: `AXFR`/`IXFR` to secondary servers (read-only, TSIG
   authenticated), so a single zonemail instance is not a single point
   of failure.
2. `DNS UPDATE` (RFC 2136) behind auth, or keep API-only writes and
   document that choice.
3. Metrics: queries by type/RCODE, cache-negative responses, TC rate;
   a `/metrics` endpoint next to `/health`.
4. `hickory` upgrade: revisit the 0.24 pin (see `Cargo.toml` / `.cargo/audit.toml`)
   once 0.26+ compiles on the pinned toolchain; re-run `cargo audit`.

## Non-goals (keep out of scope)

- Recursive resolution — zonemail stays authoritative-only.
- A general zone-file parser/importer — the API + seeding are the write
  path; a one-shot zone-file importer can be a separate tool.
- Anycast / multi-instance consistency beyond what the shared
  PostgreSQL/Turso backend already gives.

## Suggested order

Phase 0 → Phase 1 → Phase 2 → Phase 4 (AXFR) → Phase 3 (DNSSEC last:
it depends on the zone model and on stable RDATA serialization from
Phase 0/1). Each phase ends with a `dig`-based integration test in the
existing `src/dns.rs` test module, following the UDP-socket harness
already used there.
