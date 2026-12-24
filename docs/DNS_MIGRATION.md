# DNS Migration — design

`POST /domains/{domain_id}/migrate` moves an **existing** domain onto zonemail's
authoritative DNS. It is the onboarding counterpart to `mail-records`: where
`mail-records` *derives* the standard mail set for a domain, `migrate` *copies
what already exists* at the domain's current DNS host and tells the operator
exactly what to do to complete the cutover.

The endpoint does **three things and nothing more**:

1. **Check** — validate the domain and report whether it is ready to migrate.
2. **Copy** — migrate the domain's existing DNS records into zonemail's own
   zone (idempotent, conflict-safe, never deletes).
3. **Instruct** — always return the nameserver delegation to set at the
   registrar, plus every record the operator must still apply by hand.

It deliberately does **not** flip the NS delegation itself. Changing a domain's
nameservers is a *registrar* operation (an edit to the parent zone), not a DNS
hosting operation, and no registrar API is modeled anywhere in zonemail. Rather
than promise an automation that cannot be delivered for most domains, `migrate`
treats "manual cutover required" as the **normal, successful** outcome and makes
the manual step as turnkey as possible.

---

## 1. Precondition: the domain must be provisioned first

`migrate` writes records into zonemail's zone, so the `Domain` + `Zone` must
already exist. **Provision the domain before migrating it** — this is a hard
requirement, not a convenience:

```bash
# 1. provision (creates the Domain and its Zone)
curl -X POST localhost:8081/domains -d '{"id": "example.com"}'

# 2. migrate the existing records onto it
curl -X POST localhost:8081/domains/example.com/migrate -d '{ ... }'
```

An unprovisioned domain returns `404 not_found`, exactly like `mail-records`.
The handler also `ensure_zone`s the apex, so a `Domain` row without a `Zone`
(e.g. seeded oddly) is repaired on the way.

---

## 2. Request

```jsonc
{
  // Completeness path (recommended): a BIND-format zone export from the
  // current host. Every major DNS provider can export one. Pasted verbatim.
  "zone_file": "$ORIGIN example.com.\n@ IN MX 10 mail.example.com\n...",

  // OR explicit records (alternative to a zone file).
  "records": [
    { "name": "mail.example.com", "record_type": "A", "value": "192.0.2.1", "ttl": 3600 }
  ],

  // Discovery path: when neither zone_file nor records is given, zonemail
  // probes the current authoritative servers for a set of common names/types.
  "probe_names": ["shop", "api"],        // extra FQDNs (or bare labels) to probe
  "probe_types": ["A", "TXT", "SRV"],    // override the default probe type set

  "dry_run": false,                      // true = report what would happen, write nothing
  "force": false                         // true = replace differing records (see §6)
}
```

Every field is optional. An empty body is legal and means "probe the current
zone and report".

### Record sources and precedence

Records are collected in this order and applied in the same order, so an earlier
source wins on conflict (a later differing value is reported as a `conflict`,
never silently overwritten):

1. `zone_file` — parsed from the BIND export. **The completeness path.**
2. `records` — explicit JSON records.
3. **probing** — only when *neither* of the above is supplied. Supplying explicit
   input disables probing (your input is authoritative; probing would only add
   noise).

All three feed the same conflict-safe apply, so they can be mixed (e.g. a zone
file for the bulk plus a couple of `records` for overrides).

---

## 3. Response

Uniform envelope. The operation result and the manual instructions **always**
coexist — you never have to make two calls to learn both.

```jsonc
{
  "ok": true,
  "data": {
    "domain": "example.com",
    "status": "records_copied",       // see §4
    "applied": true,                  // false when dry_run
    "dry_run": false,
    "checks": {
      "registered": true,             // RDAP: null when RDAP was unreachable
      "expires": "2027-03-14",        // RDAP expiration event, if any
      "dnssec_signed": false,         // RDAP secureDNS.delegationSigned
      "current_nameservers": ["ns1.old-host.com", "ns2.old-host.com"]
    },
    "registrar": { "name": "Example Registrar, Inc.", "source": "rdap" },
    "records": [
      { "record": { "name": "example.com", "record_type": "MX",
                    "value": "10 mail.example.com", "ttl": 3600 },
        "status": "created", "existing": [], "error": null }
    ],
    "coverage": {
      "probed_names": 5, "copied": 11, "unchanged": 2, "conflicts": 0,
      "skipped": 3, "not_read": ["_sip._tcp.example.com (SRV)"],
      "verified": true,
      "note": "Records at names we could not probe are NOT included — verify against your old host or import a zone file."
    },
    "cutover": {
      "automatic": false,
      "reason": "NS delegation is a registrar operation; zonemail does not automate it",
      "nameservers_to_set": ["ns1.zonemail.example", "ns2.zonemail.example"],
      "glue_required": false,
      "instructions": [
        "Confirm the copied records in zonemail answer correctly (coverage.conflicts must be 0).",
        "At Example Registrar, Inc., replace the domain's nameservers with ns1.zonemail.example, ns2.zonemail.example.",
        "Keep the current host serving until the change propagates (NS TTL in the parent zone, typically up to 48h).",
        "After propagation, remove the old provider's zone and any DS record (if the zone was DNSSEC-signed)."
      ]
    },
    "warnings": []
  }
}
```

`records[]` reuses the `mail-records` `RecordOutcome` shape, so `status` is one
of `created` / `unchanged` / `forced` / `conflict` / `error` (from the apply) or
`skipped` (a record zonemail refuses to copy — see §5).

---

## 4. Status

| status | meaning |
|---|---|
| `not_ready` | migration is blocked: the domain is not registered (RDAP 404), or it carries a registry/registrar **hold** (it will not resolve). No records are applied. |
| `records_copied` | records were applied (or would be, under `dry_run`) and the delegation is **not** yet on zonemail. Follow `cutover.instructions`. |
| `already_migrated` | the current nameservers already match `nameservers_to_set`. The copy still runs (conflict-safe, useful for a re-run after a partial migration), but there is nothing to do at the registrar. |

A hard failure (database error while applying) is a `500` problem document, not a
status. Partial failures (a provider probe that errored, an unparseable zone-file
line) degrade to `warnings` / `coverage.not_read` and never abort the migration.

---

## 5. What is copied, and what is refused

`migrate` copies ordinary record data zonemail can parse and serve: `A`,
`AAAA`, `MX`, `TXT`, `CNAME`, `SRV`, `CAA`, `PTR`, `HINFO`, and subdomain
`NS`. Anything outside that set is reported (warned or `skipped`), never
silently dropped.

It **refuses** (reports as `skipped`, never applied):

- **`SOA`** — zonemail generates its own SOA from the `Zone` row.
- **Apex `NS`** — the apex nameservers *are* the delegation; they change at
  cutover, not by copying the child zone's NS into itself. (Subdomain `NS`
  records — delegations of child zones — are ordinary data and do copy.)
- **DNSSEC material** — `DS`, `DNSKEY`, `RRSIG`, `NSEC`, `NSEC3`, `NSEC3PARAM`,
  `CDNSKEY`, `CDS`, `KEY`, `SIG`. These are specific to the old zone's keys; a
  signed zone is re-signed after cutover (zonemail's `[dnssec]`), and the DS at
  the registrar is updated then. Copying them would produce a broken, unverifiable
  zone.

If the current zone is DNSSEC-signed (RDAP `secureDNS.delegationSigned`, or a
`DS`/`DNSKEY` in the export), the response carries a warning and the post-cutover
DS-removal step in the instructions.

**TXT fidelity.** TXT values are stored by zonemail as a single string. A source
TXT split across multiple character-strings (long DKIM keys, split SPF) is
reconstructed by RFC concatenation; zone-file imports warn on multi-string TXT
records so the operator can verify. A zone file import is the precise path for
anything unusual.

---

## 6. Conflict safety and `force`

The apply mirrors `mail-records` and the seeding contract exactly:

- identical record already present → `unchanged`
- missing → `created`
- differing value present → `conflict` (reported, **left alone**) unless `force`
- `force: true` → replaces the first differing row in place, keeps the rest, and
  flags the remainder for manual cleanup

**Nothing is ever deleted.** A migration's legitimate multi-value RRSet (several
A records, several MX) survives intact.

> **Caution.** Until the NS delegation is switched, zonemail is *not* authoritative
> for the domain, so applying records is inert — it cannot affect live traffic.
> Once the domain **is** delegated to zonemail (`already_migrated`), applying is
> production: `created`/`unchanged` are additive and safe, but `force` would
> overwrite records real receivers are validating against. `migrate` warns when
> `force` is combined with an already-delegated domain. There is deliberately no
> passcode gate: the dangerous operation (the cutover) is the one zonemail does
> *not* perform, and everything it *does* perform is conflict-safe and inert
> until the operator switches delegation.

---

## 7. Registrar identification (RDAP)

Domain purchases are infrequent and operators forget who the registrar is, so
`migrate` looks it up and names it in `registrar.name` and in the cutover
instructions.

- **Mechanism:** RDAP (the standardized successor to WHOIS, which ICANN sunset
  in Jan 2025). `GET https://rdap.org/domain/{name}` — a public bootstrap
  redirector that forwards to the authoritative RDAP server for the TLD. JSON,
  no key, no account.
- **Extracted:** the `registrar` entity's `fn` (name), the `expiration` event,
  `secureDNS.delegationSigned`, and registry/registrar `status` codes (a `hold`
  is a `not_ready` blocker).
- **Best-effort, never fatal.** RDAP coverage is uneven across ccTLDs, rate limits
  happen, and reseller chains complicate the entity list. Any failure sets
  `registrar.source = "unavailable"`, leaves `checks.registered = null`, and adds
  a warning — the migration proceeds on the strength of the records alone. The
  cutover instruction then falls back to "the registrar where you purchased this
  domain".
- **Registrar ≠ DNS host.** RDAP names where to change NS; `current_nameservers`
  (a live NS lookup) names where the zone *currently lives*. They are often
  different companies (registered at one, hosted at another) and are reported
  separately.

A short per-client timeout bounds the lookup; RDAP data changes slowly, so a
cache is a reasonable future optimization.

---

## 8. Coverage honesty

Probing reads the **current authoritative servers** through the system resolver
for a fixed set of names × types. It cannot enumerate names it does not know
(there is no zone-walk without AXFR), so a probe-based migration is explicitly
**best-effort**:

- `coverage.probed_names` / `copied` / `unchanged` / `conflicts` / `skipped`
  quantify what happened.
- `coverage.not_read` lists each `(name, type)` whose lookup errored.
- `coverage.verified` is `true` only when nothing ended in `conflict`/`error`.
- `coverage.note` always states that unprobed names are not covered.

The default probe set is the mail-relevant common case:

- **names:** the apex, `www`, `mail`, `_dmarc`, plus every `probe_names`
  entry. DKIM selectors are deliberately **not** probed: zonemail manages its
  own keys via `[dkim]`, and copying the old key would only manufacture a
  conflict.
- **types:** `A`, `AAAA`, `MX`, `TXT`, `CNAME`, `SRV` (override with
  `probe_types`). If a name resolves as a `CNAME`, its other types are dropped
  from the bundle (a CNAME cannot coexist with other data, and resolving
  through it would copy the target's records under the wrong name).

**For a guaranteed-complete migration, import a zone file.** That is the path the
instructions recommend, and the reason `zone_file` exists: it is the only source
that sees every record, with no coverage gap to worry about.

---

## 9. Nameservers to set, and glue

`cutover.nameservers_to_set` comes from `[migration] public_nameservers`. When
unset, it falls back to derived in-bailiwick placeholders `ns1.<domain>` /
`ns2.<domain>` **with a warning** to configure real nameservers.

```toml
[migration]
# Out-of-bailiwick nameservers need NO glue records at the registrar — preferred.
public_nameservers = ["ns1.zonemail.example", "ns2.zonemail.example"]
```

`cutover.glue_required` is `true` when any nameserver to set is in-bailiwick
(ends in `.<domain>`), in which case the instructions remind the operator to also
supply glue (A/AAAA) at the registrar. Out-of-bailiwick nameservers avoid this
entirely, which is why the config is recommended.

---

## 10. Authorization

The route lives under the `domains` resource, so it is governed by the existing
JWT `AuthGuard` and requires the **`domain-write`** role (the same gate as
`POST /domains` and `mail-records`). No new role, no passcode. See §6 for why the
operation does not warrant one.

---

## 11. Non-goals / future work

- **Automatic NS cutover.** Would require a registrar integration (EPP or a vendor
  API) — a new provider kind, not a DNS-hosting one. Out of scope; `automatic` is
  always `false` and the instructions are always returned.
- **Provider-API reads.** Pulling records from a registered `[[dns_providers]]`
  zone via `list_rrset` instead of DNS probing. Marginal gain over probing for
  the same per-name coverage; a zone file is strictly better for completeness.
- **RDAP caching** and a configurable RDAP base URL (the IANA bootstrap registry
  instead of `rdap.org`).
- **AXFR-based zone import** for hosts that will serve a transfer.
- **Post-cutover propagation monitoring** (poll the parent NS until it flips).