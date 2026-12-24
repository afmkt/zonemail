//! DKIM (RFC 6376) outbound signing.
//!
//! Every message the outbound worker hands to an MX host or the `[outbound]`
//! relay can be signed with a per-domain RSA key: a `DKIM-Signature` header is
//! prepended to the serialized message and receivers verify it against the
//! `<selector>._domainkey.<domain>` DNS TXT record. Signing happens once per
//! delivery attempt in [`crate::send::deliver_hosts`] — the stored
//! `Message.raw` stays unsigned, so retries re-sign with the current key
//! (rotation-safe) and the inbox/API copy of a message never carries the
//! signature header.
//!
//! # Key lifecycle
//!
//! Keys are operator material, but the boring part is automated:
//!
//! * A configured `key_path` that exists is loaded (PKCS#8 PEM, the same shape
//!   as `[smtp_tls]`).
//! * A missing file is **generated** (RSA-2048) and persisted at `key_path`
//!   (or `<key_dir>/<domain>.pem`, mode 0600) — a fresh setup only needs a
//!   `[[dkim.keys]]` entry to start signing mail.
//! * The public half is published as a TXT record: seeded automatically into
//!   zones zonemail itself serves (`publish = true`), logged for domains whose
//!   DNS lives at a third party (zonemail cannot reach into a provider), and
//!   served by `GET /dkim/{domain}/public-key`.
//!
//! # Failure posture
//!
//! A missing or unreadable key never blocks mail: the message goes unsigned
//! with a once-per-domain WARN and `/metrics` counters
//! (`zonemail_dkim_unsigned_total` / `zonemail_dkim_failed_total`).
//! `strict = true` turns key problems into a boot failure instead.
//!
//! # Canonicalization
//!
//! Relaxed/relaxed (RFC 6376 §3.4.3/§3.4.4) — the interop-friendly choice:
//! header names are lowercased and value whitespace runs collapsed, body
//! trailing whitespace and final empty lines are ignored. The signature is
//! `rsa-sha256` (PKCS#1 v1.5) over the canonicalized `h=`-listed headers
//! (`from:to:subject:date`, only those present), the `DKIM-Signature` header
//! with `b=` emptied, and the canonicalized body. `b=` is always the last tag
//! so verifiers can empty it unambiguously.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use rsa::pkcs1v15::SigningKey;
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey, LineEnding};
use rsa::signature::Signer as _;
use rsa::{RsaPrivateKey, RsaPublicKey};
use sha2::{Digest, Sha256};
use tracing::{info, warn};

use crate::config::{DkimConfig, DkimKeyConfig};

/// Header fields offered for signing, in `h=` order. Only headers actually
/// present in the message are listed and signed.
const SIGNED_HEADERS: [&str; 4] = ["from", "to", "subject", "date"];

/// Signature algorithm tag (`a=`). RSA PKCS#1 v1.5 + SHA-256: the universal
/// DKIM baseline every receiver supports.
const ALG_TAG: &str = "rsa-sha256";

/// Generated key size (bits). 2048 is the accepted floor; 1024 is broken.
const KEY_BITS: usize = 2048;

// ===========================================================================
// Errors
// ===========================================================================

/// A build-time DKIM configuration problem (surfaced when the app would
/// start). Only reachable with `strict = true`; otherwise unusable keys WARN
/// and their domains simply send unsigned.
#[derive(Debug, thiserror::Error)]
#[error("DKIM key configuration invalid: {0}")]
pub struct DkimBuildError(pub String);

// ===========================================================================
// Keys
// ===========================================================================

/// One domain's DKIM signing key: the private half (for signing) plus the
/// publishable public half (base64 SPKI DER, the `p=` tag of the DNS TXT).
#[derive(Debug)]
pub struct DkimKey {
    /// Lowercased signing domain (`d=` tag). Matched against the From header
    /// domain of every outbound message.
    pub domain: String,
    /// Selector (`s=` tag) — the `<selector>._domainkey` DNS label prefix.
    pub selector: String,
    signing: SigningKey<Sha256>,
    public_b64: String,
}

impl DkimKey {
    /// The DNS TXT value publishing this key (RFC 6376 §3.2.2). Served as
    /// character-strings of ≤255 bytes by the DNS server (RFC 1035 splitting).
    pub fn txt_record(&self) -> String {
        format!("v=DKIM1; k=rsa; p={}", self.public_b64)
    }

    /// The record owner name: `<selector>._domainkey`.
    pub fn record_name(&self) -> String {
        format!("{}._domainkey", self.selector)
    }

    /// Base64 SPKI DER of the public key.
    pub fn public_b64(&self) -> &str {
        &self.public_b64
    }
}

// ===========================================================================
// Signer
// ===========================================================================

/// The outbound DKIM signer: a domain→key map plus delivery counters backing
/// `/metrics`. Cheap to clone (`Arc`-backed); held on `AppState` and handed to
/// the outbound worker.
#[derive(Debug)]
pub struct DkimSigner {
    keys: HashMap<String, DkimKey>,
    signed: AtomicU64,
    unsigned: AtomicU64,
    failed: AtomicU64,
    /// Domains already warned about (once per process, to keep a key-less
    /// domain's mail from flooding the log per message).
    warned: Mutex<HashSet<String>>,
}

impl DkimSigner {
    /// Build from `[dkim]` config. `Ok(None)` when disabled or unconfigured
    /// (the common inert case — zero behavioural change). Unusable keys WARN
    /// (once each) and drop their domain from the signer unless `strict`, in
    /// which case the first problem is a hard boot error.
    pub fn build(cfg: &DkimConfig) -> Result<Option<Arc<Self>>, DkimBuildError> {
        if !cfg.enabled || cfg.keys.is_empty() {
            return Ok(None);
        }
        let mut keys: HashMap<String, DkimKey> = HashMap::new();
        let mut errors: Vec<String> = Vec::new();
        for entry in &cfg.keys {
            let domain = normalize_domain(&entry.domain);
            if domain.is_empty() {
                errors.push("an entry has an empty `domain`".to_string());
                continue;
            }
            let selector = entry
                .selector
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(cfg.selector.trim())
                .to_string();
            if selector.is_empty() {
                errors.push(format!("{domain}: empty selector"));
                continue;
            }
            match load_or_generate(cfg, entry, &domain, &selector) {
                Ok(key) => {
                    if keys.insert(domain.clone(), key).is_some() {
                        warn!(
                            domain = %domain,
                            "duplicate [[dkim.keys]] entry for this domain; the later one wins"
                        );
                    }
                }
                Err(e) => errors.push(format!("{domain}: {e}")),
            }
        }
        if cfg.strict && !errors.is_empty() {
            return Err(DkimBuildError(errors.join("; ")));
        }
        for e in &errors {
            warn!(
                "DKIM key unusable — mail for that domain will be sent unsigned: {e}"
            );
        }
        Ok(Some(Arc::new(DkimSigner {
            keys,
            signed: AtomicU64::new(0),
            unsigned: AtomicU64::new(0),
            failed: AtomicU64::new(0),
            warned: Mutex::new(HashSet::new()),
        })))
    }

    /// Sign a fully-serialized RFC 5322 message, or return `None` when it must
    /// go unsigned (no parseable From, no key for the From domain, or a
    /// signing error — all counted and logged). The signing domain (`d=`) is
    /// the From header's domain, which is what keeps the signature aligned
    /// with the visible sender for DMARC.
    pub fn sign(&self, raw: &[u8]) -> Option<Vec<u8>> {
        let parsed = match ParsedMessage::parse(raw) {
            Some(p) => p,
            None => {
                self.unsigned.fetch_add(1, Ordering::Relaxed);
                return None;
            }
        };
        let domain = match parsed.signing_domain() {
            Some(d) => d,
            None => {
                self.unsigned.fetch_add(1, Ordering::Relaxed);
                tracing::debug!("DKIM: no usable From domain; sending unsigned");
                return None;
            }
        };
        let key = match self.lookup(&domain) {
            Some(k) => k,
            None => {
                self.unsigned.fetch_add(1, Ordering::Relaxed);
                self.warn_once(&domain);
                return None;
            }
        };
        match self.sign_raw(key, raw, &parsed) {
            Ok(signed) => {
                self.signed.fetch_add(1, Ordering::Relaxed);
                Some(signed)
            }
            Err(e) => {
                self.failed.fetch_add(1, Ordering::Relaxed);
                warn!(
                    domain = %domain,
                    error = %e,
                    "DKIM signing failed; sending unsigned"
                );
                None
            }
        }
    }

    /// The key for a domain (case-insensitive, root-dot tolerant), if any.
    pub fn lookup(&self, domain: &str) -> Option<&DkimKey> {
        self.keys.get(&normalize_domain(domain))
    }

    /// Every loaded key, for TXT publication and diagnostics.
    pub fn keys(&self) -> impl Iterator<Item = &DkimKey> {
        self.keys.values()
    }

    /// How many domains have a usable key.
    pub fn domain_count(&self) -> usize {
        self.keys.len()
    }

    /// Prometheus counters for `GET /metrics`.
    pub fn render_metrics(&self) -> String {
        format!(
            "# HELP zonemail_dkim_signed_total Outbound messages handed off with a DKIM signature\n\
             # TYPE zonemail_dkim_signed_total counter\n\
             zonemail_dkim_signed_total {}\n\
             # HELP zonemail_dkim_unsigned_total Outbound messages sent unsigned (no usable key for the From domain)\n\
             # TYPE zonemail_dkim_unsigned_total counter\n\
             zonemail_dkim_unsigned_total {}\n\
             # HELP zonemail_dkim_failed_total DKIM signing attempts that errored (message sent unsigned)\n\
             # TYPE zonemail_dkim_failed_total counter\n\
             zonemail_dkim_failed_total {}\n",
            self.signed.load(Ordering::Relaxed),
            self.unsigned.load(Ordering::Relaxed),
            self.failed.load(Ordering::Relaxed),
        )
    }

    /// Warn about a key-less domain at most once per process.
    fn warn_once(&self, domain: &str) {
        let fresh = self
            .warned
            .lock()
            .map(|mut set| set.insert(domain.to_string()))
            .unwrap_or(false);
        if fresh {
            warn!(
                domain = %domain,
                "no DKIM key for this From domain; sending unsigned — add a [[dkim.keys]] \
                 entry (the key is generated on first use)"
            );
        }
    }

    /// The signing pipeline: canonicalized `h=` headers + `DKIM-Signature`
    /// (with `b=` emptied) + canonicalized body → RSA-SHA256 signature →
    /// header prepended to the original bytes.
    fn sign_raw(
        &self,
        key: &DkimKey,
        raw: &[u8],
        parsed: &ParsedMessage,
    ) -> Result<Vec<u8>, String> {
        // Idempotence guard: never double-sign (the stored raw is unsigned by
        // construction; this only fires if signing were ever wired twice).
        if parsed.first_header("dkim-signature").is_some() {
            return Err("message already carries a DKIM-Signature".to_string());
        }

        // The signed headers: those of SIGNED_HEADERS present in the message,
        // in `h=` order, each canonicalized (relaxed) as "name:value\r\n".
        let mut canon_headers: Vec<Vec<u8>> = Vec::new();
        let mut h_tags: Vec<&'static str> = Vec::new();
        for name in SIGNED_HEADERS {
            if let Some(h) = parsed.first_header(name) {
                h_tags.push(name);
                canon_headers.push(canon_header(&h.name, &h.value));
            }
        }
        if h_tags.is_empty() {
            return Err(
                "message has none of the signable headers (from/to/subject/date)".to_string()
            );
        }
        let h = h_tags.join(":");

        // Body hash over the canonicalized body.
        let canon = canon_body(parsed.body(raw));
        let bh = B64.encode(Sha256::digest(&canon));

        // The DKIM-Signature value with `b=` (last tag) emptied for signing.
        let sig_value = format!(
            "v=1; a={ALG_TAG}; bh={bh}; d={}; s={}; h={h}; b=",
            key.domain, key.selector
        );
        let canon_dkim = canon_header(b"dkim-signature", sig_value.as_bytes());

        // Signature input: h= headers (h= order) + DKIM-Signature + body.
        let mut sig_input = Vec::new();
        for ch in &canon_headers {
            sig_input.extend_from_slice(ch);
        }
        sig_input.extend_from_slice(&canon_dkim);
        sig_input.extend_from_slice(&canon);

        let signature: Box<[u8]> = key.signing.sign(&sig_input).into();
        let b64sig = B64.encode(&signature);

        // Prepend the finished header to the untouched original bytes.
        let mut out = Vec::with_capacity(raw.len() + sig_value.len() + b64sig.len() + 32);
        out.extend_from_slice(
            format!(
                "DKIM-Signature: v=1; a={ALG_TAG}; bh={bh}; d={}; s={}; h={h}; b={b64sig}\r\n",
                key.domain, key.selector
            )
            .as_bytes(),
        );
        out.extend_from_slice(raw);
        Ok(out)
    }
}

/// Lowercase, trim, strip a single root dot — the canonical form for domain
/// matching everywhere (config entries, From domains, lookups).
fn normalize_domain(domain: &str) -> String {
    domain
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

// ===========================================================================
// Key loading / generation
// ===========================================================================

/// Load the configured PEM key, or generate + persist a fresh RSA-2048 key
/// when the file does not exist yet. A file that exists but will not parse is
/// an error — regenerating over an operator's (possibly broken) key file would
/// silently invalidate every published TXT record.
fn load_or_generate(
    cfg: &DkimConfig,
    entry: &DkimKeyConfig,
    domain: &str,
    selector: &str,
) -> Result<DkimKey, String> {
    let path = match entry
        .key_path
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty())
    {
        Some(p) => p.to_string(),
        None => format!("{}/{domain}.pem", cfg.key_dir.trim_end_matches('/')),
    };

    let priv_key = match std::fs::read_to_string(&path) {
        Ok(pem) => Some(
            RsaPrivateKey::from_pkcs8_pem(&pem)
                .map_err(|e| format!("`{path}` is not a readable PKCS#8 PEM private key: {e}"))?,
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("cannot read `{path}`: {e}")),
    };

    let priv_key = match priv_key {
        Some(k) => k,
        None => {
            let mut rng = rand::rngs::OsRng;
            let k = RsaPrivateKey::new(&mut rng, KEY_BITS)
                .map_err(|e| format!("RSA-{KEY_BITS} key generation failed: {e}"))?;
            let pem = k
                .to_pkcs8_pem(LineEnding::LF)
                .map_err(|e| format!("PEM encoding failed: {e}"))?
                .to_string();
            let parent = std::path::Path::new(&path).parent();
            if let Some(parent) = parent.filter(|p| !p.as_os_str().is_empty()) {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("cannot create `{}`: {e}", parent.display()))?;
            }
            std::fs::write(&path, pem.as_bytes())
                .map_err(|e| format!("cannot persist the generated key to `{path}`: {e}"))?;
            // Private key material: owner-read only.
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(
                    &path,
                    std::fs::Permissions::from_mode(0o600),
                );
            }
            info!(
                domain = %domain,
                path = %path,
                "generated a DKIM signing key (RSA-{KEY_BITS})"
            );
            k
        }
    };

    let public = RsaPublicKey::from(&priv_key);
    // SPKI DER (`SubjectPublicKeyInfo`) — the `p=` tag content of the DKIM TXT.
    let public_b64 = B64.encode(
        public
            .to_public_key_der()
            .map_err(|e| format!("SPKI encoding failed: {e}"))?
            .as_bytes(),
    );
    Ok(DkimKey {
        domain: domain.to_string(),
        selector: selector.to_string(),
        signing: SigningKey::<Sha256>::new(priv_key),
        public_b64,
    })
}

// ===========================================================================
// Message parsing
// ===========================================================================

/// One logical header line (continuation lines already folded into `value`).
#[derive(Debug)]
struct Header {
    name: Vec<u8>,
    value: Vec<u8>,
}

/// The header block plus the body of a serialized message. Parsing is
/// byte-level (header names/values are ASCII in practice; the body may be any
/// 8-bit content) and tolerant: a message without a blank separator line has
/// an empty body, a non-header line ends the header block.
#[derive(Debug)]
struct ParsedMessage {
    headers: Vec<Header>,
    /// Offset of the body in the original bytes (first byte after the blank
    /// separator line; `raw.len()` when the message has no body).
    body_start: usize,
}

impl ParsedMessage {
    fn parse(raw: &[u8]) -> Option<Self> {
        let mut headers: Vec<Header> = Vec::new();
        let mut pos = 0usize;
        let mut body_start = raw.len();
        while pos < raw.len() {
            let line_start = pos;
            // One line: up to and including '\n' (a last line may lack it).
            let line_end = raw[line_start..]
                .iter()
                .position(|&b| b == b'\n')
                .map_or(raw.len(), |i| line_start + i + 1);
            let mut line = &raw[line_start..line_end];
            if line.last() == Some(&b'\n') {
                line = &line[..line.len() - 1];
            }
            if line.last() == Some(&b'\r') {
                line = &line[..line.len() - 1];
            }
            pos = line_end;

            if line.is_empty() {
                // Blank line: end of the header block, body follows.
                body_start = pos;
                break;
            }
            if line[0] == b' ' || line[0] == b'\t' {
                // Folded continuation: append verbatim (the WSP survives;
                // relaxed canonicalization collapses runs later). A
                // continuation before any header is malformed — ignore it.
                if let Some(last) = headers.last_mut() {
                    last.value.extend_from_slice(line);
                }
                continue;
            }
            match line.iter().position(|&b| b == b':') {
                Some(colon) => headers.push(Header {
                    name: line[..colon].to_vec(),
                    value: line[colon + 1..].to_vec(),
                }),
                // Not a header line: treat the rest as body.
                None => {
                    body_start = line_start;
                    break;
                }
            }
        }
        if headers.is_empty() {
            return None;
        }
        Some(ParsedMessage { headers, body_start })
    }

    /// The first header with the given (case-insensitive) name.
    fn first_header(&self, name: &str) -> Option<&Header> {
        self.headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case(name.as_bytes()))
    }

    /// The body bytes of the original message.
    fn body<'a>(&self, raw: &'a [u8]) -> &'a [u8] {
        let start = self.body_start.min(raw.len());
        &raw[start..]
    }

    /// The domain of the first `From:` header's addr-spec (the part after the
    /// last `@`, inside `<>` when present), lowercased. `None` when there is
    /// no From or it carries no domain.
    fn signing_domain(&self) -> Option<String> {
        let h = self.first_header("from")?;
        let v = String::from_utf8_lossy(&h.value);
        let addr = match (v.find('<'), v.find('>')) {
            (Some(a), Some(b)) if b > a => v[a + 1..b].trim(),
            _ => v.trim(),
        };
        let domain = addr.rsplit('@').next()?.trim().to_ascii_lowercase();
        if domain.is_empty() {
            None
        } else {
            Some(domain)
        }
    }
}

// ===========================================================================
// Canonicalization (RFC 6376 §3.4, relaxed)
// ===========================================================================

/// A header value's whitespace, relaxed-canonicalized: leading/trailing WSP
/// dropped, every internal run collapsed to a single space.
fn canon_value(value: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::with_capacity(value.len());
    let mut pending_space = false;
    for &b in value {
        if b == b' ' || b == b'\t' {
            // Leading WSP (nothing emitted yet) is dropped; runs collapse.
            if !out.is_empty() {
                pending_space = true;
            }
        } else {
            if pending_space {
                out.push(b' ');
                pending_space = false;
            }
            out.push(b);
        }
    }
    out
}

/// One header field, relaxed-canonicalized as `name:value\r\n` (name
/// lowercased).
fn canon_header(name: &[u8], value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(name.len() + value.len() + 3);
    out.extend(name.iter().map(|b| b.to_ascii_lowercase()));
    out.push(b':');
    out.extend(canon_value(value));
    out.extend_from_slice(b"\r\n");
    out
}

/// A message body, relaxed-canonicalized: lines CRLF-normalized with trailing
/// WSP stripped, trailing empty lines ignored, exactly one final CRLF when
/// anything remains (an all-empty body canonicalizes to empty).
fn canon_body(body: &[u8]) -> Vec<u8> {
    let mut lines: Vec<&[u8]> = Vec::new();
    for line in body.split(|&b| b == b'\n') {
        let mut l = line;
        if l.last() == Some(&b'\r') {
            l = &l[..l.len() - 1];
        }
        let end = l
            .iter()
            .rposition(|&b| b != b' ' && b != b'\t')
            .map_or(0, |i| i + 1);
        lines.push(&l[..end]);
    }
    while lines.last().is_some_and(|l| l.is_empty()) {
        lines.pop();
    }
    if lines.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(body.len() + 2);
    for l in lines {
        out.extend_from_slice(l);
        out.extend_from_slice(b"\r\n");
    }
    out
}

// ===========================================================================
// Tests
// ===========================================================================
#[cfg(test)]
mod tests {
    use super::*;
    use rsa::pkcs1v15::VerifyingKey;
    use rsa::signature::Verifier as _;

    /// A unique, removed-after-use temp dir for generated keys.
    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "zonemail-dkim-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn dkim_cfg(dir: &std::path::Path) -> DkimConfig {
        let mut cfg = DkimConfig::default();
        cfg.key_dir = dir.to_string_lossy().into_owned();
        cfg.keys = vec![DkimKeyConfig {
            domain: "example.com".to_string(),
            key_path: None,
            selector: Some("sel1".to_string()),
        }];
        cfg
    }

    const RAW: &[u8] = b"From: Alice <alice@example.com>\r\n\
                          To: bob@other.example\r\n\
                          Subject: hi\r\n\
                          Date: Tue, 15 Sep 2026 10:00:00 +0000\r\n\
                          \r\n\
                          Hello\r\n\
                          world\r\n";

    /// Parse a delivered message's `DKIM-Signature` value into its tags.
    fn signature_tags(value: &str) -> HashMap<String, String> {
        value
            .split("; ")
            .map(|t| {
                let (k, v) = t.split_once('=').expect("tag=value");
                (k.to_string(), v.to_string())
            })
            .collect()
    }

    #[test]
    fn canon_value_collapses_and_trims_whitespace() {
        assert_eq!(canon_value(b"  Alice \t <a@x.com>  "), b"Alice <a@x.com>");
        assert_eq!(canon_value(b"a\t\tb"), b"a b");
        assert_eq!(canon_value(b""), b"");
    }

    #[test]
    fn canon_header_lowercases_name_and_terminates_crlf() {
        assert_eq!(
            canon_header(b"From", b"  Alice  <a@x.com> "),
            b"from:Alice <a@x.com>\r\n"
        );
    }

    #[test]
    fn canon_body_strips_trailing_ws_and_final_blank_lines() {
        // Trailing WSP per line, trailing empty lines, LF-only endings, and
        // the empty body.
        assert_eq!(canon_body(b"hello\r\nworld\r\n"), b"hello\r\nworld\r\n");
        assert_eq!(canon_body(b"hello   \r\n\r\n\r\n"), b"hello\r\n");
        assert_eq!(canon_body(b"a\nb"), b"a\r\nb\r\n");
        assert_eq!(canon_body(b""), b"");
        assert_eq!(canon_body(b"\r\n\r\n"), b"");
        // Interior blank lines survive.
        assert_eq!(canon_body(b"a\r\n\r\nb\r\n"), b"a\r\n\r\nb\r\n");
    }

    #[test]
    fn parse_unfolds_headers_and_finds_from_domain() {
        let raw = b"From: \"Alice\r\n <alice@example.com>\r\nTo: b@x\r\n\r\nbody\r\n";
        let p = ParsedMessage::parse(raw).expect("parses");
        assert_eq!(p.headers.len(), 2);
        assert_eq!(p.signing_domain().as_deref(), Some("example.com"));
        // Body starts after the blank line.
        assert_eq!(p.body(raw), b"body\r\n");
        // Bare (non-angle) From.
        let raw2 = b"From: carol@Example.COM\r\n\r\n\r\n";
        let p2 = ParsedMessage::parse(raw2).expect("parses");
        assert_eq!(p2.signing_domain().as_deref(), Some("example.com"));
        // No From at all.
        let raw3 = b"To: b@x\r\n\r\nbody\r\n";
        let p3 = ParsedMessage::parse(raw3).expect("parses");
        assert_eq!(p3.signing_domain(), None);
        // Empty input has no headers -> not parseable.
        assert!(ParsedMessage::parse(b"").is_none());
    }

    #[test]
    fn sign_then_verify_roundtrip() {
        let dir = temp_dir("roundtrip");
        let signer = DkimSigner::build(&dkim_cfg(&dir))
            .unwrap()
            .expect("signer built");
        let signed = signer.sign(RAW).expect("message signed");

        let text = String::from_utf8_lossy(&signed).into_owned();
        assert!(text.starts_with("DKIM-Signature: "), "header is prepended");
        let (header_line, _) = text.split_once("\r\n").unwrap();
        let value = header_line.trim_start_matches("DKIM-Signature: ");
        let tags = signature_tags(value);
        assert_eq!(tags["v"], "1");
        assert_eq!(tags["a"], "rsa-sha256");
        assert_eq!(tags["d"], "example.com", "d= is the lowercased From domain");
        assert_eq!(tags["s"], "sel1");
        assert_eq!(tags["h"], "from:to:subject:date");

        // Reconstruct the signature input from the delivered message and
        // verify against the generated public key.
        let rest_raw = &signed[header_line.len() + 2..];
        let parsed_rest = ParsedMessage::parse(rest_raw).expect("rest parses");
        let mut sig_input = Vec::new();
        for name in tags["h"].split(':') {
            if let Some(h) = parsed_rest.first_header(name) {
                sig_input.extend(canon_header(&h.name, &h.value));
            }
        }
        // DKIM-Signature with b= emptied: everything up to and including the
        // final "b=" (b= is the last tag, so rfind is unambiguous).
        let empty_b = &value[..value.rfind("b=").unwrap() + 2];
        sig_input.extend(canon_header(b"dkim-signature", empty_b.as_bytes()));
        let canon = canon_body(parsed_rest.body(rest_raw));
        sig_input.extend(&canon);

        // bh= matches the recomputed body hash.
        assert_eq!(tags["bh"], B64.encode(Sha256::digest(&canon)));

        let sig_bytes = B64.decode(&tags["b"]).expect("b= is base64");
        let pem = std::fs::read_to_string(dir.join("example.com.pem")).expect("key persisted");
        let priv_key = RsaPrivateKey::from_pkcs8_pem(&pem).expect("key parses");
        let pub_key = RsaPublicKey::from(&priv_key);
        let vk = VerifyingKey::<Sha256>::new(pub_key);
        let signature =
            rsa::pkcs1v15::Signature::try_from(sig_bytes.as_slice()).expect("signature parses");
        vk.verify(&sig_input, &signature)
            .expect("RSA signature must verify over the reconstructed input");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unsigned_when_no_key_for_the_from_domain() {
        let dir = temp_dir("nokey");
        let signer = DkimSigner::build(&dkim_cfg(&dir))
            .unwrap()
            .expect("signer built");
        let raw = b"From: a@other.org\r\nTo: b@x\r\n\r\nhi\r\n";
        assert!(signer.sign(raw).is_none(), "unknown domain must not sign");
        assert!(signer
            .render_metrics()
            .contains("zonemail_dkim_unsigned_total 1"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn h_line_lists_only_headers_present() {
        let dir = temp_dir("hline");
        let signer = DkimSigner::build(&dkim_cfg(&dir))
            .unwrap()
            .expect("signer built");
        let raw = b"From: a@example.com\r\nTo: b@x\r\n\r\nhi\r\n";
        let signed = signer.sign(raw).expect("signed");
        let text = String::from_utf8_lossy(&signed);
        assert!(text.contains("h=from:to;"), "absent subject/date must not be listed");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn strict_mode_fails_boot_on_unreadable_key() {
        let dir = temp_dir("strict");
        let path = dir.join("broken.pem");
        std::fs::write(&path, b"not a key").unwrap();
        let mut cfg = dkim_cfg(&dir);
        cfg.keys[0].key_path = Some(path.to_string_lossy().into_owned());

        cfg.strict = true;
        assert!(
            DkimSigner::build(&cfg).is_err(),
            "strict + unreadable key must fail boot"
        );

        cfg.strict = false;
        let signer = DkimSigner::build(&cfg).unwrap().expect("built");
        assert_eq!(signer.domain_count(), 0, "broken key drops its domain");
        assert!(signer.sign(RAW).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn generated_key_persists_and_is_reused() {
        let dir = temp_dir("persist");
        let s1 = DkimSigner::build(&dkim_cfg(&dir))
            .unwrap()
            .expect("built");
        let b64_1 = s1.lookup("example.com").unwrap().public_b64().to_string();
        // A second build loads the persisted file instead of regenerating.
        let s2 = DkimSigner::build(&dkim_cfg(&dir))
            .unwrap()
            .expect("built");
        assert_eq!(
            s2.lookup("example.com").unwrap().public_b64(),
            b64_1.as_str(),
            "the same key must be reused across restarts"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn txt_record_and_record_name_shape() {
        let dir = temp_dir("txt");
        let signer = DkimSigner::build(&dkim_cfg(&dir))
            .unwrap()
            .expect("built");
        let key = signer.lookup("example.com").unwrap();
        assert_eq!(key.record_name(), "sel1._domainkey");
        let txt = key.txt_record();
        assert!(txt.starts_with("v=DKIM1; k=rsa; p="), "got {txt}");
        assert!(txt.len() > "v=DKIM1; k=rsa; p=".len());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn already_signed_message_is_not_resigned() {
        let dir = temp_dir("double");
        let signer = DkimSigner::build(&dkim_cfg(&dir))
            .unwrap()
            .expect("built");
        let signed = signer.sign(RAW).expect("signed");
        assert!(
            signer.sign(&signed).is_none(),
            "a message that already carries DKIM-Signature must not be signed again"
        );
        assert!(signer.render_metrics().contains("zonemail_dkim_failed_total 1"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn disabled_or_unconfigured_builds_to_none() {
        let mut cfg = DkimConfig::default();
        assert!(DkimSigner::build(&cfg).unwrap().is_none(), "no keys -> inert");
        cfg.enabled = false;
        cfg.keys = vec![DkimKeyConfig {
            domain: "example.com".to_string(),
            key_path: None,
            selector: None,
        }];
        assert!(DkimSigner::build(&cfg).unwrap().is_none(), "disabled -> inert");
    }
}