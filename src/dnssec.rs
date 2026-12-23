//! DNSSEC signing (roadmap Phase 3).
//!
//! A single ZSK (ECDSA P-256 by default, Ed25519 also supported) is loaded
//! from a PKCS#8 file outside the DB — generated on first boot when absent —
//! and used to sign answer/authority RRsets on the fly with hickory-proto's
//! `SigSigner`. `DNSKEY` and `DS` are synthesized at zone apexes; negative
//! answers carry an `NSEC` proving non-existence. Signing is opt-in via
//! `[dnssec] enabled`; when disabled the server is unsigned and unchanged.
//!
//! Limitations (documented, not silent): one ZSK signs every zone (no KSK/ZSK
//! split or key rollover yet); denial of existence uses plain `NSEC`, not
//! `NSEC3` (opt-out / hashed denial); `CDS`/`CDNSKEY` are served from stored
//! records when present, not auto-generated from the signing key.

use crate::config::DnssecConfig;
use hickory_proto::rr::dnssec::{Algorithm, DigestType, KeyFormat, KeyPair, Private};
use hickory_proto::rr::dnssec::rdata::{DNSKEY, RRSIG};
use hickory_proto::rr::dnssec::tbs;
use hickory_proto::rr::{Name, Record, RecordType};
use std::sync::Arc;
use tracing::info;

pub fn parse_algorithm(name: &str) -> Result<Algorithm, String> {
    match name.trim().to_ascii_uppercase().as_str() {
        "ECDSAP256SHA256" => Ok(Algorithm::ECDSAP256SHA256),
        "ECDSAP384SHA384" => Ok(Algorithm::ECDSAP384SHA384),
        "ED25519" => Ok(Algorithm::ED25519),
        other => Err(format!(
            "unsupported dnssec algorithm '{other}'; supported: ECDSAP256SHA256, ECDSAP384SHA384, ED25519"
        )),
    }
}

/// Loaded signing key. The `KeyPair` is shared across zones; a `SigSigner`
/// is minted per zone apex (signer name = apex) at signing time.
pub struct DnssecSigner {
    key_pair: KeyPair<Private>,
    algorithm: Algorithm,
    validity_secs: u32,
    dnskey: DNSKEY,
}

impl DnssecSigner {
    /// Load the configured key, generating (and persisting) a fresh PKCS#8
    /// key when the file is absent. Returns `None` when signing is disabled.
    pub fn load(cfg: &DnssecConfig) -> Result<Option<Arc<Self>>, String> {
        if !cfg.enabled {
            return Ok(None);
        }
        let algorithm = parse_algorithm(&cfg.algorithm)?;
        let bytes = match std::fs::read(&cfg.key_path) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let generated = KeyFormat::Pkcs8
                    .generate_and_encode(algorithm, None)
                    .map_err(|e| format!("failed to generate dnssec key: {e}"))?;
                if let Some(parent) = std::path::Path::new(&cfg.key_path).parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent)
                            .map_err(|e| format!("failed to create key dir: {e}"))?;
                    }
                }
                std::fs::write(&cfg.key_path, &generated)
                    .map_err(|e| format!("failed to write dnssec key '{}': {e}", cfg.key_path))?;
                info!(
                    "Generated DNSSEC ZSK ({:?}) at {}",
                    algorithm, cfg.key_path
                );
                generated
            }
            Err(e) => return Err(format!("failed to read dnssec key '{}': {e}", cfg.key_path)),
        };
        let key_pair = KeyFormat::Pkcs8
            .decode_key(&bytes, None, algorithm)
            .map_err(|e| format!("failed to decode dnssec key '{}': {e}", cfg.key_path))?;
        let dnskey = key_pair
            .to_dnskey(algorithm)
            .map_err(|e| format!("failed to derive DNSKEY: {e}"))?;
        Ok(Some(Arc::new(Self {
            key_pair,
            algorithm,
            validity_secs: cfg.validity_secs,
            dnskey,
        })))
    }

    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    pub fn dnskey_record(&self, owner: &Name, ttl: u32) -> Record {
        Record::from_rdata(owner.clone(), ttl, hickory_proto::rr::RData::DNSSEC(
            hickory_proto::rr::dnssec::rdata::DNSSECRData::DNSKEY(self.dnskey.clone()),
        ))
    }

    /// `DS` for this key at `owner` (SHA-256 digest).
    pub fn ds_record(&self, owner: &Name, ttl: u32) -> Option<Record> {
        let ds = self
            .key_pair
            .to_ds(owner, self.algorithm, DigestType::SHA256)
            .ok()?;
        Some(Record::from_rdata(
            owner.clone(),
            ttl,
            hickory_proto::rr::RData::DNSSEC(
                hickory_proto::rr::dnssec::rdata::DNSSECRData::DS(ds),
            ),
        ))
    }

    /// Sign one RRset (all `records` sharing owner + type) and return the
    /// `RRSIG` record, or `None` on signing failure (logged, unsigned).
    pub fn sign_rrset(&self, owner: &Name, records: &[Record]) -> Option<Record> {
        if records.is_empty() {
            return None;
        }
        let type_covered = records[0].record_type();
        let original_ttl = records.iter().map(|r| r.ttl()).max().unwrap_or(3600);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_secs() as u32;
        // Sign via `KeyPair::sign` + a placeholder RRSIG (the key pair is
        // kept for repeated signing, so no `SigSigner` is constructed).
        let key_tag = self.key_pair.key_tag().ok()?;
        let mut placeholder = Record::new();
        placeholder
            .set_name(owner.clone())
            .set_ttl(original_ttl)
            .set_rr_type(RecordType::RRSIG)
            .set_dns_class(hickory_proto::rr::DNSClass::IN)
            .set_data(Some(RRSIG::new(
                type_covered,
                self.algorithm,
                owner.num_labels(),
                original_ttl,
                now + self.validity_secs,
                now,
                key_tag,
                owner.clone(),
                Vec::new(),
            )));
        let tbs_bytes = tbs::rrset_tbs_with_rrsig(&placeholder, records).ok()?;
        let sig = self
            .key_pair
            .sign(self.algorithm, &tbs_bytes)
            .map_err(|e| {
                tracing::warn!("DNSSEC signing failed for {owner} {type_covered:?}: {e}");
            })
            .ok()?;
        let mut sig_record = Record::new();
        sig_record
            .set_name(owner.clone())
            .set_ttl(original_ttl)
            .set_rr_type(RecordType::RRSIG)
            .set_dns_class(hickory_proto::rr::DNSClass::IN)
            .set_data(Some(hickory_proto::rr::RData::DNSSEC(hickory_proto::rr::dnssec::rdata::DNSSECRData::RRSIG(RRSIG::new(
                type_covered,
                self.algorithm,
                owner.num_labels(),
                original_ttl,
                now + self.validity_secs,
                now,
                key_tag,
                owner.clone(),
                sig,
            )))));
        Some(sig_record)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn parse_algorithm_accepts_supported_names() {
        assert_eq!(
            parse_algorithm("ECDSAP256SHA256").unwrap(),
            Algorithm::ECDSAP256SHA256
        );
        assert_eq!(parse_algorithm("ed25519").unwrap(), Algorithm::ED25519);
        assert!(parse_algorithm("RSASHA1").is_err());
    }

    #[tokio::test]
    async fn generate_and_sign_rrset_roundtrip() {
        let dir = std::env::temp_dir().join(format!("zonemail-dnssec-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let key_path = dir.join("zsk.pk8");
        let _ = std::fs::remove_file(&key_path);
        let cfg = DnssecConfig {
            enabled: true,
            key_path: key_path.to_string_lossy().into(),
            algorithm: "ECDSAP256SHA256".to_string(),
            validity_secs: 3600,
        };
        let signer = DnssecSigner::load(&cfg).unwrap().expect("signer");
        assert!(key_path.exists(), "key file generated on first load");

        let owner = Name::from_str("example.com.").unwrap();
        let rrset = vec![Record::from_rdata(
            owner.clone(),
            3600,
            hickory_proto::rr::RData::A(hickory_proto::rr::rdata::A(
                std::net::Ipv4Addr::new(1, 2, 3, 4),
            )),
        )];
        let sig = signer.sign_rrset(&owner, &rrset).expect("RRSIG produced");
        assert_eq!(sig.record_type(), RecordType::RRSIG);
        assert!(!signer.dnskey_record(&owner, 3600).name().is_empty());
        assert!(signer.ds_record(&owner, 3600).is_some());

        let _ = std::fs::remove_dir_all(&dir);
    }
}
