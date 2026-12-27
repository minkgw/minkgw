//! Shared X.509 SubjectPublicKeyInfo (SPKI) classification and rule-set matching.
//!
//! Controller and data plane share this module so neither parses certificates
//! with `webpki` or `CertifiedKey::keys_match()`, preserving compatibility with
//! X.509 v1 leaves and v3 leaves carrying a critical `certificatePolicies`
//! extension (MIP-0004 §4.2, `legacy_leaf_tests.rs`).

use x509_parser::prelude::FromDer;
use x509_parser::public_key::RSAPublicKey;
use x509_parser::x509::SubjectPublicKeyInfo;

use crate::TlsCryptoRuleSet;

/// Classified public key algorithm of an X.509 certificate or SPKI.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum CertKeyAlgorithm {
    P256,
    P384,
    P521,
    Rsa(u32),
    Ed25519,
    Other(String),
}

impl CertKeyAlgorithm {
    /// Canonical human-readable label used in events, metrics, and error messages.
    pub fn canonical_label(&self) -> String {
        match self {
            Self::P256 => "P-256".to_string(),
            Self::P384 => "P-384".to_string(),
            Self::P521 => "P-521".to_string(),
            Self::Rsa(bits) => format!("RSA-{bits}"),
            Self::Ed25519 => "Ed25519".to_string(),
            Self::Other(oid) => oid.clone(),
        }
    }
}

fn rsa_modulus_bits(modulus: &[u8]) -> u32 {
    let trimmed = match modulus.iter().position(|&b| b != 0) {
        Some(idx) => &modulus[idx..],
        None => return 0,
    };
    let leading_zeros = trimmed[0].leading_zeros();
    (trimmed.len() as u32)
        .saturating_mul(8)
        .saturating_sub(leading_zeros)
}

fn classify_parsed_spki(spki: &SubjectPublicKeyInfo<'_>) -> Result<CertKeyAlgorithm, String> {
    let alg_oid = spki.algorithm.algorithm.to_id_string();
    match alg_oid.as_str() {
        // rsaEncryption / id-RSASSA-PSS
        "1.2.840.113549.1.1.1" | "1.2.840.113549.1.1.10" => {
            match RSAPublicKey::from_der(&spki.subject_public_key.data) {
                Ok(([], rsa)) => Ok(CertKeyAlgorithm::Rsa(rsa_modulus_bits(rsa.modulus))),
                Ok(_) => Err("RSA public key DER has trailing bytes".to_string()),
                Err(e) => Err(format!("failed to decode RSA SPKI: {e}")),
            }
        }
        // id-ecPublicKey
        "1.2.840.10045.2.1" => {
            let curve_oid = spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|any| any.as_oid().ok())
                .map(|oid| oid.to_id_string())
                .ok_or_else(|| "EC public key SPKI is missing named curve OID".to_string())?;
            match curve_oid.as_str() {
                "1.2.840.10045.3.1.7" => Ok(CertKeyAlgorithm::P256),
                "1.3.132.0.34" => Ok(CertKeyAlgorithm::P384),
                "1.3.132.0.35" => Ok(CertKeyAlgorithm::P521),
                other => Ok(CertKeyAlgorithm::Other(format!("EC({other})"))),
            }
        }
        // id-Ed25519
        "1.3.101.112" => Ok(CertKeyAlgorithm::Ed25519),
        _ => Ok(CertKeyAlgorithm::Other(alg_oid)),
    }
}

/// Inspect a DER-encoded `SubjectPublicKeyInfo` SEQUENCE directly via
/// `x509-parser`, rejecting any trailing bytes.
pub fn inspect_spki_der(spki_der: &[u8]) -> Result<CertKeyAlgorithm, String> {
    match SubjectPublicKeyInfo::from_der(spki_der) {
        Ok(([], spki)) => classify_parsed_spki(&spki),
        Ok(_) => Err("SubjectPublicKeyInfo DER has trailing bytes".to_string()),
        Err(e) => Err(format!("failed to parse SubjectPublicKeyInfo DER: {e}")),
    }
}

/// Inspect the `SubjectPublicKeyInfo` of a DER-encoded X.509 certificate via
/// `x509-parser`, rejecting any trailing bytes. Matches `server_pair.rs` and
/// accepts X.509 v1 and critical `certificatePolicies` leaves.
pub fn inspect_der_certificate_spki(der: &[u8]) -> Result<CertKeyAlgorithm, String> {
    match x509_parser::parse_x509_certificate(der) {
        Ok(([], cert)) => classify_parsed_spki(cert.public_key()),
        Ok(_) => Err("X.509 certificate DER has trailing bytes".to_string()),
        Err(e) => Err(format!("failed to parse X.509 certificate: {e}")),
    }
}

/// Inspect every `CERTIFICATE` PEM block in `pem_str`. Fails if any block is
/// malformed, has trailing DER bytes, or no `CERTIFICATE` blocks are present.
pub fn inspect_pem_certificates(pem_str: &str) -> Result<Vec<CertKeyAlgorithm>, String> {
    let mut algs = Vec::new();
    for item in x509_parser::pem::Pem::iter_from_buffer(pem_str.as_bytes()) {
        let pem = item.map_err(|e| format!("malformed PEM block: {e}"))?;
        if pem.label == "CERTIFICATE" {
            algs.push(inspect_der_certificate_spki(&pem.contents)?);
        }
    }
    if algs.is_empty() {
        return Err("no CERTIFICATE PEM blocks found".to_string());
    }
    Ok(algs)
}

/// Return a human-readable violation label if canonical rule set `rs` blocks
/// key algorithm `alg`.
pub fn rule_set_blocks_key(rs: &TlsCryptoRuleSet, alg: &CertKeyAlgorithm) -> Option<String> {
    match alg {
        CertKeyAlgorithm::P256 => rs
            .blocked_key_algorithms
            .iter()
            .any(|a| a == "P-256")
            .then(|| "P-256".to_string()),
        CertKeyAlgorithm::P384 => rs
            .blocked_key_algorithms
            .iter()
            .any(|a| a == "P-384")
            .then(|| "P-384".to_string()),
        CertKeyAlgorithm::P521 => rs
            .blocked_key_algorithms
            .iter()
            .any(|a| a == "P-521")
            .then(|| "P-521".to_string()),
        CertKeyAlgorithm::Ed25519 => rs
            .blocked_key_algorithms
            .iter()
            .any(|a| a == "Ed25519")
            .then(|| "Ed25519".to_string()),
        CertKeyAlgorithm::Rsa(bits) => {
            if rs.blocked_key_algorithms.iter().any(|a| a == "RSA") {
                Some(format!("RSA-{bits}"))
            } else if rs.min_rsa_bits > 0 && *bits < rs.min_rsa_bits {
                Some(format!("RSA-{bits} (< minRsaBits {})", rs.min_rsa_bits))
            } else {
                None
            }
        }
        CertKeyAlgorithm::Other(_) => None,
    }
}

/// Check every certificate in `pem` (leaf + intermediates); returns the first
/// blocked key algorithm label if any cert violates `rs`, or an
/// `"uninspectable certificate: ..."` reason if a certificate block fails
/// strict SPKI parsing and no earlier/later block is explicitly blocked.
pub fn first_blocked_cert_in_pem(pem: &str, rs: &TlsCryptoRuleSet) -> Option<String> {
    let mut first_uninspectable: Option<String> = None;
    for item in x509_parser::pem::Pem::iter_from_buffer(pem.as_bytes()) {
        let Ok(block) = item else {
            return None;
        };
        if block.label != "CERTIFICATE" {
            continue;
        }
        match inspect_der_certificate_spki(&block.contents) {
            Ok(alg) => {
                if let Some(reason) = rule_set_blocks_key(rs, &alg) {
                    return Some(reason);
                }
            }
            Err(e) => {
                first_uninspectable
                    .get_or_insert_with(|| format!("uninspectable certificate: {e}"));
            }
        }
    }
    first_uninspectable
}

/// Summary of auditing a PEM-encoded CA bundle against a `TlsCryptoRuleSet`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaBundleAudit {
    pub total_certs: usize,
    pub compliant_certs: usize,
    pub blocked_algorithms: Vec<String>,
}

/// Audit every certificate in a PEM-encoded CA bundle against `rs`.
///
/// Uninspectable certificates (such as DER with trailing bytes) are counted in
/// `total_certs`, never counted as compliant, and recorded under
/// `"uninspectable"` in `blocked_algorithms` so the rest of the bundle is still
/// audited.
pub fn audit_ca_bundle_pem(pem: &str, rs: &TlsCryptoRuleSet) -> Result<CaBundleAudit, String> {
    let mut total_certs = 0usize;
    let mut compliant_certs = 0usize;
    let mut blocked_algorithms = Vec::new();
    for item in x509_parser::pem::Pem::iter_from_buffer(pem.as_bytes()) {
        let block = item.map_err(|e| format!("malformed PEM block: {e}"))?;
        if block.label != "CERTIFICATE" {
            continue;
        }
        total_certs += 1;
        match inspect_der_certificate_spki(&block.contents) {
            Ok(alg) => {
                if let Some(blocked) = rule_set_blocks_key(rs, &alg) {
                    if !blocked_algorithms.contains(&blocked) {
                        blocked_algorithms.push(blocked);
                    }
                } else {
                    compliant_certs += 1;
                }
            }
            Err(_) => {
                let label = "uninspectable".to_string();
                if !blocked_algorithms.contains(&label) {
                    blocked_algorithms.push(label);
                }
            }
        }
    }
    if total_certs == 0 {
        return Err("no CERTIFICATE PEM blocks found".to_string());
    }
    Ok(CaBundleAudit {
        total_certs,
        compliant_certs,
        blocked_algorithms,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn der_len(len: usize) -> Vec<u8> {
        if len < 0x80 {
            vec![len as u8]
        } else if len <= 0xff {
            vec![0x81, len as u8]
        } else {
            vec![0x82, (len >> 8) as u8, (len & 0xff) as u8]
        }
    }

    fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        out.extend_from_slice(&der_len(content.len()));
        out.extend_from_slice(content);
        out
    }

    fn der_seq(items: &[Vec<u8>]) -> Vec<u8> {
        let mut buf = Vec::new();
        for item in items {
            buf.extend_from_slice(item);
        }
        der_tlv(0x30, &buf)
    }

    fn der_set(items: &[Vec<u8>]) -> Vec<u8> {
        let mut buf = Vec::new();
        for item in items {
            buf.extend_from_slice(item);
        }
        der_tlv(0x31, &buf)
    }

    fn der_int_small(v: u8) -> Vec<u8> {
        der_tlv(0x02, &[v])
    }

    fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
        let mut content = Vec::with_capacity(bytes.len() + 1);
        content.push(0);
        content.extend_from_slice(bytes);
        der_tlv(0x03, &content)
    }

    fn spki_ec_curve(curve_oid_der: &[u8]) -> Vec<u8> {
        let alg = der_seq(&[
            der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]),
            der_tlv(0x06, curve_oid_der),
        ]);
        der_seq(&[alg, der_bit_string(&[0x04; 65])])
    }

    fn spki_rsa(bits: usize) -> Vec<u8> {
        let n_bytes = bits / 8;
        let mut modulus = Vec::with_capacity(n_bytes + 1);
        modulus.push(0x00);
        modulus.push(0x80);
        modulus.resize(n_bytes + 1, 0x11);
        let rsa_pub = der_seq(&[der_tlv(0x02, &modulus), der_tlv(0x02, &[0x01, 0x00, 0x01])]);
        let alg = der_seq(&[
            der_tlv(
                0x06,
                &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01],
            ),
            der_tlv(0x05, &[]),
        ]);
        der_seq(&[alg, der_bit_string(&rsa_pub)])
    }

    fn spki_ed25519() -> Vec<u8> {
        let alg = der_seq(&[der_tlv(0x06, &[0x2b, 0x65, 0x70])]);
        der_seq(&[alg, der_bit_string(&[0x01; 32])])
    }

    fn build_cert_der(spki_der: Vec<u8>, v1: bool, critical_cert_policies: bool) -> Vec<u8> {
        let cn = der_seq(&[der_tlv(0x06, &[0x55, 0x04, 0x03]), der_tlv(0x0c, b"test")]);
        let name = der_seq(&[der_set(&[cn])]);
        let sig_alg = der_seq(&[der_tlv(0x06, &[0x2b, 0x65, 0x70])]);
        let validity = der_seq(&[
            der_tlv(0x17, b"260101000000Z"),
            der_tlv(0x17, b"360101000000Z"),
        ]);
        let mut tbs_items = Vec::new();
        if !v1 {
            tbs_items.push(der_tlv(0xa0, &der_int_small(2)));
        }
        tbs_items.extend([
            der_int_small(1),
            sig_alg.clone(),
            name.clone(),
            validity,
            name,
            spki_der,
        ]);
        if critical_cert_policies {
            let any_policy = der_seq(&[der_seq(&[der_tlv(0x06, &[0x55, 0x1d, 0x20, 0x00])])]);
            let ext = der_seq(&[
                der_tlv(0x06, &[0x55, 0x1d, 0x20]), // certificatePolicies 2.5.29.32
                der_tlv(0x01, &[0xff]),             // critical = TRUE
                der_tlv(0x04, &any_policy),
            ]);
            tbs_items.push(der_tlv(0xa3, &der_seq(&[ext])));
        }
        let tbs = der_seq(&tbs_items);
        der_seq(&[tbs, sig_alg, der_bit_string(&[0xaa; 32])])
    }

    fn base64_encode(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        for chunk in input.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
            let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
            let triple = (b0 << 16) | (b1 << 8) | b2;
            out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
            out.push(if chunk.len() > 1 {
                TABLE[((triple >> 6) & 0x3f) as usize] as char
            } else {
                '='
            });
            out.push(if chunk.len() > 2 {
                TABLE[(triple & 0x3f) as usize] as char
            } else {
                '='
            });
        }
        out
    }

    fn pem_wrap(der: &[u8]) -> String {
        format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64_encode(der)
        )
    }

    #[test]
    fn inspects_all_spki_key_types_and_labels() {
        let p256 = spki_ec_curve(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]);
        let p384 = spki_ec_curve(&[0x2b, 0x81, 0x04, 0x00, 0x22]);
        let p521 = spki_ec_curve(&[0x2b, 0x81, 0x04, 0x00, 0x23]);
        let unknown_ec = spki_ec_curve(&[0x2b, 0x81, 0x04, 0x00, 0x0a]); // secp256k1
        let rsa2048 = spki_rsa(2048);
        let rsa3072 = spki_rsa(3072);
        let rsa4096 = spki_rsa(4096);
        let ed = spki_ed25519();
        let other = der_seq(&[
            der_seq(&[der_tlv(0x06, &[0x2b, 0x65, 0x71])]), // Ed448
            der_bit_string(&[0x01; 57]),
        ]);

        assert_eq!(inspect_spki_der(&p256).unwrap(), CertKeyAlgorithm::P256);
        assert_eq!(CertKeyAlgorithm::P256.canonical_label(), "P-256");
        assert_eq!(inspect_spki_der(&p384).unwrap(), CertKeyAlgorithm::P384);
        assert_eq!(CertKeyAlgorithm::P384.canonical_label(), "P-384");
        assert_eq!(inspect_spki_der(&p521).unwrap(), CertKeyAlgorithm::P521);
        assert_eq!(CertKeyAlgorithm::P521.canonical_label(), "P-521");
        assert_eq!(
            inspect_spki_der(&unknown_ec).unwrap(),
            CertKeyAlgorithm::Other("EC(1.3.132.0.10)".to_string())
        );
        assert_eq!(
            inspect_spki_der(&rsa2048).unwrap(),
            CertKeyAlgorithm::Rsa(2048)
        );
        assert_eq!(CertKeyAlgorithm::Rsa(2048).canonical_label(), "RSA-2048");
        assert_eq!(
            inspect_spki_der(&rsa3072).unwrap(),
            CertKeyAlgorithm::Rsa(3072)
        );
        assert_eq!(
            inspect_spki_der(&rsa4096).unwrap(),
            CertKeyAlgorithm::Rsa(4096)
        );
        assert_eq!(inspect_spki_der(&ed).unwrap(), CertKeyAlgorithm::Ed25519);
        assert_eq!(CertKeyAlgorithm::Ed25519.canonical_label(), "Ed25519");
        assert_eq!(
            inspect_spki_der(&other).unwrap(),
            CertKeyAlgorithm::Other("1.3.101.113".to_string())
        );
        assert_eq!(
            CertKeyAlgorithm::Other("1.3.101.113".to_string()).canonical_label(),
            "1.3.101.113"
        );

        let ec_missing_curve = der_seq(&[
            der_seq(&[der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01])]),
            der_bit_string(&[0x04; 65]),
        ]);
        assert!(
            inspect_spki_der(&ec_missing_curve)
                .unwrap_err()
                .contains("missing named curve OID")
        );
    }

    #[test]
    fn rejects_trailing_bytes_in_spki_and_certificate_der() {
        let mut spki = spki_ec_curve(&[0x2b, 0x81, 0x04, 0x00, 0x22]);
        spki.push(0x00);
        let err = inspect_spki_der(&spki).unwrap_err();
        assert!(err.contains("trailing bytes"), "{err}");

        let mut cert = build_cert_der(spki_ec_curve(&[0x2b, 0x81, 0x04, 0x00, 0x22]), false, false);
        cert.push(0x05);
        let err = inspect_der_certificate_spki(&cert).unwrap_err();
        assert!(err.contains("trailing bytes"), "{err}");
    }

    #[test]
    fn accepts_v1_and_critical_certificate_policies_leaves() {
        let p384 = spki_ec_curve(&[0x2b, 0x81, 0x04, 0x00, 0x22]);
        let v1_cert = build_cert_der(p384.clone(), true, false);
        assert_eq!(
            inspect_der_certificate_spki(&v1_cert).unwrap(),
            CertKeyAlgorithm::P384
        );

        let critical_policies_cert = build_cert_der(p384, false, true);
        assert_eq!(
            inspect_der_certificate_spki(&critical_policies_cert).unwrap(),
            CertKeyAlgorithm::P384
        );
    }

    #[test]
    fn rule_set_blocking_and_ca_audit_work_on_proto_rule_sets() {
        let p256_pem = pem_wrap(&build_cert_der(
            spki_ec_curve(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]),
            false,
            false,
        ));
        let p384_pem = pem_wrap(&build_cert_der(
            spki_ec_curve(&[0x2b, 0x81, 0x04, 0x00, 0x22]),
            false,
            false,
        ));
        let rsa2048_pem = pem_wrap(&build_cert_der(spki_rsa(2048), false, false));

        let rs = TlsCryptoRuleSet {
            blocked_key_algorithms: vec!["P-256".to_string()],
            min_rsa_bits: 3072,
            ..Default::default()
        };
        assert_eq!(
            rule_set_blocks_key(&rs, &CertKeyAlgorithm::P256).as_deref(),
            Some("P-256")
        );
        assert_eq!(rule_set_blocks_key(&rs, &CertKeyAlgorithm::P384), None);
        assert_eq!(
            rule_set_blocks_key(&rs, &CertKeyAlgorithm::Rsa(2048)).as_deref(),
            Some("RSA-2048 (< minRsaBits 3072)")
        );
        assert_eq!(rule_set_blocks_key(&rs, &CertKeyAlgorithm::Rsa(3072)), None);
        assert_eq!(
            rule_set_blocks_key(&rs, &CertKeyAlgorithm::Other("1.2.3".into())),
            None
        );

        let all_blocked = TlsCryptoRuleSet {
            blocked_key_algorithms: vec![
                "P-256".to_string(),
                "P-384".to_string(),
                "P-521".to_string(),
                "RSA".to_string(),
                "Ed25519".to_string(),
            ],
            ..Default::default()
        };
        assert_eq!(
            rule_set_blocks_key(&all_blocked, &CertKeyAlgorithm::P384).as_deref(),
            Some("P-384")
        );
        assert_eq!(
            rule_set_blocks_key(&all_blocked, &CertKeyAlgorithm::P521).as_deref(),
            Some("P-521")
        );
        assert_eq!(
            rule_set_blocks_key(&all_blocked, &CertKeyAlgorithm::Ed25519).as_deref(),
            Some("Ed25519")
        );
        assert_eq!(
            rule_set_blocks_key(&all_blocked, &CertKeyAlgorithm::Rsa(4096)).as_deref(),
            Some("RSA-4096")
        );

        let bundle = format!("{p384_pem}{p256_pem}{rsa2048_pem}{p256_pem}");
        assert_eq!(
            first_blocked_cert_in_pem(&bundle, &rs).as_deref(),
            Some("P-256")
        );
        let audit = audit_ca_bundle_pem(&bundle, &rs).unwrap();
        assert_eq!(audit.total_certs, 4);
        assert_eq!(audit.compliant_certs, 1);
        assert_eq!(
            audit.blocked_algorithms,
            vec!["P-256", "RSA-2048 (< minRsaBits 3072)"]
        );

        assert!(
            inspect_pem_certificates("not pem")
                .unwrap_err()
                .contains("no CERTIFICATE")
        );
        assert_eq!(first_blocked_cert_in_pem("not pem", &rs), None);

        // (a) P-256 cert with 1 trailing DER byte must NOT return None.
        let mut trailing_der = build_cert_der(
            spki_ec_curve(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]),
            false,
            false,
        );
        trailing_der.push(0x00);
        let trailing_pem = pem_wrap(&trailing_der);
        let reason = first_blocked_cert_in_pem(&trailing_pem, &rs)
            .expect("trailing-byte cert must not silently return None");
        assert!(reason.contains("uninspectable certificate"), "{reason}");

        // (b) CA bundle [trailing-byte cert, valid P-256 CA] keeps auditing both.
        let bundle_with_p256 = format!("{trailing_pem}{p256_pem}");
        let audit_b = audit_ca_bundle_pem(&bundle_with_p256, &rs).unwrap();
        assert_eq!(audit_b.total_certs, 2);
        assert_eq!(audit_b.compliant_certs, 0);
        assert_eq!(audit_b.blocked_algorithms, vec!["uninspectable", "P-256"]);

        // (c) CA bundle [trailing-byte cert, valid P-384 CA] counts P-384 compliant
        //     and flags the uninspectable entry without aborting.
        let bundle_with_p384 = format!("{trailing_pem}{p384_pem}");
        let audit_c = audit_ca_bundle_pem(&bundle_with_p384, &rs).unwrap();
        assert_eq!(audit_c.total_certs, 2);
        assert_eq!(audit_c.compliant_certs, 1);
        assert_eq!(audit_c.blocked_algorithms, vec!["uninspectable"]);
    }

    #[test]
    fn classifies_rsassa_pss_rsa_3072_certificate() {
        use std::process::Command;

        let dir =
            std::env::temp_dir().join(format!("minkgw-spki-rsassa-pss-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let key_path = dir.join("pss.key");
        let cert_path = dir.join("pss.crt");
        let status = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa-pss",
                "-pkeyopt",
                "rsa_keygen_bits:3072",
                "-keyout",
                key_path.to_str().unwrap(),
                "-out",
                cert_path.to_str().unwrap(),
                "-days",
                "1",
                "-nodes",
                "-subj",
                "/CN=pss-3072.example.com",
            ])
            .status()
            .expect("openssl is installed");
        assert!(status.success(), "openssl req rsa-pss failed");
        let cert_pem = std::fs::read_to_string(&cert_path).unwrap();
        let _ = std::fs::remove_dir_all(&dir);

        let algs = inspect_pem_certificates(&cert_pem).unwrap();
        assert_eq!(algs, vec![CertKeyAlgorithm::Rsa(3072)]);

        let allow_3072 = TlsCryptoRuleSet {
            min_rsa_bits: 3072,
            ..Default::default()
        };
        let require_4096 = TlsCryptoRuleSet {
            min_rsa_bits: 4096,
            ..Default::default()
        };
        let block_rsa = TlsCryptoRuleSet {
            blocked_key_algorithms: vec!["RSA".to_string()],
            ..Default::default()
        };
        assert_eq!(first_blocked_cert_in_pem(&cert_pem, &allow_3072), None);
        assert_eq!(
            first_blocked_cert_in_pem(&cert_pem, &require_4096).as_deref(),
            Some("RSA-3072 (< minRsaBits 4096)")
        );
        assert_eq!(
            first_blocked_cert_in_pem(&cert_pem, &block_rsa).as_deref(),
            Some("RSA-3072")
        );
    }
}
