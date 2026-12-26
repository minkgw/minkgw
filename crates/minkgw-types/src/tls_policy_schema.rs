use std::fmt;

use crate::TlsCryptoRuleSet;

/// Sentinel digest when a GatewayClass applies no `enforce` rule set.
pub const DIGEST_DEFAULT: &str = "default";
/// Sentinel digest when a GatewayClass applies no `audit` rule set.
pub const DIGEST_NONE: &str = "none";

pub const TLS1_2: &str = "TLS1_2";
pub const TLS1_3: &str = "TLS1_3";

pub const DEFAULT_KX_GROUPS: &[&str] = &["X25519", "secp256r1", "secp384r1", "X25519MLKEM768"];

pub const ALL_SIGNATURE_ALGORITHMS: &[&str] = &[
    "ecdsa_secp256r1_sha256",
    "ecdsa_secp384r1_sha384",
    "ecdsa_secp521r1_sha512",
    "rsa_pkcs1_sha256",
    "rsa_pkcs1_sha384",
    "rsa_pkcs1_sha512",
    "rsa_pss_rsae_sha256",
    "rsa_pss_rsae_sha384",
    "rsa_pss_rsae_sha512",
    "ed25519",
];

pub const ALL_CIPHER_SUITES: &[&str] = &[
    "TLS13_AES_256_GCM_SHA384",
    "TLS13_AES_128_GCM_SHA256",
    "TLS13_CHACHA20_POLY1305_SHA256",
    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleSetValidationError {
    ParseError(String),
    EmptyAlgorithms(String),
}

impl fmt::Display for RuleSetValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ParseError(msg) | Self::EmptyAlgorithms(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for RuleSetValidationError {}

pub fn canonicalize_min_tls_version(raw: &str) -> Result<&'static str, String> {
    match raw.to_ascii_uppercase().as_str() {
        "" | "1.2" | "TLS1_2" => Ok(TLS1_2),
        "1.3" | "TLS1_3" => Ok(TLS1_3),
        _ => Err(format!(
            "unrecognized minTlsVersion '{raw}' (expected \"1.2\", \"1.3\", \"TLS1_2\", or \"TLS1_3\")"
        )),
    }
}

pub fn canonicalize_key_algorithm(raw: &str) -> Result<&'static str, String> {
    match raw.to_ascii_lowercase().as_str() {
        "p-256" | "secp256r1" | "prime256v1" => Ok("P-256"),
        "p-384" | "secp384r1" => Ok("P-384"),
        "p-521" | "secp521r1" => Ok("P-521"),
        "x25519" => Ok("X25519"),
        "mlkem768" | "x25519mlkem768" => Ok("MLKEM768"),
        "rsa" => Ok("RSA"),
        "ed25519" => Ok("Ed25519"),
        _ => Err(format!("unrecognized blockedKeyAlgorithms entry '{raw}'")),
    }
}

pub fn canonicalize_kx_group(raw: &str) -> Result<&'static str, String> {
    match raw.to_ascii_lowercase().as_str() {
        "x25519" => Ok("X25519"),
        "secp256r1" => Ok("secp256r1"),
        "secp384r1" => Ok("secp384r1"),
        "x25519mlkem768" => Ok("X25519MLKEM768"),
        _ => Err(format!("unrecognized kxGroups entry '{raw}'")),
    }
}

pub fn canonicalize_signature_algorithm(raw: &str) -> Result<&'static str, String> {
    match raw.to_ascii_lowercase().as_str() {
        "ecdsa_secp256r1_sha256" => Ok("ecdsa_secp256r1_sha256"),
        "ecdsa_secp384r1_sha384" => Ok("ecdsa_secp384r1_sha384"),
        "ecdsa_secp521r1_sha512" => Ok("ecdsa_secp521r1_sha512"),
        "rsa_pkcs1_sha256" => Ok("rsa_pkcs1_sha256"),
        "rsa_pkcs1_sha384" => Ok("rsa_pkcs1_sha384"),
        "rsa_pkcs1_sha512" => Ok("rsa_pkcs1_sha512"),
        "rsa_pss_rsae_sha256" => Ok("rsa_pss_rsae_sha256"),
        "rsa_pss_rsae_sha384" => Ok("rsa_pss_rsae_sha384"),
        "rsa_pss_rsae_sha512" => Ok("rsa_pss_rsae_sha512"),
        "ed25519" => Ok("ed25519"),
        _ => Err(format!("unrecognized signatureAlgorithms entry '{raw}'")),
    }
}

pub fn canonicalize_cipher_suite(raw: &str) -> Result<&'static str, String> {
    match raw.to_ascii_uppercase().as_str() {
        "TLS13_AES_256_GCM_SHA384" => Ok("TLS13_AES_256_GCM_SHA384"),
        "TLS13_AES_128_GCM_SHA256" => Ok("TLS13_AES_128_GCM_SHA256"),
        "TLS13_CHACHA20_POLY1305_SHA256" => Ok("TLS13_CHACHA20_POLY1305_SHA256"),
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384" => Ok("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"),
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256" => Ok("TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"),
        "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256" => {
            Ok("TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256")
        }
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384" => Ok("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"),
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" => Ok("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"),
        "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256" => {
            Ok("TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256")
        }
        _ => Err(format!("unrecognized cipherSuites entry '{raw}'")),
    }
}

pub fn is_tls13_cipher_suite(suite: &str) -> bool {
    suite.starts_with("TLS13_")
}

pub fn kx_group_is_blocked(group: &str, blocked_key_algorithms: &[String]) -> bool {
    blocked_key_algorithms.iter().any(|alg| match alg.as_str() {
        "P-256" => group == "secp256r1",
        "P-384" => group == "secp384r1",
        "X25519" => group == "X25519" || group == "X25519MLKEM768",
        "MLKEM768" => group == "X25519MLKEM768",
        _ => false,
    })
}

pub fn sig_alg_is_blocked(alg: &str, blocked_key_algorithms: &[String]) -> bool {
    blocked_key_algorithms
        .iter()
        .any(|blocked| match blocked.as_str() {
            "P-256" => alg == "ecdsa_secp256r1_sha256",
            "P-384" => alg == "ecdsa_secp384r1_sha384",
            "P-521" => alg == "ecdsa_secp521r1_sha512",
            "RSA" => alg.starts_with("rsa_"),
            "Ed25519" => alg == "ed25519",
            _ => false,
        })
}

fn is_tls13_usable_sig_alg(alg: &str) -> bool {
    !alg.starts_with("rsa_pkcs1_")
}

pub fn effective_kx_groups(rs: &TlsCryptoRuleSet) -> Vec<String> {
    let base: Vec<String> = if rs.kx_groups.is_empty() {
        DEFAULT_KX_GROUPS.iter().map(|s| (*s).to_string()).collect()
    } else {
        rs.kx_groups.clone()
    };
    base.into_iter()
        .filter(|g| !kx_group_is_blocked(g, &rs.blocked_key_algorithms))
        .collect()
}

pub fn effective_signature_algorithms(rs: &TlsCryptoRuleSet) -> Vec<String> {
    let base: Vec<String> = if rs.signature_algorithms.is_empty() {
        ALL_SIGNATURE_ALGORITHMS
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    } else {
        rs.signature_algorithms.clone()
    };
    base.into_iter()
        .filter(|a| !sig_alg_is_blocked(a, &rs.blocked_key_algorithms))
        .collect()
}

pub fn effective_cipher_suites(rs: &TlsCryptoRuleSet) -> Vec<String> {
    let min_tls = rs.min_tls_version.as_str();
    let rsa_blocked = rs.blocked_key_algorithms.iter().any(|a| a == "RSA");
    let all_ecdsa_blocked = ["P-256", "P-384", "P-521"]
        .iter()
        .all(|c| rs.blocked_key_algorithms.iter().any(|a| a == c));

    let base: Vec<String> = if rs.cipher_suites.is_empty() {
        ALL_CIPHER_SUITES.iter().map(|s| (*s).to_string()).collect()
    } else {
        rs.cipher_suites.clone()
    };

    base.into_iter()
        .filter(|suite| {
            if min_tls == TLS1_3 && !is_tls13_cipher_suite(suite) {
                return false;
            }
            if !is_tls13_cipher_suite(suite) {
                if rsa_blocked && suite.starts_with("TLS_ECDHE_RSA_") {
                    return false;
                }
                if all_ecdsa_blocked && suite.starts_with("TLS_ECDHE_ECDSA_") {
                    return false;
                }
            }
            true
        })
        .collect()
}

/// Canonicalize and validate a `TlsCryptoRuleSet` shared across controller and dataplane.
pub fn validate_and_canonicalize_rule_set(
    rs: &TlsCryptoRuleSet,
) -> Result<TlsCryptoRuleSet, RuleSetValidationError> {
    validate_and_canonicalize_rule_set_impl(rs, true)
}

/// Canonicalize and validate a `TlsCryptoRuleSet` using `v0.8.0` rules, skipping
/// only the cross-version `(version, kxGroups, cipherSuites, signatureAlgorithms)`
/// compatibility check. Used exclusively for upgrading previously accepted
/// `audit`-only LKG records and preserving `UnsupportedAuditOnly` skew behavior.
pub fn validate_and_canonicalize_legacy_audit_rule_set(
    rs: &TlsCryptoRuleSet,
) -> Result<TlsCryptoRuleSet, RuleSetValidationError> {
    validate_and_canonicalize_rule_set_impl(rs, false)
}

fn validate_and_canonicalize_rule_set_impl(
    rs: &TlsCryptoRuleSet,
    require_cross_version_compat: bool,
) -> Result<TlsCryptoRuleSet, RuleSetValidationError> {
    let min_tls_version = canonicalize_min_tls_version(&rs.min_tls_version)
        .map_err(RuleSetValidationError::ParseError)?
        .to_string();

    if rs.min_rsa_bits != 0 && rs.min_rsa_bits < 2048 {
        return Err(RuleSetValidationError::ParseError(format!(
            "minRsaBits must be 0 (unset) or >= 2048 (got {})",
            rs.min_rsa_bits
        )));
    }

    let mut blocked_key_algorithms: Vec<String> =
        Vec::with_capacity(rs.blocked_key_algorithms.len());
    for raw in &rs.blocked_key_algorithms {
        let canon = canonicalize_key_algorithm(raw).map_err(RuleSetValidationError::ParseError)?;
        blocked_key_algorithms.push(canon.to_string());
    }
    blocked_key_algorithms.sort();
    blocked_key_algorithms.dedup();

    // `kxGroups` preserves exact user preference order while deduping later duplicates.
    let mut kx_groups: Vec<String> = Vec::with_capacity(rs.kx_groups.len());
    for raw in &rs.kx_groups {
        let canon = canonicalize_kx_group(raw)
            .map_err(RuleSetValidationError::ParseError)?
            .to_string();
        if !kx_groups.contains(&canon) {
            kx_groups.push(canon);
        }
    }

    let mut signature_algorithms: Vec<String> = Vec::with_capacity(rs.signature_algorithms.len());
    for raw in &rs.signature_algorithms {
        let canon =
            canonicalize_signature_algorithm(raw).map_err(RuleSetValidationError::ParseError)?;
        signature_algorithms.push(canon.to_string());
    }
    signature_algorithms.sort();
    signature_algorithms.dedup();

    let mut cipher_suites: Vec<String> = Vec::with_capacity(rs.cipher_suites.len());
    for raw in &rs.cipher_suites {
        let canon = canonicalize_cipher_suite(raw).map_err(RuleSetValidationError::ParseError)?;
        cipher_suites.push(canon.to_string());
    }
    cipher_suites.sort();
    cipher_suites.dedup();

    let canonical = TlsCryptoRuleSet {
        min_tls_version,
        blocked_key_algorithms,
        min_rsa_bits: rs.min_rsa_bits,
        kx_groups,
        signature_algorithms,
        cipher_suites,
        exempt_frontend: rs.exempt_frontend,
        exempt_backend: rs.exempt_backend,
    };

    let kx_groups = effective_kx_groups(&canonical);
    if kx_groups.is_empty() {
        return Err(RuleSetValidationError::EmptyAlgorithms(
            "no valid key exchange groups remain after intersecting kxGroups with blockedKeyAlgorithms"
                .to_string(),
        ));
    }

    let sigs = effective_signature_algorithms(&canonical);
    let suites = effective_cipher_suites(&canonical);
    if !require_cross_version_compat {
        let sig_ok = if canonical.min_tls_version == TLS1_3 {
            sigs.iter().any(|s| is_tls13_usable_sig_alg(s))
        } else {
            !sigs.is_empty()
        };
        if !sig_ok {
            return Err(RuleSetValidationError::EmptyAlgorithms(
                "no valid signature algorithms remain for configured minTlsVersion and blockedKeyAlgorithms"
                    .to_string(),
            ));
        }
        if suites.is_empty() {
            return Err(RuleSetValidationError::EmptyAlgorithms(
                "no valid cipher suites remain for configured minTlsVersion, blockedKeyAlgorithms, and cipherSuites"
                    .to_string(),
            ));
        }
        return Ok(canonical);
    }

    if suites.is_empty() {
        return Err(RuleSetValidationError::EmptyAlgorithms(
            "no valid cipher suites remain for configured minTlsVersion, blockedKeyAlgorithms, and cipherSuites"
                .to_string(),
        ));
    }

    let has_tls12_kx = kx_groups.iter().any(|g| g != "X25519MLKEM768");
    let has_tls13_kx = !kx_groups.is_empty();

    let tls13_ok = has_tls13_kx
        && suites.iter().any(|s| is_tls13_cipher_suite(s))
        && sigs.iter().any(|s| is_tls13_usable_sig_alg(s));
    let tls12_rsa_ok = has_tls12_kx
        && suites.iter().any(|s| s.starts_with("TLS_ECDHE_RSA_"))
        && sigs.iter().any(|s| s.starts_with("rsa_"));
    let tls12_ecdsa_ok = has_tls12_kx
        && suites.iter().any(|s| s.starts_with("TLS_ECDHE_ECDSA_"))
        && sigs
            .iter()
            .any(|s| s.starts_with("ecdsa_") || s == "ed25519");

    let compat_ok = if canonical.min_tls_version == TLS1_3 {
        tls13_ok
    } else {
        tls13_ok || tls12_rsa_ok || tls12_ecdsa_ok
    };
    if !compat_ok {
        return Err(RuleSetValidationError::EmptyAlgorithms(
            "no compatible (TLS version, kxGroups, cipherSuites, signatureAlgorithms) combination remains for configured policy"
                .to_string(),
        ));
    }

    Ok(canonical)
}

fn intersect_allowlist(
    field: &str,
    enforce: &[String],
    audit: &[String],
) -> Result<Vec<String>, RuleSetValidationError> {
    match (enforce.is_empty(), audit.is_empty()) {
        (true, true) => Ok(Vec::new()),
        (false, true) => Ok(enforce.to_vec()),
        (true, false) => Ok(audit.to_vec()),
        (false, false) => {
            let intersection: Vec<String> = enforce
                .iter()
                .filter(|item| audit.contains(item))
                .cloned()
                .collect();
            if intersection.is_empty() {
                return Err(RuleSetValidationError::EmptyAlgorithms(format!(
                    "enforce and audit {field} allowlists have no common entries"
                )));
            }
            Ok(intersection)
        }
    }
}

/// Compute the effective `enforce ∩ audit` rule set and validate that the
/// intersection remains satisfiable.
///
/// Rejects disjoint non-empty `kxGroups`, `signatureAlgorithms`, or
/// `cipherSuites` allowlists instead of returning an empty `Vec` (which would
/// silently widen to unrestricted defaults).
pub fn intersect_rule_sets(
    enforce: &TlsCryptoRuleSet,
    audit: &TlsCryptoRuleSet,
) -> Result<TlsCryptoRuleSet, RuleSetValidationError> {
    let enforce = validate_and_canonicalize_rule_set(enforce)?;
    let audit = validate_and_canonicalize_rule_set(audit)?;

    let min_tls_version = if enforce.min_tls_version == TLS1_3 || audit.min_tls_version == TLS1_3 {
        TLS1_3.to_string()
    } else {
        TLS1_2.to_string()
    };

    let mut blocked_key_algorithms = enforce.blocked_key_algorithms.clone();
    blocked_key_algorithms.extend(audit.blocked_key_algorithms.iter().cloned());
    blocked_key_algorithms.sort();
    blocked_key_algorithms.dedup();

    let min_rsa_bits = enforce.min_rsa_bits.max(audit.min_rsa_bits);
    let kx_groups = intersect_allowlist("kxGroups", &enforce.kx_groups, &audit.kx_groups)?;
    let signature_algorithms = intersect_allowlist(
        "signatureAlgorithms",
        &enforce.signature_algorithms,
        &audit.signature_algorithms,
    )?;
    let cipher_suites =
        intersect_allowlist("cipherSuites", &enforce.cipher_suites, &audit.cipher_suites)?;

    validate_and_canonicalize_rule_set(&TlsCryptoRuleSet {
        min_tls_version,
        blocked_key_algorithms,
        min_rsa_bits,
        kx_groups,
        signature_algorithms,
        cipher_suites,
        exempt_frontend: audit.exempt_frontend,
        exempt_backend: audit.exempt_backend,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalizes_versions_algorithms_and_preserves_kx_order() {
        let input = TlsCryptoRuleSet {
            min_tls_version: "1.3".to_string(),
            blocked_key_algorithms: vec![
                "prime256v1".to_string(),
                "p-256".to_string(),
                "rsa".to_string(),
            ],
            min_rsa_bits: 3072,
            kx_groups: vec![
                "x25519mlkem768".to_string(),
                "X25519".to_string(),
                "secp384r1".to_string(),
                "x25519".to_string(),
            ],
            signature_algorithms: vec![
                "ED25519".to_string(),
                "ecdsa_secp384r1_sha384".to_string(),
                "ed25519".to_string(),
            ],
            cipher_suites: vec![
                "tls13_chacha20_poly1305_sha256".to_string(),
                "TLS13_AES_256_GCM_SHA384".to_string(),
            ],
            exempt_frontend: false,
            exempt_backend: true,
        };
        let out = validate_and_canonicalize_rule_set(&input).expect("valid rule set");
        assert_eq!(out.min_tls_version, "TLS1_3");
        assert_eq!(out.blocked_key_algorithms, vec!["P-256", "RSA"]);
        assert_eq!(out.min_rsa_bits, 3072);
        assert_eq!(out.kx_groups, vec!["X25519MLKEM768", "X25519", "secp384r1"]);
        assert_eq!(
            out.signature_algorithms,
            vec!["ecdsa_secp384r1_sha384", "ed25519"]
        );
        assert_eq!(
            out.cipher_suites,
            vec!["TLS13_AES_256_GCM_SHA384", "TLS13_CHACHA20_POLY1305_SHA256"]
        );
        assert!(out.exempt_backend);
    }

    #[test]
    fn blocking_x25519_removes_hybrid_x25519mlkem768_too() {
        let rs = TlsCryptoRuleSet {
            kx_groups: vec!["X25519MLKEM768".into(), "X25519".into()],
            blocked_key_algorithms: vec!["X25519".into()],
            ..Default::default()
        };
        let err = validate_and_canonicalize_rule_set(&rs).unwrap_err();
        assert!(matches!(err, RuleSetValidationError::EmptyAlgorithms(_)));

        let mlkem_blocked = TlsCryptoRuleSet {
            kx_groups: vec!["X25519MLKEM768".into(), "X25519".into()],
            blocked_key_algorithms: vec!["MLKEM768".into()],
            ..Default::default()
        };
        let valid = validate_and_canonicalize_rule_set(&mlkem_blocked).unwrap();
        assert_eq!(effective_kx_groups(&valid), vec!["X25519"]);
    }

    #[test]
    fn rejects_invalid_min_rsa_bits_and_unknown_entries() {
        let bad_rsa = TlsCryptoRuleSet {
            min_rsa_bits: 1024,
            ..Default::default()
        };
        assert!(matches!(
            validate_and_canonicalize_rule_set(&bad_rsa),
            Err(RuleSetValidationError::ParseError(_))
        ));

        let bad_ver = TlsCryptoRuleSet {
            min_tls_version: "1.1".into(),
            ..Default::default()
        };
        assert!(matches!(
            validate_and_canonicalize_rule_set(&bad_ver),
            Err(RuleSetValidationError::ParseError(_))
        ));

        let bad_alg = TlsCryptoRuleSet {
            blocked_key_algorithms: vec!["3DES".into()],
            ..Default::default()
        };
        assert!(matches!(
            validate_and_canonicalize_rule_set(&bad_alg),
            Err(RuleSetValidationError::ParseError(_))
        ));
    }

    #[test]
    fn rejects_tls13_with_tls12_only_ciphers_or_pkcs1_only_sigs() {
        let bad_ciphers = TlsCryptoRuleSet {
            min_tls_version: "1.3".into(),
            cipher_suites: vec!["TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384".into()],
            ..Default::default()
        };
        assert!(matches!(
            validate_and_canonicalize_rule_set(&bad_ciphers),
            Err(RuleSetValidationError::EmptyAlgorithms(_))
        ));

        let bad_sigs = TlsCryptoRuleSet {
            min_tls_version: "1.3".into(),
            signature_algorithms: vec!["rsa_pkcs1_sha256".into()],
            ..Default::default()
        };
        assert!(matches!(
            validate_and_canonicalize_rule_set(&bad_sigs),
            Err(RuleSetValidationError::EmptyAlgorithms(_))
        ));
    }

    #[test]
    fn intersect_rule_sets_rejects_disjoint_allowlists_and_unsatisfiable_combos() {
        let disjoint_kx = intersect_rule_sets(
            &TlsCryptoRuleSet {
                kx_groups: vec!["X25519".into()],
                ..Default::default()
            },
            &TlsCryptoRuleSet {
                kx_groups: vec!["secp384r1".into()],
                ..Default::default()
            },
        );
        assert!(matches!(
            disjoint_kx,
            Err(RuleSetValidationError::EmptyAlgorithms(_))
        ));

        let disjoint_sigs = intersect_rule_sets(
            &TlsCryptoRuleSet {
                signature_algorithms: vec!["ed25519".into()],
                ..Default::default()
            },
            &TlsCryptoRuleSet {
                signature_algorithms: vec!["ecdsa_secp384r1_sha384".into()],
                ..Default::default()
            },
        );
        assert!(matches!(
            disjoint_sigs,
            Err(RuleSetValidationError::EmptyAlgorithms(_))
        ));

        let disjoint_ciphers = intersect_rule_sets(
            &TlsCryptoRuleSet {
                cipher_suites: vec!["TLS13_AES_256_GCM_SHA384".into()],
                ..Default::default()
            },
            &TlsCryptoRuleSet {
                cipher_suites: vec!["TLS13_CHACHA20_POLY1305_SHA256".into()],
                ..Default::default()
            },
        );
        assert!(matches!(
            disjoint_ciphers,
            Err(RuleSetValidationError::EmptyAlgorithms(_))
        ));

        let tls13_vs_tls12_cipher = intersect_rule_sets(
            &TlsCryptoRuleSet {
                min_tls_version: "1.3".into(),
                ..Default::default()
            },
            &TlsCryptoRuleSet {
                min_tls_version: "1.2".into(),
                cipher_suites: vec!["TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384".into()],
                ..Default::default()
            },
        );
        assert!(matches!(
            tls13_vs_tls12_cipher,
            Err(RuleSetValidationError::EmptyAlgorithms(_))
        ));

        let kx_blocked = intersect_rule_sets(
            &TlsCryptoRuleSet {
                kx_groups: vec!["X25519".into()],
                ..Default::default()
            },
            &TlsCryptoRuleSet {
                blocked_key_algorithms: vec!["X25519".into()],
                ..Default::default()
            },
        );
        assert!(matches!(
            kx_blocked,
            Err(RuleSetValidationError::EmptyAlgorithms(_))
        ));

        let ok = intersect_rule_sets(
            &TlsCryptoRuleSet {
                kx_groups: vec!["secp384r1".into(), "X25519MLKEM768".into(), "X25519".into()],
                ..Default::default()
            },
            &TlsCryptoRuleSet {
                kx_groups: vec!["X25519".into(), "secp384r1".into()],
                ..Default::default()
            },
        )
        .expect("overlapping kxGroups should succeed");
        assert_eq!(ok.kx_groups, vec!["secp384r1", "X25519"]);

        // Single rule set with minTlsVersion 1.2, TLS 1.3-only cipher, and PKCS#1-only sig fails.
        let single_incompatible = validate_and_canonicalize_rule_set(&TlsCryptoRuleSet {
            min_tls_version: "1.2".into(),
            cipher_suites: vec!["TLS13_AES_256_GCM_SHA384".into()],
            signature_algorithms: vec!["rsa_pkcs1_sha256".into()],
            ..Default::default()
        });
        assert!(matches!(
            single_incompatible,
            Err(RuleSetValidationError::EmptyAlgorithms(_))
        ));

        // Intersection producing the same combination also fails.
        let intersected_incompatible = intersect_rule_sets(
            &TlsCryptoRuleSet {
                min_tls_version: "1.2".into(),
                cipher_suites: vec!["TLS13_AES_256_GCM_SHA384".into()],
                ..Default::default()
            },
            &TlsCryptoRuleSet {
                min_tls_version: "1.2".into(),
                signature_algorithms: vec!["rsa_pkcs1_sha256".into()],
                ..Default::default()
            },
        );
        assert!(matches!(
            intersected_incompatible,
            Err(RuleSetValidationError::EmptyAlgorithms(_))
        ));

        // Replacing rsa_pkcs1_sha256 with rsa_pss_rsae_sha256 works under TLS 1.3.
        assert!(
            intersect_rule_sets(
                &TlsCryptoRuleSet {
                    min_tls_version: "1.2".into(),
                    cipher_suites: vec!["TLS13_AES_256_GCM_SHA384".into()],
                    ..Default::default()
                },
                &TlsCryptoRuleSet {
                    min_tls_version: "1.2".into(),
                    signature_algorithms: vec!["rsa_pss_rsae_sha256".into()],
                    ..Default::default()
                },
            )
            .is_ok()
        );

        // TLS 1.2 RSA-only cipher suite with ECDSA-only signature scheme fails.
        let tls12_key_mismatch = validate_and_canonicalize_rule_set(&TlsCryptoRuleSet {
            min_tls_version: "1.2".into(),
            cipher_suites: vec!["TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384".into()],
            signature_algorithms: vec!["ecdsa_secp384r1_sha384".into()],
            ..Default::default()
        });
        assert!(matches!(
            tls12_key_mismatch,
            Err(RuleSetValidationError::EmptyAlgorithms(_))
        ));

        // Hybrid-only X25519MLKEM768 with TLS 1.2-only cipher suites cannot negotiate.
        for suite in [
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        ] {
            let hybrid_only = validate_and_canonicalize_rule_set(&TlsCryptoRuleSet {
                kx_groups: vec!["X25519MLKEM768".into()],
                cipher_suites: vec![suite.into()],
                ..Default::default()
            });
            assert!(
                matches!(hybrid_only, Err(RuleSetValidationError::EmptyAlgorithms(_))),
                "expected EmptyAlgorithms for hybrid-only with {suite}"
            );

            let with_x25519 = validate_and_canonicalize_rule_set(&TlsCryptoRuleSet {
                kx_groups: vec!["X25519MLKEM768".into(), "X25519".into()],
                cipher_suites: vec![suite.into()],
                ..Default::default()
            });
            assert!(
                with_x25519.is_ok(),
                "adding standalone X25519 should allow {suite}"
            );
        }

        // Intersection of hybrid-only enforce with TLS 1.2-only audit is rejected.
        let hybrid_x_tls12 = intersect_rule_sets(
            &TlsCryptoRuleSet {
                kx_groups: vec!["X25519MLKEM768".into()],
                ..Default::default()
            },
            &TlsCryptoRuleSet {
                cipher_suites: vec!["TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384".into()],
                ..Default::default()
            },
        );
        assert!(matches!(
            hybrid_x_tls12,
            Err(RuleSetValidationError::EmptyAlgorithms(_))
        ));
    }
}
