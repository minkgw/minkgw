//! MIP-0002 Phase 2 cryptographic policy compilation, `PolicySigningKey`, and
//! composed TLS certificate verifiers.
//!
//! Policy is enforced across four boundaries:
//! 1. Key exchange groups (exact user preference order, minus blocked algs),
//!    cipher suites, and protocol versions on a dynamically constructed
//!    `Arc<rustls::crypto::CryptoProvider>`.
//! 2. Local signing (`PolicySigningKey`) for both frontend server certs and
//!    backend Gateway client identities (with optional `client_identity_withheld`
//!    flag so backend dials can fail closed instead of sending an empty cert).
//! 3. Peer handshake signature verification (`supported_verify_schemes`,
//!    `verify_tls12_signature`, `verify_tls13_signature`) using
//!    `public_key_alg_id()`-filtered `WebPkiSupportedAlgorithms` — closing the
//!    TLS 1.2 ECDSA curve-binding gap where `ECDSA_NISTP384_SHA384` could
//!    otherwise verify a P-256 key.
//! 4. Peer certificate chain verification (`PolicyClientCertVerifier` and
//!    `PolicyServerCertVerifier`) composing over stock `rustls` verifiers (or
//!    [`NoChainCheckVerifier`] for `verify_cert == false` backends) using
//!    `webpki::EndEntityCert::verify_for_usage` with policy-filtered
//!    `SignatureVerificationAlgorithm`s, compliant trust anchors, and
//!    `VerifiedPath` SPKI inspection.

use std::cell::RefCell;
use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex};

use minkgw_types::spki::{
    CertKeyAlgorithm, inspect_der_certificate_spki, inspect_spki_der, rule_set_blocks_key,
};
use minkgw_types::tls_policy_schema::{
    DIGEST_DEFAULT, DIGEST_NONE, TLS1_3, effective_cipher_suites, effective_kx_groups,
    effective_signature_algorithms, validate_and_canonicalize_rule_set,
};
use minkgw_types::{GatewayTlsCryptoPolicy, TlsCryptoRuleSet};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::alg_id;
use rustls::pki_types::{
    AlgorithmIdentifier, CertificateDer, ServerName, SubjectPublicKeyInfoDer, TrustAnchor, UnixTime,
};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::sign::{Signer, SigningKey};
use rustls::{
    DigitallySignedStruct, DistinguishedName, Error as TlsError, RootCertStore, SignatureAlgorithm,
    SignatureScheme, SupportedProtocolVersion,
};

use crate::tls_compliance::{
    ComplianceAction, ComplianceEvent, FailureReason, TlsComplianceRecorder, TlsDirection,
    ViolationReason, algorithm_label, extract_cert_log_metadata, signature_scheme_label,
};

// ---------------------------------------------------------------------------
// Pre-classified own certificates
// ---------------------------------------------------------------------------

/// Pre-classified public key algorithms for a certificate chain (leaf + intermediates).
///
/// Own server and backend-client certificates are classified once at load time
/// via `minkgw_types::spki` (`x509-parser`), never via `webpki`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertKeyInfo {
    pub leaf: CertKeyAlgorithm,
    pub intermediates: Vec<CertKeyAlgorithm>,
}

impl CertKeyInfo {
    /// Classify every certificate in a DER-encoded chain (`[leaf, intermediates...]`).
    pub fn from_chain_der(chain: &[CertificateDer<'_>]) -> Result<Self, String> {
        let mut iter = chain.iter();
        let leaf_der = iter
            .next()
            .ok_or_else(|| "certificate chain is empty".to_string())?;
        let leaf = inspect_der_certificate_spki(leaf_der.as_ref())
            .map_err(|e| format!("failed to classify leaf certificate SPKI: {e}"))?;
        let mut intermediates = Vec::with_capacity(iter.len());
        for (idx, inter) in iter.enumerate() {
            let alg = inspect_der_certificate_spki(inter.as_ref())
                .map_err(|e| format!("failed to classify intermediate {} SPKI: {e}", idx + 1))?;
            intermediates.push(alg);
        }
        Ok(Self {
            leaf,
            intermediates,
        })
    }

    /// Map the leaf certificate's key algorithm to `rustls::SignatureAlgorithm`
    /// for key-aware `ClientHello` signature-scheme auditing.
    pub fn leaf_signature_algorithm(&self) -> Option<rustls::SignatureAlgorithm> {
        cert_key_to_sig_alg(&self.leaf)
    }

    /// Return the first violation label if any certificate in the chain violates `rs`.
    pub fn first_blocked_by(&self, rs: &CompiledRuleSet) -> Option<String> {
        rs.blocks_key(&self.leaf)
            .or_else(|| self.intermediates.iter().find_map(|a| rs.blocks_key(a)))
    }

    /// Return the first blocked key algorithm in the chain (leaf, then intermediates).
    pub fn first_blocked_alg(&self, rs: &CompiledRuleSet) -> Option<CertKeyAlgorithm> {
        if rs.blocks_key(&self.leaf).is_some() {
            return Some(self.leaf.clone());
        }
        self.intermediates
            .iter()
            .find(|a| rs.blocks_key(a).is_some())
            .cloned()
    }
}

/// Map a [`CertKeyAlgorithm`] to its `rustls::SignatureAlgorithm`.
pub fn cert_key_to_sig_alg(alg: &CertKeyAlgorithm) -> Option<rustls::SignatureAlgorithm> {
    match alg {
        CertKeyAlgorithm::Rsa(_) => Some(rustls::SignatureAlgorithm::RSA),
        CertKeyAlgorithm::P256 | CertKeyAlgorithm::P384 | CertKeyAlgorithm::P521 => {
            Some(rustls::SignatureAlgorithm::ECDSA)
        }
        CertKeyAlgorithm::Ed25519 => Some(rustls::SignatureAlgorithm::ED25519),
        CertKeyAlgorithm::Other(_) => None,
    }
}

/// Whether a certificate leaf key of `key` algorithm can produce a TLS
/// handshake signature with `scheme` under `protocol_version` (matching
/// `rustls` + `aws-lc-rs` `SigningKey::choose_scheme`, side-effect-free).
pub fn key_usable_for_scheme(
    key: &CertKeyAlgorithm,
    scheme: SignatureScheme,
    protocol_version: rustls::ProtocolVersion,
) -> bool {
    match key {
        CertKeyAlgorithm::P256 => scheme == SignatureScheme::ECDSA_NISTP256_SHA256,
        CertKeyAlgorithm::P384 => scheme == SignatureScheme::ECDSA_NISTP384_SHA384,
        CertKeyAlgorithm::P521 => scheme == SignatureScheme::ECDSA_NISTP521_SHA512,
        CertKeyAlgorithm::Ed25519 => scheme == SignatureScheme::ED25519,
        CertKeyAlgorithm::Rsa(_) => match scheme {
            SignatureScheme::RSA_PSS_SHA256
            | SignatureScheme::RSA_PSS_SHA384
            | SignatureScheme::RSA_PSS_SHA512 => true,
            SignatureScheme::RSA_PKCS1_SHA256
            | SignatureScheme::RSA_PKCS1_SHA384
            | SignatureScheme::RSA_PKCS1_SHA512 => {
                protocol_version != rustls::ProtocolVersion::TLSv1_3
            }
            _ => false,
        },
        CertKeyAlgorithm::Other(_) => true,
    }
}

// ---------------------------------------------------------------------------
// Compiled rule set & policy
// ---------------------------------------------------------------------------

/// Bitmask cache key for interned filtered [`WebPkiSupportedAlgorithms`] slices.
///
/// `rustls::crypto::WebPkiSupportedAlgorithms` requires `'static` slices, while
/// the set of representable `(allowed_schemes, blocked_key_algs)` pairs is
/// small and finite. Caching by bitmask guarantees policy reloads never leak
/// unbounded memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct SigAlgsCacheKey {
    allowed_schemes_mask: u16,
    blocked_key_mask: u8,
}

static INTERN_SIG_ALGS: LazyLock<Mutex<HashMap<SigAlgsCacheKey, WebPkiSupportedAlgorithms>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn scheme_bit(scheme: SignatureScheme) -> Option<u16> {
    match scheme {
        SignatureScheme::ECDSA_NISTP256_SHA256 => Some(1 << 0),
        SignatureScheme::ECDSA_NISTP384_SHA384 => Some(1 << 1),
        SignatureScheme::ECDSA_NISTP521_SHA512 => Some(1 << 2),
        SignatureScheme::RSA_PKCS1_SHA256 => Some(1 << 3),
        SignatureScheme::RSA_PKCS1_SHA384 => Some(1 << 4),
        SignatureScheme::RSA_PKCS1_SHA512 => Some(1 << 5),
        SignatureScheme::RSA_PSS_SHA256 => Some(1 << 6),
        SignatureScheme::RSA_PSS_SHA384 => Some(1 << 7),
        SignatureScheme::RSA_PSS_SHA512 => Some(1 << 8),
        SignatureScheme::ED25519 => Some(1 << 9),
        _ => None,
    }
}

fn blocked_key_mask(blocked: &[String]) -> u8 {
    let mut mask = 0u8;
    for alg in blocked {
        match alg.as_str() {
            "P-256" => mask |= 1 << 0,
            "P-384" => mask |= 1 << 1,
            "P-521" => mask |= 1 << 2,
            "RSA" => mask |= 1 << 3,
            "Ed25519" => mask |= 1 << 4,
            _ => {}
        }
    }
    mask
}

fn key_alg_id_is_blocked(id: AlgorithmIdentifier, blocked_mask: u8) -> bool {
    if id == alg_id::ECDSA_P256 {
        (blocked_mask & (1 << 0)) != 0
    } else if id == alg_id::ECDSA_P384 {
        (blocked_mask & (1 << 1)) != 0
    } else if id == alg_id::ECDSA_P521 {
        (blocked_mask & (1 << 2)) != 0
    } else if id == alg_id::RSA_ENCRYPTION {
        (blocked_mask & (1 << 3)) != 0
    } else if id == alg_id::ED25519 {
        (blocked_mask & (1 << 4)) != 0
    } else {
        false
    }
}

fn intern_filtered_webpki_algs(
    base: WebPkiSupportedAlgorithms,
    allowed_schemes: &[SignatureScheme],
    blocked_key_algs: &[String],
) -> Result<WebPkiSupportedAlgorithms, String> {
    let mut schemes_mask = 0u16;
    for &scheme in allowed_schemes {
        if let Some(bit) = scheme_bit(scheme) {
            schemes_mask |= bit;
        }
    }
    let key_mask = blocked_key_mask(blocked_key_algs);
    let cache_key = SigAlgsCacheKey {
        allowed_schemes_mask: schemes_mask,
        blocked_key_mask: key_mask,
    };

    let mut cache = INTERN_SIG_ALGS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(existing) = cache.get(&cache_key) {
        return Ok(*existing);
    }

    let filtered_all: Vec<&'static dyn rustls::pki_types::SignatureVerificationAlgorithm> = base
        .all
        .iter()
        .copied()
        .filter(|alg| !key_alg_id_is_blocked(alg.public_key_alg_id(), key_mask))
        .collect();
    if filtered_all.is_empty() {
        return Err(
            "no signature verification algorithms remain after applying blockedKeyAlgorithms"
                .to_string(),
        );
    }

    let mut filtered_mapping: Vec<(
        SignatureScheme,
        &'static [&'static dyn rustls::pki_types::SignatureVerificationAlgorithm],
    )> = Vec::new();
    for &(scheme, algs) in base.mapping {
        let Some(bit) = scheme_bit(scheme) else {
            continue;
        };
        if (schemes_mask & bit) == 0 {
            continue;
        }
        let kept: Vec<&'static dyn rustls::pki_types::SignatureVerificationAlgorithm> = algs
            .iter()
            .copied()
            .filter(|alg| !key_alg_id_is_blocked(alg.public_key_alg_id(), key_mask))
            .collect();
        if !kept.is_empty() {
            let leaked_kept: &'static [&'static dyn rustls::pki_types::SignatureVerificationAlgorithm] =
                Box::leak(kept.into_boxed_slice());
            filtered_mapping.push((scheme, leaked_kept));
        }
    }
    if filtered_mapping.is_empty() {
        return Err(
            "no TLS signature schemes remain after applying signatureAlgorithms and blockedKeyAlgorithms"
                .to_string(),
        );
    }

    let leaked_all: &'static [&'static dyn rustls::pki_types::SignatureVerificationAlgorithm] =
        Box::leak(filtered_all.into_boxed_slice());
    let leaked_mapping: &'static [(
        SignatureScheme,
        &'static [&'static dyn rustls::pki_types::SignatureVerificationAlgorithm],
    )] = Box::leak(filtered_mapping.into_boxed_slice());
    let compiled = WebPkiSupportedAlgorithms {
        all: leaked_all,
        mapping: leaked_mapping,
    };
    cache.insert(cache_key, compiled);
    Ok(compiled)
}

fn kx_group_by_name(name: &str) -> Result<&'static dyn rustls::crypto::SupportedKxGroup, String> {
    use rustls::crypto::aws_lc_rs::kx_group;
    match name {
        "X25519" => Ok(kx_group::X25519),
        "secp256r1" => Ok(kx_group::SECP256R1),
        "secp384r1" => Ok(kx_group::SECP384R1),
        "X25519MLKEM768" => Ok(kx_group::X25519MLKEM768),
        other => Err(format!("unsupported key exchange group '{other}'")),
    }
}

fn cipher_suite_by_name(name: &str) -> Result<rustls::SupportedCipherSuite, String> {
    use rustls::crypto::aws_lc_rs::cipher_suite;
    match name {
        "TLS13_AES_256_GCM_SHA384" => Ok(cipher_suite::TLS13_AES_256_GCM_SHA384),
        "TLS13_AES_128_GCM_SHA256" => Ok(cipher_suite::TLS13_AES_128_GCM_SHA256),
        "TLS13_CHACHA20_POLY1305_SHA256" => Ok(cipher_suite::TLS13_CHACHA20_POLY1305_SHA256),
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384" => {
            Ok(cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384)
        }
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256" => {
            Ok(cipher_suite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256)
        }
        "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256" => {
            Ok(cipher_suite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256)
        }
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384" => {
            Ok(cipher_suite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384)
        }
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" => {
            Ok(cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
        }
        "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256" => {
            Ok(cipher_suite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256)
        }
        other => Err(format!("unsupported cipher suite '{other}'")),
    }
}

fn signature_scheme_by_name(name: &str) -> Result<SignatureScheme, String> {
    match name {
        "ecdsa_secp256r1_sha256" => Ok(SignatureScheme::ECDSA_NISTP256_SHA256),
        "ecdsa_secp384r1_sha384" => Ok(SignatureScheme::ECDSA_NISTP384_SHA384),
        "ecdsa_secp521r1_sha512" => Ok(SignatureScheme::ECDSA_NISTP521_SHA512),
        "rsa_pkcs1_sha256" => Ok(SignatureScheme::RSA_PKCS1_SHA256),
        "rsa_pkcs1_sha384" => Ok(SignatureScheme::RSA_PKCS1_SHA384),
        "rsa_pkcs1_sha512" => Ok(SignatureScheme::RSA_PKCS1_SHA512),
        "rsa_pss_rsae_sha256" => Ok(SignatureScheme::RSA_PSS_SHA256),
        "rsa_pss_rsae_sha384" => Ok(SignatureScheme::RSA_PSS_SHA384),
        "rsa_pss_rsae_sha512" => Ok(SignatureScheme::RSA_PSS_SHA512),
        "ed25519" => Ok(SignatureScheme::ED25519),
        other => Err(format!("unsupported signature algorithm '{other}'")),
    }
}

fn is_tls13_usable_scheme(scheme: SignatureScheme) -> bool {
    !matches!(
        scheme,
        SignatureScheme::RSA_PKCS1_SHA256
            | SignatureScheme::RSA_PKCS1_SHA384
            | SignatureScheme::RSA_PKCS1_SHA512
    )
}

/// Compiled, immutable cryptographic rule set ready for dataplane enforcement
/// or audit evaluation.
pub struct CompiledRuleSet {
    pub rule_set: TlsCryptoRuleSet,
    pub provider: Arc<CryptoProvider>,
    pub protocol_versions: &'static [&'static SupportedProtocolVersion],
    pub allowed_signature_schemes: Vec<SignatureScheme>,
    pub webpki_algs: WebPkiSupportedAlgorithms,
    pub min_rsa_bits: u32,
    pub blocked_key_algorithms: Vec<String>,
}

impl fmt::Debug for CompiledRuleSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompiledRuleSet")
            .field("rule_set", &self.rule_set)
            .field("allowed_signature_schemes", &self.allowed_signature_schemes)
            .field("min_rsa_bits", &self.min_rsa_bits)
            .field("blocked_key_algorithms", &self.blocked_key_algorithms)
            .finish()
    }
}

impl PartialEq for CompiledRuleSet {
    fn eq(&self, other: &Self) -> bool {
        self.rule_set == other.rule_set
    }
}

impl Eq for CompiledRuleSet {}

impl CompiledRuleSet {
    /// Validate, canonicalize, and compile a proto `TlsCryptoRuleSet` into a
    /// dynamically constructed `CryptoProvider` and filtered verifier inputs.
    pub fn compile(raw: &TlsCryptoRuleSet) -> Result<Self, String> {
        let rule_set = validate_and_canonicalize_rule_set(raw)
            .map_err(|e| format!("invalid TLS crypto rule set: {e}"))?;
        let base_provider = crate::tls::crypto_provider();

        // Key exchange groups preserve exact user-specified order.
        let kx_names = effective_kx_groups(&rule_set);
        let mut kx_groups = Vec::with_capacity(kx_names.len());
        for name in &kx_names {
            kx_groups.push(kx_group_by_name(name)?);
        }
        if kx_groups.is_empty() {
            return Err("no key exchange groups remain after policy filtering".to_string());
        }

        // Cipher suites filtered by min_tls_version, cipher_suites allowlist, and blocked algs.
        let suite_names = effective_cipher_suites(&rule_set);
        let mut cipher_suites = Vec::with_capacity(suite_names.len());
        for name in &suite_names {
            cipher_suites.push(cipher_suite_by_name(name)?);
        }
        if cipher_suites.is_empty() {
            return Err("no cipher suites remain after policy filtering".to_string());
        }

        // Signature schemes and `public_key_alg_id()`-filtered WebPki algorithms.
        let sig_names = effective_signature_algorithms(&rule_set);
        let mut requested_schemes = Vec::with_capacity(sig_names.len());
        for name in &sig_names {
            requested_schemes.push(signature_scheme_by_name(name)?);
        }
        let webpki_algs = intern_filtered_webpki_algs(
            base_provider.signature_verification_algorithms,
            &requested_schemes,
            &rule_set.blocked_key_algorithms,
        )?;
        let allowed_signature_schemes = webpki_algs.supported_schemes();
        let has_tls13_kx = kx_groups
            .iter()
            .any(|g| g.usable_for_version(rustls::ProtocolVersion::TLSv1_3));
        let has_tls12_kx = kx_groups
            .iter()
            .any(|g| g.usable_for_version(rustls::ProtocolVersion::TLSv1_2));
        let tls13_ok = has_tls13_kx
            && cipher_suites
                .iter()
                .any(|s| s.version() == &rustls::version::TLS13)
            && allowed_signature_schemes
                .iter()
                .copied()
                .any(is_tls13_usable_scheme);
        let tls12_rsa_ok = has_tls12_kx
            && cipher_suites
                .iter()
                .any(|s| matches!(s, rustls::SupportedCipherSuite::Tls12(cs) if matches!(cs.common.suite, rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 | rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 | rustls::CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256)))
            && allowed_signature_schemes.iter().any(|s| {
                matches!(
                    s,
                    SignatureScheme::RSA_PKCS1_SHA256
                        | SignatureScheme::RSA_PKCS1_SHA384
                        | SignatureScheme::RSA_PKCS1_SHA512
                        | SignatureScheme::RSA_PSS_SHA256
                        | SignatureScheme::RSA_PSS_SHA384
                        | SignatureScheme::RSA_PSS_SHA512
                )
            });
        let tls12_ecdsa_ok = has_tls12_kx
            && cipher_suites
                .iter()
                .any(|s| matches!(s, rustls::SupportedCipherSuite::Tls12(cs) if matches!(cs.common.suite, rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 | rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 | rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256)))
            && allowed_signature_schemes.iter().any(|s| {
                matches!(
                    s,
                    SignatureScheme::ECDSA_NISTP256_SHA256
                        | SignatureScheme::ECDSA_NISTP384_SHA384
                        | SignatureScheme::ECDSA_NISTP521_SHA512
                        | SignatureScheme::ED25519
                )
            });
        let tls12_ok = rule_set.min_tls_version != TLS1_3 && (tls12_rsa_ok || tls12_ecdsa_ok);
        const TLS12_ONLY: &[&SupportedProtocolVersion] = &[&rustls::version::TLS12];
        const TLS13_ONLY: &[&SupportedProtocolVersion] = &[&rustls::version::TLS13];
        const TLS12_AND_13: &[&SupportedProtocolVersion] =
            &[&rustls::version::TLS12, &rustls::version::TLS13];
        let protocol_versions: &'static [&'static SupportedProtocolVersion] = match (
            tls12_ok, tls13_ok,
        ) {
            (true, true) => TLS12_AND_13,
            (false, true) => TLS13_ONLY,
            (true, false) => TLS12_ONLY,
            (false, false) => {
                return Err(
                        "no compatible (TLS version, kxGroups, cipherSuites, signatureAlgorithms) combination remains after applying policy"
                            .to_string(),
                    );
            }
        };

        let mut provider = (*base_provider).clone();
        provider.kx_groups = kx_groups;
        provider.cipher_suites = cipher_suites;
        provider.signature_verification_algorithms = webpki_algs;

        let min_rsa_bits = rule_set.min_rsa_bits;
        let blocked_key_algorithms = rule_set.blocked_key_algorithms.clone();

        Ok(Self {
            rule_set,
            provider: Arc::new(provider),
            protocol_versions,
            allowed_signature_schemes,
            webpki_algs,
            min_rsa_bits,
            blocked_key_algorithms,
        })
    }

    /// Whether `scheme` is permitted by this compiled rule set.
    #[inline]
    pub fn allows_scheme(&self, scheme: SignatureScheme) -> bool {
        self.allowed_signature_schemes.contains(&scheme)
    }

    /// Return a human-readable violation label if `alg` is blocked by this rule set.
    #[inline]
    pub fn blocks_key(&self, alg: &CertKeyAlgorithm) -> Option<String> {
        rule_set_blocks_key(&self.rule_set, alg)
    }

    /// Inspect a full DER-encoded `SubjectPublicKeyInfo` SEQUENCE and check policy.
    pub fn blocks_spki_der(&self, spki_der: &[u8]) -> Result<Option<String>, String> {
        let alg = inspect_spki_der(spki_der)?;
        Ok(self.blocks_key(&alg))
    }

    /// Inspect `TrustAnchor::subject_public_key_info` (which stores only the
    /// ASN.1 SEQUENCE contents without the outer `0x30 <len>` wrapper).
    pub fn blocks_anchor_spki_contents(
        &self,
        spki_contents: &[u8],
    ) -> Result<Option<String>, String> {
        let wrapped = wrap_der_sequence(spki_contents)?;
        self.blocks_spki_der(&wrapped)
    }

    /// Inspect a DER-encoded X.509 certificate's SPKI and check policy.
    pub fn blocks_cert_der(&self, cert_der: &[u8]) -> Result<Option<String>, String> {
        let alg = inspect_der_certificate_spki(cert_der)?;
        Ok(self.blocks_key(&alg))
    }

    /// Filter a `RootCertStore` to retain only trust anchors permitted by this rule set.
    ///
    /// Returns `(compliant_store, excluded_count)`. Unparseable anchors are also
    /// excluded so policy checks fail closed.
    pub fn filter_root_store(&self, roots: &RootCertStore) -> (RootCertStore, usize) {
        let (compliant, excluded, _) = self.filter_root_store_with_blocked_alg(roots);
        (compliant, excluded)
    }

    /// Filter a `RootCertStore` to retain only trust anchors permitted by this
    /// rule set, also returning the first blocked anchor's [`CertKeyAlgorithm`]
    /// when one was excluded. Unparseable anchors are excluded so policy
    /// checks fail closed.
    pub fn filter_root_store_with_blocked_alg(
        &self,
        roots: &RootCertStore,
    ) -> (RootCertStore, usize, Option<CertKeyAlgorithm>) {
        let mut compliant = RootCertStore::empty();
        let mut excluded = 0usize;
        let mut first_blocked_alg = None;
        for anchor in &roots.roots {
            match self.blocks_anchor_spki_contents(anchor.subject_public_key_info.as_ref()) {
                Ok(None) => compliant.roots.push(anchor.clone()),
                Ok(Some(_)) => {
                    excluded += 1;
                    if first_blocked_alg.is_none() {
                        first_blocked_alg =
                            wrap_der_sequence(anchor.subject_public_key_info.as_ref())
                                .ok()
                                .and_then(|w| inspect_spki_der(&w).ok());
                    }
                }
                Err(_) => excluded += 1,
            }
        }
        (compliant, excluded, first_blocked_alg)
    }
}

fn wrap_der_sequence(contents: &[u8]) -> Result<Vec<u8>, String> {
    let len = contents.len();
    let mut out = Vec::with_capacity(len + 6);
    out.push(0x30);
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xffff {
        let [hi, lo] = (len as u16).to_be_bytes();
        out.push(0x82);
        out.push(hi);
        out.push(lo);
    } else if len <= 0xff_ffff {
        let bytes = (len as u32).to_be_bytes();
        out.push(0x83);
        out.extend_from_slice(&bytes[1..]);
    } else {
        return Err(format!(
            "SPKI SEQUENCE length {len} exceeds 24-bit DER limit"
        ));
    }
    out.extend_from_slice(contents);
    Ok(out)
}

/// Compute the effective `enforce ∩ audit` rule set via the shared
/// `minkgw_types::tls_policy_schema::intersect_rule_sets` helper, rejecting
/// disjoint allowlists or unsatisfiable intersections instead of widening.
pub fn intersect_rule_sets(
    enforce: &TlsCryptoRuleSet,
    audit: &TlsCryptoRuleSet,
) -> Result<TlsCryptoRuleSet, String> {
    minkgw_types::tls_policy_schema::intersect_rule_sets(enforce, audit).map_err(|e| e.to_string())
}

/// Per-Gateway compiled cryptographic policy carrying independent frontend and
/// backend `enforce` rule sets and effective `enforce ∩ audit` rule sets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledTlsPolicy {
    pub enforce_frontend: Option<Arc<CompiledRuleSet>>,
    pub enforce_backend: Option<Arc<CompiledRuleSet>>,
    pub audit_frontend: Option<Arc<CompiledRuleSet>>,
    pub audit_backend: Option<Arc<CompiledRuleSet>>,
    pub enforce_digest: String,
    pub audit_digest: String,
    enforce_backend_key: u64,
    audit_backend_key: u64,
}

impl CompiledTlsPolicy {
    /// Compile a proto `GatewayTlsCryptoPolicy` into immutable side-scoped rule sets.
    pub fn compile_from_proto(policy: &GatewayTlsCryptoPolicy) -> Result<Self, String> {
        let canonical_enforce = policy
            .enforce
            .as_ref()
            .map(validate_and_canonicalize_rule_set)
            .transpose()
            .map_err(|e| {
                format!(
                    "Gateway {}/{} invalid enforce rule set: {e}",
                    policy.gateway_namespace, policy.gateway_name
                )
            })?;
        let canonical_audit = match policy.audit.as_ref() {
            None => None,
            Some(audit) => match validate_and_canonicalize_rule_set(audit) {
                Ok(canonical) => Some(canonical),
                Err(e) => {
                    if minkgw_types::validate_and_canonicalize_legacy_audit_rule_set(audit).is_ok()
                    {
                        log::warn!(
                            "Gateway {}/{} carries a legacy v0.8.0 audit rule set incompatible with strict cross-version validation ({e}); ignoring audit rule set",
                            policy.gateway_namespace,
                            policy.gateway_name
                        );
                        None
                    } else {
                        return Err(format!(
                            "Gateway {}/{} invalid audit rule set: {e}",
                            policy.gateway_namespace, policy.gateway_name
                        ));
                    }
                }
            },
        };

        let enforce_digest = match &canonical_enforce {
            Some(_) => {
                if policy.enforce_policy_digest.is_empty() {
                    return Err(format!(
                        "Gateway {}/{} enforce rule set is missing enforce_policy_digest",
                        policy.gateway_namespace, policy.gateway_name
                    ));
                }
                policy.enforce_policy_digest.clone()
            }
            None => DIGEST_DEFAULT.to_string(),
        };
        let audit_digest = match &canonical_audit {
            Some(_) => {
                if policy.audit_policy_digest.is_empty() {
                    return Err(format!(
                        "Gateway {}/{} audit rule set is missing audit_policy_digest",
                        policy.gateway_namespace, policy.gateway_name
                    ));
                }
                policy.audit_policy_digest.clone()
            }
            None => DIGEST_NONE.to_string(),
        };

        let compile_side =
            |rs: &TlsCryptoRuleSet, label: &str| -> Result<Arc<CompiledRuleSet>, String> {
                CompiledRuleSet::compile(rs).map(Arc::new).map_err(|e| {
                    format!(
                        "Gateway {}/{} failed to compile {label}: {e}",
                        policy.gateway_namespace, policy.gateway_name
                    )
                })
            };

        let enforce_frontend = match canonical_enforce.as_ref().filter(|r| !r.exempt_frontend) {
            Some(rs) => Some(compile_side(rs, "enforce frontend rule set")?),
            None => None,
        };
        let enforce_backend = match canonical_enforce.as_ref().filter(|r| !r.exempt_backend) {
            Some(rs) => Some(compile_side(rs, "enforce backend rule set")?),
            None => None,
        };

        let audit_frontend = match canonical_audit.as_ref().filter(|r| !r.exempt_frontend) {
            Some(audit) => {
                let effective = match canonical_enforce.as_ref().filter(|r| !r.exempt_frontend) {
                    Some(enforce) => intersect_rule_sets(enforce, audit).map_err(|e| {
                        format!(
                            "Gateway {}/{} invalid effective audit frontend rule set: {e}",
                            policy.gateway_namespace, policy.gateway_name
                        )
                    })?,
                    None => audit.clone(),
                };
                Some(compile_side(
                    &effective,
                    "effective audit frontend rule set",
                )?)
            }
            None => None,
        };
        let audit_backend = match canonical_audit.as_ref().filter(|r| !r.exempt_backend) {
            Some(audit) => {
                let effective = match canonical_enforce.as_ref().filter(|r| !r.exempt_backend) {
                    Some(enforce) => intersect_rule_sets(enforce, audit).map_err(|e| {
                        format!(
                            "Gateway {}/{} invalid effective audit backend rule set: {e}",
                            policy.gateway_namespace, policy.gateway_name
                        )
                    })?,
                    None => audit.clone(),
                };
                Some(compile_side(
                    &effective,
                    "effective audit backend rule set",
                )?)
            }
            None => None,
        };

        let enforce_backend_key = if enforce_backend.is_some() {
            use std::hash::{Hash, Hasher};
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            enforce_digest.hash(&mut hasher);
            hasher.finish() | 1
        } else {
            0
        };
        let audit_backend_key = if audit_backend.is_some() {
            use std::hash::{Hash, Hasher};
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            audit_digest.hash(&mut hasher);
            hasher.finish() | 1
        } else {
            0
        };

        Ok(Self {
            enforce_frontend,
            enforce_backend,
            audit_frontend,
            audit_backend,
            enforce_digest,
            audit_digest,
            enforce_backend_key,
            audit_backend_key,
        })
    }

    /// True when neither `enforce` nor `audit` applies on either side.
    pub fn is_empty(&self) -> bool {
        self.enforce_frontend.is_none()
            && self.enforce_backend.is_none()
            && self.audit_frontend.is_none()
            && self.audit_backend.is_none()
    }

    /// Canonical digest representing the active frontend enforcement state.
    /// Returns [`DIGEST_DEFAULT`] when frontend enforcement is inactive.
    #[inline]
    pub fn frontend_enforce_digest(&self) -> &str {
        if self.enforce_frontend.is_some() {
            &self.enforce_digest
        } else {
            DIGEST_DEFAULT
        }
    }

    /// Canonical digest representing the active backend enforcement state.
    /// Returns [`DIGEST_DEFAULT`] when backend enforcement is inactive.
    #[inline]
    pub fn backend_enforce_digest(&self) -> &str {
        if self.enforce_backend.is_some() {
            &self.enforce_digest
        } else {
            DIGEST_DEFAULT
        }
    }

    /// Precomputed non-zero hash key for the active backend `enforce` digest,
    /// or `0` when backend enforcement is inactive.
    #[inline]
    pub fn backend_enforce_key(&self) -> u64 {
        self.enforce_backend_key
    }

    /// Precomputed non-zero hash key for the active backend `audit` digest,
    /// or `0` when backend auditing is inactive.
    #[inline]
    pub fn audit_backend_key(&self) -> u64 {
        self.audit_backend_key
    }
}

// ---------------------------------------------------------------------------
// PolicySigningKey
// ---------------------------------------------------------------------------

/// Wraps a `rustls::sign::SigningKey` so `choose_scheme` only offers schemes
/// permitted by an active `enforce` [`CompiledRuleSet`].
///
/// For backend Gateway client identities, pass a per-dial `client_identity_withheld`
/// flag: `rustls` turns a `None` return from `choose_scheme` on a `ClientConfig`
/// into `ClientAuthDetails::Empty` rather than aborting, so the dial path checks
/// this flag immediately after the handshake and drops the connection before
/// writing request bytes.
#[derive(Clone)]
pub struct PolicySigningKey {
    inner: Arc<dyn SigningKey>,
    allowed_schemes: Option<Vec<SignatureScheme>>,
    client_identity_withheld: Option<Arc<AtomicBool>>,
    audit_rule_set: Option<Arc<CompiledRuleSet>>,
    recorder: Option<Arc<TlsComplianceRecorder>>,
    direction: TlsDirection,
}

impl PolicySigningKey {
    /// Wrap `inner` with `enforce`'s allowed signature schemes and an optional
    /// per-dial `client_identity_withheld` flag.
    pub fn new(
        inner: Arc<dyn SigningKey>,
        enforce: &CompiledRuleSet,
        client_identity_withheld: Option<Arc<AtomicBool>>,
    ) -> Self {
        Self {
            inner,
            allowed_schemes: Some(enforce.allowed_signature_schemes.clone()),
            client_identity_withheld,
            audit_rule_set: None,
            recorder: None,
            direction: TlsDirection::Frontend,
        }
    }

    /// Wrap `inner` in audit-only mode: does not filter `offered` schemes, only
    /// checks whether any scheme allowed by `audit` is usable by `inner`.
    pub fn audit_only(
        inner: Arc<dyn SigningKey>,
        direction: TlsDirection,
        audit_rule_set: Arc<CompiledRuleSet>,
        recorder: Arc<TlsComplianceRecorder>,
        client_identity_withheld: Option<Arc<AtomicBool>>,
    ) -> Self {
        Self {
            inner,
            allowed_schemes: None,
            client_identity_withheld,
            audit_rule_set: Some(audit_rule_set),
            recorder: Some(recorder),
            direction,
        }
    }

    /// Attach optional `audit` evaluation (effective `enforce ∩ audit`) and
    /// compliance recorder.
    pub fn with_audit(
        mut self,
        direction: TlsDirection,
        audit_rule_set: Option<Arc<CompiledRuleSet>>,
        recorder: Option<Arc<TlsComplianceRecorder>>,
    ) -> Self {
        self.direction = direction;
        self.audit_rule_set = audit_rule_set;
        self.recorder = recorder;
        self
    }

    /// Attach a compliance recorder (e.g. on enforce-only paths) and direction
    /// so rejections emit `ComplianceAction::Rejected` violations.
    pub fn with_recorder(
        mut self,
        direction: TlsDirection,
        recorder: Option<Arc<TlsComplianceRecorder>>,
    ) -> Self {
        self.direction = direction;
        self.recorder = recorder;
        self
    }

    /// Return a clone sharing `inner`, `allowed_schemes`, and audit hooks with a
    /// fresh `client_identity_withheld` flag for a single outbound dial.
    pub fn with_client_identity_withheld(&self, flag: Arc<AtomicBool>) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            allowed_schemes: self.allowed_schemes.clone(),
            client_identity_withheld: Some(flag),
            audit_rule_set: self.audit_rule_set.clone(),
            recorder: self.recorder.clone(),
            direction: self.direction,
        }
    }

    fn mark_withheld(&self) {
        if let Some(flag) = &self.client_identity_withheld {
            flag.store(true, Ordering::Release);
        }
    }

    fn record_rejected_scheme(&self, offered: &[SignatureScheme], allowed: &[SignatureScheme]) {
        if let Some(recorder) = &self.recorder {
            let alg = offered
                .iter()
                .copied()
                .find(|s| !allowed.contains(s) && signature_scheme_label(*s) != "other")
                .map(signature_scheme_label)
                .unwrap_or("other");
            let mut event = ComplianceEvent::new(
                self.direction,
                ComplianceAction::Rejected,
                ViolationReason::SignatureScheme,
                alg,
            );
            event.signature_scheme = Some(alg);
            recorder.record_violation(&event);
        }
    }
}

impl fmt::Debug for PolicySigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PolicySigningKey")
            .field("algorithm", &self.inner.algorithm())
            .field("allowed_schemes", &self.allowed_schemes)
            .field(
                "tracks_client_identity_withheld",
                &self.client_identity_withheld.is_some(),
            )
            .field("has_audit", &self.audit_rule_set.is_some())
            .field("direction", &self.direction)
            .finish()
    }
}

impl SigningKey for PolicySigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        let chosen = match &self.allowed_schemes {
            Some(allowed) => {
                let filtered: Vec<SignatureScheme> = offered
                    .iter()
                    .copied()
                    .filter(|s| allowed.contains(s))
                    .collect();
                if filtered.is_empty() {
                    self.mark_withheld();
                    self.record_rejected_scheme(offered, allowed);
                    return None;
                }
                let c = self.inner.choose_scheme(&filtered);
                if c.is_none() {
                    self.mark_withheld();
                    self.record_rejected_scheme(offered, allowed);
                }
                c
            }
            None => self.inner.choose_scheme(offered),
        };

        // Audit only when no enforce failure occurred (`chosen.is_some()`).
        // Avoid RSA preference-order over-reporting by checking whether ANY
        // `(enforce ∩ audit)`-allowed scheme in `offered` is usable by `inner`.
        if let (Some(signer), Some(audit), Some(recorder)) =
            (&chosen, &self.audit_rule_set, &self.recorder)
        {
            let audit_allowed_offered: Vec<SignatureScheme> = offered
                .iter()
                .copied()
                .filter(|s| {
                    self.allowed_schemes
                        .as_ref()
                        .is_none_or(|allowed| allowed.contains(s))
                        && audit.allows_scheme(*s)
                })
                .collect();
            let usable = !audit_allowed_offered.is_empty()
                && self.inner.choose_scheme(&audit_allowed_offered).is_some();
            if !usable {
                let chosen_scheme = signer.scheme();
                let alg = if !audit.allows_scheme(chosen_scheme) {
                    signature_scheme_label(chosen_scheme)
                } else {
                    offered
                        .iter()
                        .copied()
                        .find(|s| !audit.allows_scheme(*s) && signature_scheme_label(*s) != "other")
                        .map(signature_scheme_label)
                        .unwrap_or("other")
                };
                let mut event = ComplianceEvent::new(
                    self.direction,
                    ComplianceAction::Audited,
                    ViolationReason::SignatureScheme,
                    alg,
                );
                event.signature_scheme = Some(alg);
                recorder.record_violation(&event);
            }
        }

        chosen
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        self.inner.algorithm()
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        self.inner.public_key()
    }
}

// ---------------------------------------------------------------------------
// Shared peer chain & signature policy helpers
// ---------------------------------------------------------------------------

/// Typed error marker embedded in `rustls::Error` when a certificate chain,
/// SPKI, or signature scheme is rejected specifically by TLS crypto policy
/// (distinct from ordinary trust/expiry/hostname errors).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsPolicyRejection {
    pub reason: Option<FailureReason>,
    pub message: String,
}

impl TlsPolicyRejection {
    pub fn new(reason: Option<FailureReason>, message: impl Into<String>) -> Self {
        Self {
            reason,
            message: message.into(),
        }
    }
}

impl fmt::Display for TlsPolicyRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for TlsPolicyRejection {}

pub(crate) fn policy_cert_tls_error(
    reason: Option<FailureReason>,
    msg: impl Into<String>,
) -> TlsError {
    TlsError::InvalidCertificate(rustls::CertificateError::Other(rustls::OtherError(
        Arc::new(TlsPolicyRejection::new(reason, msg)),
    )))
}

fn find_tls_policy_rejection<'a>(
    err: &'a (dyn std::error::Error + 'static),
) -> Option<&'a TlsPolicyRejection> {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = cur {
        if let Some(rejection) = e.downcast_ref::<TlsPolicyRejection>() {
            return Some(rejection);
        }
        if let Some(
            TlsError::InvalidCertificate(rustls::CertificateError::Other(other))
            | TlsError::Other(other),
        ) = e.downcast_ref::<TlsError>()
            && let Some(rejection) = other.0.downcast_ref::<TlsPolicyRejection>()
        {
            return Some(rejection);
        }
        if let Some(io_err) = e.downcast_ref::<std::io::Error>()
            && let Some(inner) = io_err.get_ref()
            && let Some(found) = find_tls_policy_rejection(inner)
        {
            return Some(found);
        }
        cur = e.source();
    }
    None
}

/// Walk an error chain (including `std::io::Error::get_ref`) to extract a
/// [`TlsPolicyRejection`] message embedded in a `rustls::Error`, if present.
pub fn extract_tls_policy_rejection(err: &(dyn std::error::Error + 'static)) -> Option<String> {
    find_tls_policy_rejection(err).map(|r| r.message.clone())
}

/// Walk an error chain (including `std::io::Error::get_ref`) to extract the
/// typed [`FailureReason`] embedded in a [`TlsPolicyRejection`], if present.
pub fn extract_tls_policy_rejection_reason(
    err: &(dyn std::error::Error + 'static),
) -> Option<FailureReason> {
    find_tls_policy_rejection(err).and_then(|r| r.reason)
}

fn make_cert_event(
    direction: TlsDirection,
    action: ComplianceAction,
    reason: ViolationReason,
    alg: &CertKeyAlgorithm,
    cert_der: Option<&[u8]>,
) -> ComplianceEvent {
    let mut event = ComplianceEvent::new(direction, action, reason, algorithm_label(alg));
    if let Some(der) = cert_der {
        let (serial, cn) = extract_cert_log_metadata(der);
        event.cert_serial = serial;
        event.cert_subject_cn = cn;
    }
    event
}

fn check_chain_spkis_only(
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    enforce: &CompiledRuleSet,
    cert_failure: FailureReason,
    reject_ctx: Option<(TlsDirection, ViolationReason, &TlsComplianceRecorder)>,
) -> Result<(), TlsError> {
    match enforce.blocks_cert_der(end_entity.as_ref()) {
        Ok(None) => {}
        Ok(Some(reason)) => {
            if let (Some((dir, cert_reason, recorder)), Ok(alg)) = (
                reject_ctx,
                inspect_der_certificate_spki(end_entity.as_ref()),
            ) {
                let event = make_cert_event(
                    dir,
                    ComplianceAction::Rejected,
                    cert_reason,
                    &alg,
                    Some(end_entity.as_ref()),
                );
                recorder.record_violation(&event);
            }
            return Err(policy_cert_tls_error(
                Some(cert_failure),
                format!("peer leaf certificate rejected by TLS crypto policy: {reason}"),
            ));
        }
        Err(e) => {
            return Err(policy_cert_tls_error(
                Some(cert_failure),
                format!("peer leaf certificate SPKI could not be inspected: {e}"),
            ));
        }
    }
    for (idx, inter) in intermediates.iter().enumerate() {
        match enforce.blocks_cert_der(inter.as_ref()) {
            Ok(None) => {}
            Ok(Some(reason)) => {
                if let (Some((dir, cert_reason, recorder)), Ok(alg)) =
                    (reject_ctx, inspect_der_certificate_spki(inter.as_ref()))
                {
                    let event = make_cert_event(
                        dir,
                        ComplianceAction::Rejected,
                        cert_reason,
                        &alg,
                        Some(inter.as_ref()),
                    );
                    recorder.record_violation(&event);
                }
                return Err(policy_cert_tls_error(
                    Some(cert_failure),
                    format!(
                        "peer intermediate certificate {} rejected by TLS crypto policy: {reason}",
                        idx + 1
                    ),
                ));
            }
            Err(e) => {
                return Err(policy_cert_tls_error(
                    Some(cert_failure),
                    format!(
                        "peer intermediate certificate {} SPKI could not be inspected: {e}",
                        idx + 1
                    ),
                ));
            }
        }
    }
    Ok(())
}

struct AuditPathContext<'a> {
    direction: TlsDirection,
    cert_reason: ViolationReason,
    audit: &'a CompiledRuleSet,
    recorder: &'a TlsComplianceRecorder,
}

fn record_cert_audit_violation(
    direction: TlsDirection,
    reason: ViolationReason,
    alg: &CertKeyAlgorithm,
    cert_der: Option<&[u8]>,
    recorder: &TlsComplianceRecorder,
) {
    let event = make_cert_event(direction, ComplianceAction::Audited, reason, alg, cert_der);
    recorder.record_violation(&event);
}

fn audit_chain_spkis_only(
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    ctx: AuditPathContext<'_>,
) {
    if let Ok(alg) = inspect_der_certificate_spki(end_entity.as_ref())
        && ctx.audit.blocks_key(&alg).is_some()
    {
        record_cert_audit_violation(
            ctx.direction,
            ctx.cert_reason,
            &alg,
            Some(end_entity.as_ref()),
            ctx.recorder,
        );
    }
    for inter in intermediates {
        if let Ok(alg) = inspect_der_certificate_spki(inter.as_ref())
            && ctx.audit.blocks_key(&alg).is_some()
        {
            record_cert_audit_violation(
                ctx.direction,
                ctx.cert_reason,
                &alg,
                Some(inter.as_ref()),
                ctx.recorder,
            );
        }
    }
}

fn path_has_audit_blocked_key(path: &webpki::VerifiedPath<'_>, audit: &CompiledRuleSet) -> bool {
    if matches!(
        audit.blocks_spki_der(path.end_entity().subject_public_key_info().as_ref()),
        Ok(Some(_))
    ) {
        return true;
    }
    for inter in path.intermediate_certificates() {
        if matches!(
            audit.blocks_spki_der(inter.subject_public_key_info().as_ref()),
            Ok(Some(_))
        ) {
            return true;
        }
    }
    matches!(
        audit.blocks_anchor_spki_contents(path.anchor().subject_public_key_info.as_ref()),
        Ok(Some(_))
    )
}

fn audit_verified_path(
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    path: &webpki::VerifiedPath<'_>,
    ctx: AuditPathContext<'_>,
) {
    if let Ok(alg) = inspect_spki_der(path.end_entity().subject_public_key_info().as_ref())
        && ctx.audit.blocks_key(&alg).is_some()
    {
        record_cert_audit_violation(
            ctx.direction,
            ctx.cert_reason,
            &alg,
            Some(end_entity.as_ref()),
            ctx.recorder,
        );
    }
    for inter in path.intermediate_certificates() {
        let spki = inter.subject_public_key_info();
        let spki_bytes = spki.as_ref();
        if let Ok(alg) = inspect_spki_der(spki_bytes)
            && ctx.audit.blocks_key(&alg).is_some()
        {
            let matched_der = intermediates
                .iter()
                .find(|der| {
                    x509_parser::parse_x509_certificate(der.as_ref())
                        .ok()
                        .is_some_and(|(rem, cert)| {
                            rem.is_empty() && cert.public_key().raw == spki_bytes
                        })
                })
                .map(AsRef::as_ref);
            record_cert_audit_violation(
                ctx.direction,
                ctx.cert_reason,
                &alg,
                matched_der,
                ctx.recorder,
            );
        }
    }
    if let Ok(wrapped) = wrap_der_sequence(path.anchor().subject_public_key_info.as_ref())
        && let Ok(alg) = inspect_spki_der(&wrapped)
        && ctx.audit.blocks_key(&alg).is_some()
    {
        record_cert_audit_violation(
            ctx.direction,
            ViolationReason::TrustAnchorKey,
            &alg,
            None,
            ctx.recorder,
        );
    }
}

/// Audit-only path verification: builds the verified path against `anchors`
/// using stock `crypto_provider().signature_verification_algorithms.all`,
/// checks whether a compliant cross-signed alternate path exists under `audit`,
/// runs [`audit_verified_path`] only when none exists, and never rejects.
fn audit_verified_path_only(
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    now: UnixTime,
    anchors: &[TrustAnchor<'static>],
    usage: impl webpki::ExtendedKeyUsageValidator + Copy,
    cert_failure: FailureReason,
    ctx: AuditPathContext<'_>,
) {
    let Ok(ee) = webpki::EndEntityCert::try_from(end_entity) else {
        audit_chain_spkis_only(end_entity, intermediates, ctx);
        return;
    };
    let all_algs = crate::tls::crypto_provider()
        .signature_verification_algorithms
        .all;
    match ee.verify_for_usage(all_algs, anchors, intermediates, now, usage, None, None) {
        Ok(verified_path) => {
            if path_has_audit_blocked_key(&verified_path, ctx.audit)
                && verify_path_policy(
                    end_entity,
                    intermediates,
                    now,
                    ctx.audit,
                    anchors,
                    usage,
                    PathPolicyContext {
                        direction: ctx.direction,
                        cert_failure,
                        cert_reason: ctx.cert_reason,
                        audit: None,
                    },
                )
                .is_err()
            {
                audit_verified_path(end_entity, intermediates, &verified_path, ctx);
            }
        }
        Err(_) => audit_chain_spkis_only(end_entity, intermediates, ctx),
    }
}

/// Audit the peer's handshake signature scheme (`dss.scheme`). Leaf SPKI checks
/// already ran in `verify_server_cert` / `verify_client_cert`, so we do not
/// re-record the certificate key violation here.
fn audit_handshake_scheme(
    cert: &CertificateDer<'_>,
    scheme: SignatureScheme,
    direction: TlsDirection,
    audit: &CompiledRuleSet,
    recorder: &TlsComplianceRecorder,
) {
    let scheme_label = signature_scheme_label(scheme);
    if !audit.allows_scheme(scheme) {
        let (serial, cn) = extract_cert_log_metadata(cert.as_ref());
        let mut event = ComplianceEvent::new(
            direction,
            ComplianceAction::Audited,
            ViolationReason::SignatureScheme,
            scheme_label,
        );
        event.signature_scheme = Some(scheme_label);
        event.cert_serial = serial;
        event.cert_subject_cn = cn;
        recorder.record_violation(&event);
    }
}

struct PathPolicyFailure {
    err: TlsError,
    violation: Option<Box<ComplianceEvent>>,
}

struct PathPolicyContext<'a> {
    direction: TlsDirection,
    cert_failure: FailureReason,
    cert_reason: ViolationReason,
    audit: Option<AuditPathContext<'a>>,
}

fn verify_path_policy(
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    now: UnixTime,
    enforce: &CompiledRuleSet,
    trust_anchors: &[TrustAnchor<'static>],
    usage: impl webpki::ExtendedKeyUsageValidator + Copy,
    ctx: PathPolicyContext<'_>,
) -> Result<(), PathPolicyFailure> {
    let PathPolicyContext {
        direction,
        cert_failure,
        cert_reason,
        audit: audit_ctx,
    } = ctx;
    let ee = webpki::EndEntityCert::try_from(end_entity).map_err(|e| PathPolicyFailure {
        err: policy_cert_tls_error(
            Some(cert_failure),
            format!("peer certificate rejected during TLS crypto policy check: {e}"),
        ),
        violation: None,
    })?;

    type PathRejection = (FailureReason, String, Option<Box<ComplianceEvent>>);
    let last_rejection: RefCell<Option<PathRejection>> = RefCell::new(None);
    let check_path = |path: &webpki::VerifiedPath<'_>| -> Result<(), webpki::Error> {
        let reject = |kind: FailureReason, msg: String, violation: Option<Box<ComplianceEvent>>| {
            *last_rejection.borrow_mut() = Some((kind, msg, violation));
            Err(webpki::Error::UnknownIssuer)
        };

        let ee_spki = path.end_entity().subject_public_key_info();
        match enforce.blocks_spki_der(ee_spki.as_ref()) {
            Ok(None) => {}
            Ok(Some(reason)) => {
                let ev = inspect_spki_der(ee_spki.as_ref()).ok().map(|alg| {
                    Box::new(make_cert_event(
                        direction,
                        ComplianceAction::Rejected,
                        cert_reason,
                        &alg,
                        Some(end_entity.as_ref()),
                    ))
                });
                return reject(
                    cert_failure,
                    format!("leaf key {reason} blocked by TLS crypto policy"),
                    ev,
                );
            }
            Err(e) => {
                return reject(
                    cert_failure,
                    format!("leaf SPKI inspection failed: {e}"),
                    None,
                );
            }
        }

        for (idx, inter) in path.intermediate_certificates().enumerate() {
            let spki_bytes = inter.subject_public_key_info();
            match enforce.blocks_spki_der(spki_bytes.as_ref()) {
                Ok(None) => {}
                Ok(Some(reason)) => {
                    let matched_der = intermediates
                        .iter()
                        .find(|der| {
                            x509_parser::parse_x509_certificate(der.as_ref())
                                .ok()
                                .is_some_and(|(rem, cert)| {
                                    rem.is_empty() && cert.public_key().raw == spki_bytes.as_ref()
                                })
                        })
                        .map(AsRef::as_ref);
                    let ev = inspect_spki_der(spki_bytes.as_ref()).ok().map(|alg| {
                        Box::new(make_cert_event(
                            direction,
                            ComplianceAction::Rejected,
                            cert_reason,
                            &alg,
                            matched_der,
                        ))
                    });
                    return reject(
                        cert_failure,
                        format!(
                            "intermediate {} key {reason} blocked by TLS crypto policy",
                            idx + 1
                        ),
                        ev,
                    );
                }
                Err(e) => {
                    return reject(
                        cert_failure,
                        format!("intermediate {} SPKI inspection failed: {e}", idx + 1),
                        None,
                    );
                }
            }
        }

        let anchor_spki = path.anchor().subject_public_key_info.as_ref();
        match enforce.blocks_anchor_spki_contents(anchor_spki) {
            Ok(None) => Ok(()),
            Ok(Some(reason)) => {
                let ev = wrap_der_sequence(anchor_spki)
                    .ok()
                    .and_then(|w| inspect_spki_der(&w).ok())
                    .map(|alg| {
                        Box::new(make_cert_event(
                            direction,
                            ComplianceAction::Rejected,
                            ViolationReason::TrustAnchorKey,
                            &alg,
                            None,
                        ))
                    });
                reject(
                    FailureReason::TrustAnchorKey,
                    format!("trust anchor key {reason} blocked by TLS crypto policy"),
                    ev,
                )
            }
            Err(e) => reject(
                FailureReason::TrustAnchorKey,
                format!("trust anchor SPKI inspection failed: {e}"),
                None,
            ),
        }
    };

    match ee.verify_for_usage(
        enforce.webpki_algs.all,
        trust_anchors,
        intermediates,
        now,
        usage,
        None,
        Some(&check_path),
    ) {
        Ok(verified_path) => {
            if let Some(ctx) = audit_ctx
                && path_has_audit_blocked_key(&verified_path, ctx.audit)
                && verify_path_policy(
                    end_entity,
                    intermediates,
                    now,
                    ctx.audit,
                    trust_anchors,
                    usage,
                    PathPolicyContext {
                        direction: ctx.direction,
                        cert_failure,
                        cert_reason: ctx.cert_reason,
                        audit: None,
                    },
                )
                .is_err()
            {
                audit_verified_path(end_entity, intermediates, &verified_path, ctx);
            }
            Ok(())
        }
        Err(e) => {
            if let Some((kind, reason, violation)) = last_rejection.into_inner() {
                Err(PathPolicyFailure {
                    err: policy_cert_tls_error(
                        Some(kind),
                        format!("certificate chain rejected by TLS crypto policy: {reason}"),
                    ),
                    violation,
                })
            } else {
                Err(PathPolicyFailure {
                    err: policy_cert_tls_error(
                        None,
                        format!("certificate chain rejected by TLS crypto policy: {e}"),
                    ),
                    violation: None,
                })
            }
        }
    }
}

fn check_handshake_scheme_and_spki(
    cert: &CertificateDer<'_>,
    scheme: SignatureScheme,
    enforce: &CompiledRuleSet,
    cert_failure: FailureReason,
    reject_ctx: Option<(TlsDirection, ViolationReason, &TlsComplianceRecorder)>,
) -> Result<(), TlsError> {
    if !enforce.allows_scheme(scheme) {
        if let Some((dir, _cert_reason, recorder)) = reject_ctx {
            let (serial, cn) = extract_cert_log_metadata(cert.as_ref());
            let scheme_label = signature_scheme_label(scheme);
            let mut event = ComplianceEvent::new(
                dir,
                ComplianceAction::Rejected,
                ViolationReason::SignatureScheme,
                scheme_label,
            );
            event.signature_scheme = Some(scheme_label);
            event.cert_serial = serial;
            event.cert_subject_cn = cn;
            recorder.record_violation(&event);
        }
        return Err(policy_cert_tls_error(
            Some(FailureReason::SignatureScheme),
            format!("peer handshake signature scheme {scheme:?} rejected by TLS crypto policy"),
        ));
    }
    match enforce.blocks_cert_der(cert.as_ref()) {
        Ok(None) => Ok(()),
        Ok(Some(reason)) => {
            if let (Some((dir, cert_reason, recorder)), Ok(alg)) =
                (reject_ctx, inspect_der_certificate_spki(cert.as_ref()))
            {
                let mut event = make_cert_event(
                    dir,
                    ComplianceAction::Rejected,
                    cert_reason,
                    &alg,
                    Some(cert.as_ref()),
                );
                event.signature_scheme = Some(signature_scheme_label(scheme));
                recorder.record_violation(&event);
            }
            Err(policy_cert_tls_error(
                Some(cert_failure),
                format!("peer handshake signing key rejected by TLS crypto policy: {reason}"),
            ))
        }
        Err(e) => Err(policy_cert_tls_error(
            Some(cert_failure),
            format!("peer handshake signing key SPKI could not be inspected: {e}"),
        )),
    }
}

fn chain_valid_with_policy(
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    now: UnixTime,
    anchors: &[TrustAnchor<'static>],
    algs: &[&dyn rustls::pki_types::SignatureVerificationAlgorithm],
    usage: impl webpki::ExtendedKeyUsageValidator,
) -> bool {
    let Ok(ee) = webpki::EndEntityCert::try_from(end_entity) else {
        return false;
    };
    ee.verify_for_usage(algs, anchors, intermediates, now, usage, None, None)
        .is_ok()
}

fn chain_valid_without_policy(
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    now: UnixTime,
    anchors: &[TrustAnchor<'static>],
    usage: impl webpki::ExtendedKeyUsageValidator,
) -> bool {
    let all_algs = crate::tls::crypto_provider()
        .signature_verification_algorithms
        .all;
    chain_valid_with_policy(end_entity, intermediates, now, anchors, all_algs, usage)
}

fn verified_anchor_key_alg_without_policy(
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    now: UnixTime,
    anchors: &[TrustAnchor<'static>],
    usage: impl webpki::ExtendedKeyUsageValidator,
) -> Option<Option<CertKeyAlgorithm>> {
    let all_algs = crate::tls::crypto_provider()
        .signature_verification_algorithms
        .all;
    let ee = webpki::EndEntityCert::try_from(end_entity).ok()?;
    let verified = ee
        .verify_for_usage(all_algs, anchors, intermediates, now, usage, None, None)
        .ok()?;
    let alg = wrap_der_sequence(verified.anchor().subject_public_key_info.as_ref())
        .ok()
        .and_then(|w| inspect_spki_der(&w).ok());
    Some(alg)
}

fn record_rejected_trust_anchor_violation(
    reject_ctx: Option<(TlsDirection, ViolationReason, &TlsComplianceRecorder)>,
    anchor_alg: Option<&CertKeyAlgorithm>,
    end_entity: &CertificateDer<'_>,
) {
    let Some((dir, _cert_reason, recorder)) = reject_ctx else {
        return;
    };
    let (serial, cn) = extract_cert_log_metadata(end_entity.as_ref());
    let mut event = ComplianceEvent::new(
        dir,
        ComplianceAction::Rejected,
        ViolationReason::TrustAnchorKey,
        anchor_alg.map_or("other", algorithm_label),
    );
    event.cert_serial = serial;
    event.cert_subject_cn = cn;
    recorder.record_violation(&event);
}

/// For failure attribution only: when `policy_err` lacks a typed reason,
/// compare stock verification against `compliant_anchors` vs `unfiltered_anchors`.
/// Only when the chain fails stock verification against `compliant_anchors` yet
/// succeeds against `unfiltered_anchors` was the rejection caused by a filtered
/// trust anchor; issuer-signature-only failures stay `reason: None`.
#[allow(clippy::too_many_arguments)]
fn reclassify_filtered_anchor_error(
    policy_err: TlsError,
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    now: UnixTime,
    compliant_anchors: &[TrustAnchor<'static>],
    unfiltered_anchors: &[TrustAnchor<'static>],
    unfiltered_anchor_alg: Option<Option<CertKeyAlgorithm>>,
    reject_ctx: Option<(TlsDirection, ViolationReason, &TlsComplianceRecorder)>,
    usage: impl webpki::ExtendedKeyUsageValidator + Copy,
) -> TlsError {
    if extract_tls_policy_rejection_reason(&policy_err).is_none()
        && !chain_valid_without_policy(end_entity, intermediates, now, compliant_anchors, usage)
        && let Some(anchor_alg) = unfiltered_anchor_alg.or_else(|| {
            verified_anchor_key_alg_without_policy(
                end_entity,
                intermediates,
                now,
                unfiltered_anchors,
                usage,
            )
        })
    {
        record_rejected_trust_anchor_violation(reject_ctx, anchor_alg.as_ref(), end_entity);
        let msg =
            extract_tls_policy_rejection(&policy_err).unwrap_or_else(|| policy_err.to_string());
        return policy_cert_tls_error(Some(FailureReason::TrustAnchorKey), msg);
    }
    policy_err
}

// ---------------------------------------------------------------------------
// PolicyClientCertVerifier
// ---------------------------------------------------------------------------

/// Composed `ClientCertVerifier` enforcing a [`CompiledRuleSet`] over an inner
/// verifier (including `InsecureFallbackVerifier` for `AllowInsecureFallback`).
///
/// Placement matters under `AllowInsecureFallback`: wrap `PolicyClientCertVerifier`
/// **outside** `InsecureFallbackVerifier`, because `InsecureFallbackVerifier`
/// swallows trust errors and returns `Ok`. This yields two explicit outcomes:
/// - A client that presents no certificate (including a conforming P-256-only
///   client after scheme filtering removes P-256 from `CertificateRequest`) is
///   accepted as anonymous.
/// - A client that presents a certificate violating policy (blocked SPKI or
///   disallowed RSA key size on `end_entity`/`intermediates`, **even if signed
///   by an untrusted CA or expired**, or a chain that validates under the
///   unfiltered trust store but fails policy) is **rejected** before reaching
///   `InsecureFallbackVerifier`.
/// - Ordinary trust failures (expiry, unknown CA) on permitted keys continue
///   delegating to `inner` so fallback preserves anonymous acceptance.
pub struct PolicyClientCertVerifier {
    inner: Arc<dyn ClientCertVerifier>,
    enforce: Option<Arc<CompiledRuleSet>>,
    audit_rule_set: Option<Arc<CompiledRuleSet>>,
    recorder: Option<Arc<TlsComplianceRecorder>>,
    compliant_anchors: Vec<TrustAnchor<'static>>,
    /// Unfiltered anchors retained so chains that validate without policy
    /// (e.g. P-384 leaf signed by a blocked P-256 CA) are rejected under
    /// `allow_insecure_fallback`, attributed as `TrustAnchorKey` across both
    /// strict and fallback modes, and available for audit-only path checks.
    unfiltered_anchors: Vec<TrustAnchor<'static>>,
    root_hint_subjects: Vec<DistinguishedName>,
    allow_insecure_fallback: bool,
}

impl PolicyClientCertVerifier {
    /// Construct a `PolicyClientCertVerifier` from a raw `RootCertStore`.
    ///
    /// Anchors blocked by `enforce` are excluded from `compliant_anchors` and
    /// `root_hint_subjects`. When `allow_insecure_fallback` is `true`, the
    /// original anchors are retained only to distinguish policy failures from
    /// ordinary trust failures.
    pub fn from_root_store(
        inner: Arc<dyn ClientCertVerifier>,
        raw_roots: &RootCertStore,
        enforce: Arc<CompiledRuleSet>,
        allow_insecure_fallback: bool,
    ) -> Self {
        let (compliant_store, _excluded) = enforce.filter_root_store(raw_roots);
        let root_hint_subjects = compliant_store.subjects();
        let unfiltered_anchors = raw_roots.roots.clone();
        Self {
            inner,
            enforce: Some(enforce),
            audit_rule_set: None,
            recorder: None,
            compliant_anchors: compliant_store.roots,
            unfiltered_anchors,
            root_hint_subjects,
            allow_insecure_fallback,
        }
    }

    /// Construct an audit-only `PolicyClientCertVerifier` (`enforce: None`).
    /// `supported_verify_schemes()` and `root_hint_subjects()` remain unfiltered,
    /// and audit callbacks never reject handshakes.
    pub fn audit_only(
        inner: Arc<dyn ClientCertVerifier>,
        raw_roots: &RootCertStore,
        audit: Arc<CompiledRuleSet>,
        recorder: Arc<TlsComplianceRecorder>,
        allow_insecure_fallback: bool,
    ) -> Self {
        let root_hint_subjects = raw_roots.subjects();
        Self {
            inner,
            enforce: None,
            audit_rule_set: Some(audit),
            recorder: Some(recorder),
            compliant_anchors: Vec::new(),
            unfiltered_anchors: raw_roots.roots.clone(),
            root_hint_subjects,
            allow_insecure_fallback,
        }
    }

    /// Attach optional `audit` evaluation (effective `enforce ∩ audit`) and
    /// compliance recorder. Audit callbacks never reject handshakes.
    pub fn with_audit(
        mut self,
        audit_rule_set: Option<Arc<CompiledRuleSet>>,
        recorder: Option<Arc<TlsComplianceRecorder>>,
    ) -> Self {
        self.audit_rule_set = audit_rule_set;
        self.recorder = recorder;
        self
    }

    /// Attach a compliance recorder (e.g. on enforce-only paths) so rejections
    /// emit `ComplianceAction::Rejected` violations.
    pub fn with_recorder(mut self, recorder: Option<Arc<TlsComplianceRecorder>>) -> Self {
        self.recorder = recorder;
        self
    }

    fn audit_ctx(&self) -> Option<AuditPathContext<'_>> {
        match (&self.audit_rule_set, &self.recorder) {
            (Some(audit), Some(recorder)) => Some(AuditPathContext {
                direction: TlsDirection::Frontend,
                cert_reason: ViolationReason::ClientCertKey,
                audit,
                recorder,
            }),
            _ => None,
        }
    }

    fn reject_ctx(&self) -> Option<(TlsDirection, ViolationReason, &TlsComplianceRecorder)> {
        self.recorder.as_deref().map(|recorder| {
            (
                TlsDirection::Frontend,
                ViolationReason::ClientCertKey,
                recorder,
            )
        })
    }
}

impl fmt::Debug for PolicyClientCertVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PolicyClientCertVerifier")
            .field("allow_insecure_fallback", &self.allow_insecure_fallback)
            .field("has_enforce", &self.enforce.is_some())
            .field("compliant_anchor_count", &self.compliant_anchors.len())
            .field("has_audit", &self.audit_rule_set.is_some())
            .finish()
    }
}

impl ClientCertVerifier for PolicyClientCertVerifier {
    fn offer_client_auth(&self) -> bool {
        self.inner.offer_client_auth()
    }

    fn client_auth_mandatory(&self) -> bool {
        self.inner.client_auth_mandatory()
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        if self.enforce.is_some() {
            &self.root_hint_subjects
        } else {
            self.inner.root_hint_subjects()
        }
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        let Some(enforce) = &self.enforce else {
            let res = self
                .inner
                .verify_client_cert(end_entity, intermediates, now)?;
            if let Some(ctx) = self.audit_ctx() {
                audit_verified_path_only(
                    end_entity,
                    intermediates,
                    now,
                    &self.unfiltered_anchors,
                    webpki::KeyUsage::client_auth(),
                    FailureReason::ClientCertKey,
                    ctx,
                );
            }
            return Ok(res);
        };

        if !self.allow_insecure_fallback {
            if let Err(inner_err) = self
                .inner
                .verify_client_cert(end_entity, intermediates, now)
            {
                check_chain_spkis_only(
                    end_entity,
                    intermediates,
                    enforce,
                    FailureReason::ClientCertKey,
                    self.reject_ctx(),
                )?;
                if !chain_valid_with_policy(
                    end_entity,
                    intermediates,
                    now,
                    &self.compliant_anchors,
                    enforce.webpki_algs.all,
                    webpki::KeyUsage::client_auth(),
                ) && let Some(unfiltered_anchor_alg) = verified_anchor_key_alg_without_policy(
                    end_entity,
                    intermediates,
                    now,
                    &self.unfiltered_anchors,
                    webpki::KeyUsage::client_auth(),
                ) {
                    let reason = (!chain_valid_without_policy(
                        end_entity,
                        intermediates,
                        now,
                        &self.compliant_anchors,
                        webpki::KeyUsage::client_auth(),
                    ))
                    .then_some(FailureReason::TrustAnchorKey);
                    if reason == Some(FailureReason::TrustAnchorKey) {
                        record_rejected_trust_anchor_violation(
                            self.reject_ctx(),
                            unfiltered_anchor_alg.as_ref(),
                            end_entity,
                        );
                    }
                    return Err(policy_cert_tls_error(
                        reason,
                        format!("certificate chain rejected by TLS crypto policy: {inner_err}"),
                    ));
                }
                return Err(inner_err);
            }
            if let Err(failure) = verify_path_policy(
                end_entity,
                intermediates,
                now,
                enforce,
                &self.compliant_anchors,
                webpki::KeyUsage::client_auth(),
                PathPolicyContext {
                    direction: TlsDirection::Frontend,
                    cert_failure: FailureReason::ClientCertKey,
                    cert_reason: ViolationReason::ClientCertKey,
                    audit: self.audit_ctx(),
                },
            ) {
                if let (Some(recorder), Some(ev)) = (&self.recorder, failure.violation.as_deref()) {
                    recorder.record_violation(ev);
                }
                return Err(reclassify_filtered_anchor_error(
                    failure.err,
                    end_entity,
                    intermediates,
                    now,
                    &self.compliant_anchors,
                    &self.unfiltered_anchors,
                    None,
                    self.reject_ctx(),
                    webpki::KeyUsage::client_auth(),
                ));
            }
            return Ok(ClientCertVerified::assertion());
        }

        // AllowInsecureFallback: try policy-filtered path verification first so a
        // compliant cross-signed chain succeeds even if an unused blocked-SPKI
        // intermediate is also attached (matching AllowValidOnly). Only on
        // failure inspect presented SPKIs and unfiltered trust to separate
        // policy rejections from ordinary trust errors (expiry, unknown CA).
        match verify_path_policy(
            end_entity,
            intermediates,
            now,
            enforce,
            &self.compliant_anchors,
            webpki::KeyUsage::client_auth(),
            PathPolicyContext {
                direction: TlsDirection::Frontend,
                cert_failure: FailureReason::ClientCertKey,
                cert_reason: ViolationReason::ClientCertKey,
                audit: self.audit_ctx(),
            },
        ) {
            Ok(()) => self
                .inner
                .verify_client_cert(end_entity, intermediates, now),
            Err(policy_failure) => {
                // Reject any presented cert/intermediate whose SPKI violates
                // policy or fails to parse — even if expired or untrusted.
                check_chain_spkis_only(
                    end_entity,
                    intermediates,
                    enforce,
                    FailureReason::ClientCertKey,
                    self.reject_ctx(),
                )?;

                // If the chain would have validated against the unfiltered trust
                // store with stock algorithms, it failed specifically due to
                // policy (e.g., blocked trust anchor or blocked issuer signature
                // algorithm). Reject instead of downgrading to anonymous.
                let unfiltered_anchor_alg = verified_anchor_key_alg_without_policy(
                    end_entity,
                    intermediates,
                    now,
                    &self.unfiltered_anchors,
                    webpki::KeyUsage::client_auth(),
                );
                if unfiltered_anchor_alg.is_some() {
                    if let (Some(recorder), Some(ev)) =
                        (&self.recorder, policy_failure.violation.as_deref())
                    {
                        recorder.record_violation(ev);
                    }
                    Err(reclassify_filtered_anchor_error(
                        policy_failure.err,
                        end_entity,
                        intermediates,
                        now,
                        &self.compliant_anchors,
                        &self.unfiltered_anchors,
                        unfiltered_anchor_alg,
                        self.reject_ctx(),
                        webpki::KeyUsage::client_auth(),
                    ))
                } else {
                    let res = self
                        .inner
                        .verify_client_cert(end_entity, intermediates, now)?;
                    if let Some(ctx) = self.audit_ctx() {
                        audit_chain_spkis_only(end_entity, intermediates, ctx);
                    }
                    Ok(res)
                }
            }
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        if let Some(enforce) = &self.enforce {
            check_handshake_scheme_and_spki(
                cert,
                dss.scheme,
                enforce,
                FailureReason::ClientCertKey,
                self.reject_ctx(),
            )?;
            rustls::crypto::verify_tls12_signature(message, cert, dss, &enforce.webpki_algs)?;
        }
        let valid = self.inner.verify_tls12_signature(message, cert, dss)?;
        if let (Some(audit), Some(recorder)) = (&self.audit_rule_set, &self.recorder) {
            audit_handshake_scheme(cert, dss.scheme, TlsDirection::Frontend, audit, recorder);
        }
        Ok(valid)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        if let Some(enforce) = &self.enforce {
            check_handshake_scheme_and_spki(
                cert,
                dss.scheme,
                enforce,
                FailureReason::ClientCertKey,
                self.reject_ctx(),
            )?;
            rustls::crypto::verify_tls13_signature(message, cert, dss, &enforce.webpki_algs)?;
        }
        let valid = self.inner.verify_tls13_signature(message, cert, dss)?;
        if let (Some(audit), Some(recorder)) = (&self.audit_rule_set, &self.recorder) {
            audit_handshake_scheme(cert, dss.scheme, TlsDirection::Frontend, audit, recorder);
        }
        Ok(valid)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        match &self.enforce {
            Some(enforce) => self
                .inner
                .supported_verify_schemes()
                .into_iter()
                .filter(|s| enforce.allows_scheme(*s))
                .collect(),
            None => self.inner.supported_verify_schemes(),
        }
    }
}

// ---------------------------------------------------------------------------
// NoChainCheckVerifier & PolicyServerCertVerifier
// ---------------------------------------------------------------------------

/// Delegate `ServerCertVerifier` for `upstream_tls` backends with
/// `verify_cert == false` (no `BackendTLSPolicy`). Skips chain/name/expiry
/// validation while still performing cryptographic handshake signature checks
/// using `provider`. Intended to be wrapped inside [`PolicyServerCertVerifier`].
#[derive(Debug)]
pub struct NoChainCheckVerifier {
    provider: Arc<CryptoProvider>,
}

impl NoChainCheckVerifier {
    /// Create a new [`NoChainCheckVerifier`] backed by `provider`.
    pub fn new(provider: Arc<CryptoProvider>) -> Self {
        Self { provider }
    }
}

impl Default for NoChainCheckVerifier {
    fn default() -> Self {
        Self {
            provider: crate::tls::crypto_provider(),
        }
    }
}

impl ServerCertVerifier for NoChainCheckVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

enum ServerVerifyMode {
    Verified {
        compliant_anchors: Vec<TrustAnchor<'static>>,
        unfiltered_anchors: Vec<TrustAnchor<'static>>,
    },
    NoChainCheck {
        /// Skip delegating `verify_tls12/13_signature` when wrapping our own
        /// `NoChainCheckVerifier`, which would only re-verify the same
        /// signature against the unfiltered provider algorithms.
        skip_inner_sig_verify: bool,
    },
}

/// Composed `ServerCertVerifier` enforcing a [`CompiledRuleSet`] over
/// `WebPkiServerVerifier`, `SanCheckingVerifier`, or [`NoChainCheckVerifier`].
pub struct PolicyServerCertVerifier {
    inner: Arc<dyn ServerCertVerifier>,
    enforce: Option<Arc<CompiledRuleSet>>,
    audit_rule_set: Option<Arc<CompiledRuleSet>>,
    recorder: Option<Arc<TlsComplianceRecorder>>,
    mode: ServerVerifyMode,
}

impl PolicyServerCertVerifier {
    /// Compose over a verifying delegate (`WebPkiServerVerifier` or
    /// `SanCheckingVerifier`), excluding blocked trust anchors from `raw_roots`.
    pub fn verified(
        inner: Arc<dyn ServerCertVerifier>,
        raw_roots: &RootCertStore,
        enforce: Arc<CompiledRuleSet>,
    ) -> Self {
        let (compliant_store, _excluded) = enforce.filter_root_store(raw_roots);
        Self {
            inner,
            enforce: Some(enforce),
            audit_rule_set: None,
            recorder: None,
            mode: ServerVerifyMode::Verified {
                compliant_anchors: compliant_store.roots,
                unfiltered_anchors: raw_roots.roots.clone(),
            },
        }
    }

    /// Compose an audit-only `PolicyServerCertVerifier` (`enforce: None`) over a
    /// verifying delegate. Retains unfiltered `raw_roots` for path-aware
    /// auditing and never rejects handshakes.
    pub fn audit_only_verified(
        inner: Arc<dyn ServerCertVerifier>,
        raw_roots: &RootCertStore,
        audit: Arc<CompiledRuleSet>,
        recorder: Arc<TlsComplianceRecorder>,
    ) -> Self {
        Self {
            inner,
            enforce: None,
            audit_rule_set: Some(audit),
            recorder: Some(recorder),
            mode: ServerVerifyMode::Verified {
                compliant_anchors: raw_roots.roots.clone(),
                unfiltered_anchors: raw_roots.roots.clone(),
            },
        }
    }

    /// Build a policy-enforcing verifier for `upstream_tls` backends without a
    /// `BackendTLSPolicy` (`verify_cert == false`). Verifies handshake signatures
    /// once against the policy-filtered `WebPkiSupportedAlgorithms`.
    pub fn with_no_chain_check(enforce: Arc<CompiledRuleSet>) -> Self {
        Self {
            inner: Arc::new(NoChainCheckVerifier::default()),
            enforce: Some(enforce),
            audit_rule_set: None,
            recorder: None,
            mode: ServerVerifyMode::NoChainCheck {
                skip_inner_sig_verify: true,
            },
        }
    }

    /// Compose over an arbitrary no-chain-check delegate for `upstream_tls`
    /// backends without a `BackendTLSPolicy`: enforces key exchange, handshake
    /// signature schemes, presented cert SPKIs, and the delegate's own checks.
    pub fn no_chain_check(
        inner: Arc<dyn ServerCertVerifier>,
        enforce: Arc<CompiledRuleSet>,
    ) -> Self {
        Self {
            inner,
            enforce: Some(enforce),
            audit_rule_set: None,
            recorder: None,
            mode: ServerVerifyMode::NoChainCheck {
                skip_inner_sig_verify: false,
            },
        }
    }

    /// Compose an audit-only `PolicyServerCertVerifier` (`enforce: None`) over a
    /// no-chain-check delegate ([`NoChainCheckVerifier`]). Never rejects handshakes.
    pub fn audit_only_no_chain_check(
        inner: Arc<dyn ServerCertVerifier>,
        audit: Arc<CompiledRuleSet>,
        recorder: Arc<TlsComplianceRecorder>,
    ) -> Self {
        Self {
            inner,
            enforce: None,
            audit_rule_set: Some(audit),
            recorder: Some(recorder),
            mode: ServerVerifyMode::NoChainCheck {
                skip_inner_sig_verify: false,
            },
        }
    }

    /// Attach optional `audit` evaluation (effective `enforce ∩ audit`) and
    /// compliance recorder. Audit callbacks never reject handshakes.
    pub fn with_audit(
        mut self,
        audit_rule_set: Option<Arc<CompiledRuleSet>>,
        recorder: Option<Arc<TlsComplianceRecorder>>,
    ) -> Self {
        self.audit_rule_set = audit_rule_set;
        self.recorder = recorder;
        self
    }

    /// Attach a compliance recorder (e.g. on enforce-only paths) so rejections
    /// emit `ComplianceAction::Rejected` violations.
    pub fn with_recorder(mut self, recorder: Option<Arc<TlsComplianceRecorder>>) -> Self {
        self.recorder = recorder;
        self
    }

    fn audit_ctx(&self) -> Option<AuditPathContext<'_>> {
        match (&self.audit_rule_set, &self.recorder) {
            (Some(audit), Some(recorder)) => Some(AuditPathContext {
                direction: TlsDirection::Backend,
                cert_reason: ViolationReason::BackendCertKey,
                audit,
                recorder,
            }),
            _ => None,
        }
    }

    fn reject_ctx(&self) -> Option<(TlsDirection, ViolationReason, &TlsComplianceRecorder)> {
        self.recorder.as_deref().map(|recorder| {
            (
                TlsDirection::Backend,
                ViolationReason::BackendCertKey,
                recorder,
            )
        })
    }
}

impl fmt::Debug for PolicyServerCertVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.mode {
            ServerVerifyMode::Verified {
                compliant_anchors,
                unfiltered_anchors,
            } => f
                .debug_struct("PolicyServerCertVerifier")
                .field("mode", &"verified")
                .field("has_enforce", &self.enforce.is_some())
                .field("compliant_anchor_count", &compliant_anchors.len())
                .field("unfiltered_anchor_count", &unfiltered_anchors.len())
                .field("has_audit", &self.audit_rule_set.is_some())
                .finish(),
            ServerVerifyMode::NoChainCheck {
                skip_inner_sig_verify,
            } => f
                .debug_struct("PolicyServerCertVerifier")
                .field("mode", &"no_chain_check")
                .field("has_enforce", &self.enforce.is_some())
                .field("skip_inner_sig_verify", skip_inner_sig_verify)
                .field("has_audit", &self.audit_rule_set.is_some())
                .finish(),
        }
    }
}

impl ServerCertVerifier for PolicyServerCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        match &self.mode {
            ServerVerifyMode::Verified {
                compliant_anchors,
                unfiltered_anchors,
            } => {
                match &self.enforce {
                    Some(enforce) => {
                        if let Err(inner_err) = self.inner.verify_server_cert(
                            end_entity,
                            intermediates,
                            server_name,
                            ocsp_response,
                            now,
                        ) {
                            // 1. Blocked leaf/intermediate SPKIs are always policy rejections.
                            check_chain_spkis_only(
                                end_entity,
                                intermediates,
                                enforce,
                                FailureReason::BackendCertKey,
                                self.reject_ctx(),
                            )?;
                            // 2. A chain that fails under compliant anchors/algs yet
                            //    validates without policy (e.g. blocked root anchor
                            //    excluded from `inner`) is a policy rejection. Compliant
                            //    chains that fail solely due to hostname or required-SAN
                            //    mismatches stay ordinary non-policy errors.
                            if !chain_valid_with_policy(
                                end_entity,
                                intermediates,
                                now,
                                compliant_anchors,
                                enforce.webpki_algs.all,
                                webpki::KeyUsage::server_auth(),
                            ) && let Some(unfiltered_anchor_alg) =
                                verified_anchor_key_alg_without_policy(
                                    end_entity,
                                    intermediates,
                                    now,
                                    unfiltered_anchors,
                                    webpki::KeyUsage::server_auth(),
                                )
                            {
                                let reason = (!chain_valid_without_policy(
                                    end_entity,
                                    intermediates,
                                    now,
                                    compliant_anchors,
                                    webpki::KeyUsage::server_auth(),
                                ))
                                .then_some(FailureReason::TrustAnchorKey);
                                if reason == Some(FailureReason::TrustAnchorKey) {
                                    record_rejected_trust_anchor_violation(
                                        self.reject_ctx(),
                                        unfiltered_anchor_alg.as_ref(),
                                        end_entity,
                                    );
                                }
                                return Err(policy_cert_tls_error(
                                    reason,
                                    format!(
                                        "certificate chain rejected by TLS crypto policy: {inner_err}"
                                    ),
                                ));
                            }
                            // 3. Ordinary trust/expiry/hostname/SAN errors stay non-policy errors.
                            return Err(inner_err);
                        }
                        if let Err(failure) = verify_path_policy(
                            end_entity,
                            intermediates,
                            now,
                            enforce,
                            compliant_anchors,
                            webpki::KeyUsage::server_auth(),
                            PathPolicyContext {
                                direction: TlsDirection::Backend,
                                cert_failure: FailureReason::BackendCertKey,
                                cert_reason: ViolationReason::BackendCertKey,
                                audit: self.audit_ctx(),
                            },
                        ) {
                            if let (Some(recorder), Some(ev)) =
                                (&self.recorder, failure.violation.as_deref())
                            {
                                recorder.record_violation(ev);
                            }
                            return Err(reclassify_filtered_anchor_error(
                                failure.err,
                                end_entity,
                                intermediates,
                                now,
                                compliant_anchors,
                                unfiltered_anchors,
                                None,
                                self.reject_ctx(),
                                webpki::KeyUsage::server_auth(),
                            ));
                        }
                    }
                    None => {
                        self.inner.verify_server_cert(
                            end_entity,
                            intermediates,
                            server_name,
                            ocsp_response,
                            now,
                        )?;
                        if let Some(ctx) = self.audit_ctx() {
                            audit_verified_path_only(
                                end_entity,
                                intermediates,
                                now,
                                unfiltered_anchors,
                                webpki::KeyUsage::server_auth(),
                                FailureReason::BackendCertKey,
                                ctx,
                            );
                        }
                    }
                }
                Ok(ServerCertVerified::assertion())
            }
            ServerVerifyMode::NoChainCheck { .. } => {
                self.inner.verify_server_cert(
                    end_entity,
                    intermediates,
                    server_name,
                    ocsp_response,
                    now,
                )?;
                if let Some(enforce) = &self.enforce {
                    check_chain_spkis_only(
                        end_entity,
                        intermediates,
                        enforce,
                        FailureReason::BackendCertKey,
                        self.reject_ctx(),
                    )?;
                }
                if let Some(ctx) = self.audit_ctx() {
                    audit_chain_spkis_only(end_entity, intermediates, ctx);
                }
                Ok(ServerCertVerified::assertion())
            }
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        let valid = match &self.enforce {
            Some(enforce) => {
                check_handshake_scheme_and_spki(
                    cert,
                    dss.scheme,
                    enforce,
                    FailureReason::BackendCertKey,
                    self.reject_ctx(),
                )?;
                let valid = rustls::crypto::verify_tls12_signature(
                    message,
                    cert,
                    dss,
                    &enforce.webpki_algs,
                )?;
                if matches!(
                    self.mode,
                    ServerVerifyMode::NoChainCheck {
                        skip_inner_sig_verify: true
                    }
                ) {
                    valid
                } else {
                    self.inner.verify_tls12_signature(message, cert, dss)?
                }
            }
            None => self.inner.verify_tls12_signature(message, cert, dss)?,
        };
        if let (Some(audit), Some(recorder)) = (&self.audit_rule_set, &self.recorder) {
            audit_handshake_scheme(cert, dss.scheme, TlsDirection::Backend, audit, recorder);
        }
        Ok(valid)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        let valid = match &self.enforce {
            Some(enforce) => {
                check_handshake_scheme_and_spki(
                    cert,
                    dss.scheme,
                    enforce,
                    FailureReason::BackendCertKey,
                    self.reject_ctx(),
                )?;
                let valid = rustls::crypto::verify_tls13_signature(
                    message,
                    cert,
                    dss,
                    &enforce.webpki_algs,
                )?;
                if matches!(
                    self.mode,
                    ServerVerifyMode::NoChainCheck {
                        skip_inner_sig_verify: true
                    }
                ) {
                    valid
                } else {
                    self.inner.verify_tls13_signature(message, cert, dss)?
                }
            }
            None => self.inner.verify_tls13_signature(message, cert, dss)?,
        };
        if let (Some(audit), Some(recorder)) = (&self.audit_rule_set, &self.recorder) {
            audit_handshake_scheme(cert, dss.scheme, TlsDirection::Backend, audit, recorder);
        }
        Ok(valid)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        match &self.enforce {
            Some(enforce) => self
                .inner
                .supported_verify_schemes()
                .into_iter()
                .filter(|s| enforce.allows_scheme(*s))
                .collect(),
            None => self.inner.supported_verify_schemes(),
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
        KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384, PKCS_ED25519,
        SignatureAlgorithm as RcgenSigAlg,
    };
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{PrivateKeyDer, ServerName};
    use rustls::server::WebPkiClientVerifier;
    use rustls::{ClientConfig, NamedGroup, ServerConfig};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio_rustls::{TlsAcceptor, TlsConnector};

    struct TestCert {
        cert_der: CertificateDer<'static>,
        key_der: PrivateKeyDer<'static>,
    }

    struct TestCa {
        params: CertificateParams,
        key: KeyPair,
        cert_der: CertificateDer<'static>,
    }

    impl TestCa {
        fn new(cn: &str, sig_alg: &'static RcgenSigAlg) -> Self {
            let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params.distinguished_name.push(DnType::CommonName, cn);
            let key = KeyPair::generate_for(sig_alg).unwrap();
            let cert = params.self_signed(&key).unwrap();
            Self {
                params,
                key,
                cert_der: cert.der().clone().into_owned(),
            }
        }

        fn issue_intermediate(
            &self,
            cn: &str,
            sig_alg: &'static RcgenSigAlg,
        ) -> (CertificateDer<'static>, TestCa) {
            let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params.distinguished_name.push(DnType::CommonName, cn);
            let key = KeyPair::generate_for(sig_alg).unwrap();
            let issuer = Issuer::new(self.params.clone(), &self.key);
            let cert = params.signed_by(&key, &issuer).unwrap();
            let der = cert.der().clone().into_owned();
            (
                der.clone(),
                TestCa {
                    params,
                    key,
                    cert_der: der,
                },
            )
        }

        fn issue_leaf(
            &self,
            cn: &str,
            sig_alg: &'static RcgenSigAlg,
            client_auth: bool,
        ) -> TestCert {
            let mut params = CertificateParams::new(vec![cn.to_string()]).unwrap();
            params.distinguished_name.push(DnType::CommonName, cn);
            params.extended_key_usages = vec![if client_auth {
                ExtendedKeyUsagePurpose::ClientAuth
            } else {
                ExtendedKeyUsagePurpose::ServerAuth
            }];
            let key = KeyPair::generate_for(sig_alg).unwrap();
            let issuer = Issuer::new(self.params.clone(), &self.key);
            let cert = params.signed_by(&key, &issuer).unwrap();
            TestCert {
                cert_der: cert.der().clone().into_owned(),
                key_der: PrivateKeyDer::from_pem_slice(key.serialize_pem().as_bytes()).unwrap(),
            }
        }

        fn issue_expired_leaf(
            &self,
            cn: &str,
            sig_alg: &'static RcgenSigAlg,
            client_auth: bool,
        ) -> TestCert {
            let mut params = CertificateParams::new(vec![cn.to_string()]).unwrap();
            params.distinguished_name.push(DnType::CommonName, cn);
            params.not_before = rcgen::date_time_ymd(2020, 1, 1);
            params.not_after = rcgen::date_time_ymd(2021, 1, 1);
            params.extended_key_usages = vec![if client_auth {
                ExtendedKeyUsagePurpose::ClientAuth
            } else {
                ExtendedKeyUsagePurpose::ServerAuth
            }];
            let key = KeyPair::generate_for(sig_alg).unwrap();
            let issuer = Issuer::new(self.params.clone(), &self.key);
            let cert = params.signed_by(&key, &issuer).unwrap();
            TestCert {
                cert_der: cert.der().clone().into_owned(),
                key_der: PrivateKeyDer::from_pem_slice(key.serialize_pem().as_bytes()).unwrap(),
            }
        }
    }

    fn issue_rsa_self_signed(bits: u32, cn: &str) -> TestCert {
        use std::process::Command;
        let dir = std::env::temp_dir().join(format!(
            "minkgw-rsa-test-{}-{}-{}",
            std::process::id(),
            bits,
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let key_path = dir.join("key.pem");
        let cert_path = dir.join("cert.pem");
        let status = Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                &format!("rsa:{bits}"),
                "-keyout",
                key_path.to_str().unwrap(),
                "-out",
                cert_path.to_str().unwrap(),
                "-days",
                "1",
                "-nodes",
                "-subj",
                &format!("/CN={cn}"),
                "-addext",
                &format!("subjectAltName=DNS:{cn}"),
            ])
            .status()
            .expect("openssl is installed");
        assert!(status.success(), "openssl req failed for rsa:{bits}");
        let cert_pem = std::fs::read(&cert_path).unwrap();
        let key_pem = std::fs::read(&key_path).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        let cert_der = CertificateDer::from_pem_slice(&cert_pem).unwrap();
        let key_der = PrivateKeyDer::from_pem_slice(&key_pem).unwrap();
        TestCert { cert_der, key_der }
    }

    fn root_store(certs: &[CertificateDer<'static>]) -> RootCertStore {
        let mut store = RootCertStore::empty();
        for cert in certs {
            store.add(cert.clone()).unwrap();
        }
        store
    }

    fn signing_key(key_der: &PrivateKeyDer<'static>) -> Arc<dyn SigningKey> {
        rustls::crypto::aws_lc_rs::sign::any_supported_type(key_der).unwrap()
    }

    fn p256_blocked_rule_set() -> TlsCryptoRuleSet {
        TlsCryptoRuleSet {
            min_tls_version: "TLS1_2".to_string(),
            blocked_key_algorithms: vec!["P-256".to_string()],
            ..Default::default()
        }
    }

    async fn run_duplex_handshake(
        server_config: Arc<ServerConfig>,
        client_config: Arc<ClientConfig>,
        server_name: &str,
    ) -> (Result<bool, String>, Result<(), String>) {
        let (server_io, client_io) = tokio::io::duplex(64 * 1024);
        let acceptor = TlsAcceptor::from(server_config);
        let connector = TlsConnector::from(client_config);
        let name = ServerName::try_from(server_name.to_string()).unwrap();

        let server_task = tokio::spawn(async move {
            match acceptor.accept(server_io).await {
                Ok(mut stream) => {
                    let saw_client_cert = stream
                        .get_ref()
                        .1
                        .peer_certificates()
                        .is_some_and(|c| !c.is_empty());
                    let _ = stream.write_all(b"ok").await;
                    let _ = stream.shutdown().await;
                    Ok(saw_client_cert)
                }
                Err(e) => Err(e.to_string()),
            }
        });

        let client_res = match connector.connect(name, client_io).await {
            Ok(mut stream) => {
                let mut buf = [0u8; 2];
                match stream.read_exact(&mut buf).await {
                    Ok(_) => Ok(()),
                    Err(e) => Err(e.to_string()),
                }
            }
            Err(e) => Err(e.to_string()),
        };

        let server_res = server_task.await.unwrap();
        (server_res, client_res)
    }

    #[test]
    fn kx_groups_preserve_user_order_and_drop_hybrid_when_component_blocked() {
        let ordered = CompiledRuleSet::compile(&TlsCryptoRuleSet {
            kx_groups: vec![
                "X25519MLKEM768".to_string(),
                "X25519".to_string(),
                "secp384r1".to_string(),
            ],
            ..Default::default()
        })
        .unwrap();
        let names: Vec<NamedGroup> = ordered
            .provider
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect();
        assert_eq!(
            names,
            vec![
                NamedGroup::X25519MLKEM768,
                NamedGroup::X25519,
                NamedGroup::secp384r1
            ]
        );

        let x25519_blocked = CompiledRuleSet::compile(&TlsCryptoRuleSet {
            kx_groups: vec![
                "X25519MLKEM768".to_string(),
                "X25519".to_string(),
                "secp384r1".to_string(),
            ],
            blocked_key_algorithms: vec!["X25519".to_string()],
            ..Default::default()
        })
        .unwrap();
        let names: Vec<NamedGroup> = x25519_blocked
            .provider
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect();
        assert_eq!(names, vec![NamedGroup::secp384r1]);

        let mlkem_blocked = CompiledRuleSet::compile(&TlsCryptoRuleSet {
            kx_groups: vec!["X25519MLKEM768".to_string(), "X25519".to_string()],
            blocked_key_algorithms: vec!["MLKEM768".to_string()],
            ..Default::default()
        })
        .unwrap();
        let names: Vec<NamedGroup> = mlkem_blocked
            .provider
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect();
        assert_eq!(names, vec![NamedGroup::X25519]);
    }

    #[tokio::test]
    async fn compile_from_proto_intersects_enforce_and_audit_and_handles_exemptions() {
        let policy = GatewayTlsCryptoPolicy {
            gateway_namespace: "infra".to_string(),
            gateway_name: "edge".to_string(),
            enforce: Some(TlsCryptoRuleSet {
                min_tls_version: "TLS1_3".to_string(),
                blocked_key_algorithms: vec!["P-256".to_string()],
                min_rsa_bits: 2048,
                kx_groups: vec!["X25519MLKEM768".to_string(), "X25519".to_string()],
                exempt_frontend: false,
                exempt_backend: true,
                ..Default::default()
            }),
            audit: Some(TlsCryptoRuleSet {
                min_tls_version: "TLS1_2".to_string(),
                blocked_key_algorithms: vec!["RSA".to_string()],
                min_rsa_bits: 3072,
                kx_groups: vec!["X25519".to_string(), "secp384r1".to_string()],
                exempt_frontend: false,
                exempt_backend: false,
                ..Default::default()
            }),
            enforce_policy_digest: "1111222233334444".to_string(),
            audit_policy_digest: "aaaabbbbccccdddd".to_string(),
        };

        let compiled = CompiledTlsPolicy::compile_from_proto(&policy).unwrap();
        assert!(!compiled.is_empty());
        assert_eq!(compiled.enforce_digest, "1111222233334444");
        assert_eq!(compiled.audit_digest, "aaaabbbbccccdddd");

        // Backend exempt from enforce -> enforce_backend is None, audit_backend uses raw audit.
        assert!(compiled.enforce_backend.is_none());
        let ab = compiled.audit_backend.as_ref().unwrap();
        assert_eq!(ab.rule_set.blocked_key_algorithms, vec!["RSA"]);
        assert_eq!(ab.rule_set.min_tls_version, "TLS1_2");

        // Frontend has both -> audit_frontend is enforce ∩ audit.
        let ef = compiled.enforce_frontend.as_ref().unwrap();
        assert_eq!(ef.protocol_versions, &[&rustls::version::TLS13]);
        assert!(
            ef.provider
                .cipher_suites
                .iter()
                .all(|s| s.version() == &rustls::version::TLS13),
            "minTlsVersion: 1.3 must exclude all TLS 1.2 cipher suites"
        );
        let p384_ca = TestCa::new("TLS13 CA", &PKCS_ECDSA_P384_SHA384);
        let p384_srv = p384_ca.issue_leaf("localhost", &PKCS_ECDSA_P384_SHA384, false);
        let tls13_server = Arc::new(
            ServerConfig::builder_with_provider(Arc::clone(&ef.provider))
                .with_protocol_versions(ef.protocol_versions)
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![p384_srv.cert_der], p384_srv.key_der)
                .unwrap(),
        );
        let tls12_client = Arc::new(
            ClientConfig::builder_with_provider(crate::tls::crypto_provider())
                .with_protocol_versions(&[&rustls::version::TLS12])
                .unwrap()
                .with_root_certificates(root_store(&[p384_ca.cert_der]))
                .with_no_client_auth(),
        );
        let (srv, cli) = run_duplex_handshake(tls13_server, tls12_client, "localhost").await;
        assert!(
            srv.is_err() && cli.is_err(),
            "TLS 1.3-only enforce policy must reject TLS 1.2 handshake"
        );
        let af = compiled.audit_frontend.as_ref().unwrap();
        assert_eq!(af.rule_set.min_tls_version, "TLS1_3");
        assert_eq!(af.rule_set.blocked_key_algorithms, vec!["P-256", "RSA"]);
        assert_eq!(af.rule_set.min_rsa_bits, 3072);
        assert_eq!(af.rule_set.kx_groups, vec!["X25519"]);

        // Equality matches identical compiled policies.
        let compiled2 = CompiledTlsPolicy::compile_from_proto(&policy).unwrap();
        assert_eq!(compiled, compiled2);

        // Missing digest fails closed.
        let mut missing_digest = policy;
        missing_digest.enforce_policy_digest.clear();
        assert!(CompiledTlsPolicy::compile_from_proto(&missing_digest).is_err());

        // Empty proto yields empty policy with default sentinels.
        let empty =
            CompiledTlsPolicy::compile_from_proto(&GatewayTlsCryptoPolicy::default()).unwrap();
        assert!(empty.is_empty());
        assert_eq!(empty.enforce_digest, DIGEST_DEFAULT);
        assert_eq!(empty.audit_digest, DIGEST_NONE);
    }

    #[test]
    fn cert_key_info_classifies_chain_and_flags_blocked_intermediates() {
        let root = TestCa::new("P384 Root", &PKCS_ECDSA_P384_SHA384);
        let (inter_p256, inter_ca) = root.issue_intermediate("P256 Inter", &PKCS_ECDSA_P256_SHA256);
        let leaf = inter_ca.issue_leaf("app.example.com", &PKCS_ECDSA_P384_SHA384, false);

        let info = CertKeyInfo::from_chain_der(&[leaf.cert_der, inter_p256]).unwrap();
        assert_eq!(info.leaf, CertKeyAlgorithm::P384);
        assert_eq!(info.intermediates, vec![CertKeyAlgorithm::P256]);

        let enforce = CompiledRuleSet::compile(&p256_blocked_rule_set()).unwrap();
        assert_eq!(info.first_blocked_by(&enforce).as_deref(), Some("P-256"));
        assert!(CertKeyInfo::from_chain_der(&[]).is_err());
    }

    #[test]
    fn min_rsa_bits_rejects_2048_and_allows_3072_and_4096() {
        let rsa2048 = issue_rsa_self_signed(2048, "rsa2048.local");
        let rsa3072 = issue_rsa_self_signed(3072, "rsa3072.local");
        let rsa4096 = issue_rsa_self_signed(4096, "rsa4096.local");

        let enforce = Arc::new(
            CompiledRuleSet::compile(&TlsCryptoRuleSet {
                min_rsa_bits: 3072,
                ..Default::default()
            })
            .unwrap(),
        );

        let verifier = PolicyServerCertVerifier::no_chain_check(
            Arc::new(NoChainCheckVerifier::default()),
            Arc::clone(&enforce),
        );
        let name = ServerName::try_from("rsa.local".to_string()).unwrap();
        let now = UnixTime::now();

        assert!(
            verifier
                .verify_server_cert(&rsa2048.cert_der, &[], &name, &[], now)
                .is_err()
        );
        assert!(
            verifier
                .verify_server_cert(&rsa3072.cert_der, &[], &name, &[], now)
                .is_ok()
        );
        assert!(
            verifier
                .verify_server_cert(&rsa4096.cert_der, &[], &name, &[], now)
                .is_ok()
        );

        // Also check RSA-4096 trust anchor wrapping (> 512 bytes, 0x82 DER length encoding).
        let store4096 = root_store(std::slice::from_ref(&rsa4096.cert_der));
        let (compliant, excluded) = enforce.filter_root_store(&store4096);
        assert_eq!(compliant.roots.len(), 1);
        assert_eq!(excluded, 0);

        let store2048 = root_store(std::slice::from_ref(&rsa2048.cert_der));
        let (compliant, excluded) = enforce.filter_root_store(&store2048);
        assert_eq!(compliant.roots.len(), 0);
        assert_eq!(excluded, 1);
    }

    #[tokio::test]
    async fn tls12_ecdsa_curve_binding_rejects_p256_key_with_p384_scheme() {
        use rustls::client::ResolvesClientCert;
        use rustls::sign::CertifiedKey;
        use std::io::Write as _;
        use std::process::{Command, Stdio};

        #[derive(Debug)]
        struct P256ClaimsP384Key {
            key_pem: String,
        }

        impl SigningKey for P256ClaimsP384Key {
            fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
                offered
                    .contains(&SignatureScheme::ECDSA_NISTP384_SHA384)
                    .then(|| {
                        Box::new(P256ClaimsP384Signer {
                            key_pem: self.key_pem.clone(),
                        }) as Box<dyn Signer>
                    })
            }

            fn algorithm(&self) -> SignatureAlgorithm {
                SignatureAlgorithm::ECDSA
            }
        }

        #[derive(Debug)]
        struct P256ClaimsP384Signer {
            key_pem: String,
        }

        impl Signer for P256ClaimsP384Signer {
            fn sign(&self, message: &[u8]) -> Result<Vec<u8>, TlsError> {
                let dir = std::env::temp_dir().join(format!(
                    "minkgw-p256-sha384-{}-{}",
                    std::process::id(),
                    rand::random::<u32>()
                ));
                std::fs::create_dir_all(&dir).unwrap();
                let key_path = dir.join("key.pem");
                std::fs::write(&key_path, &self.key_pem).unwrap();
                let mut child = Command::new("openssl")
                    .args(["dgst", "-sha384", "-sign", key_path.to_str().unwrap()])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .spawn()
                    .expect("openssl is installed");
                child.stdin.take().unwrap().write_all(message).unwrap();
                let out = child.wait_with_output().unwrap();
                let _ = std::fs::remove_dir_all(&dir);
                assert!(
                    out.status.success(),
                    "openssl dgst failed: {:?}",
                    out.stderr
                );
                Ok(out.stdout)
            }

            fn scheme(&self) -> SignatureScheme {
                SignatureScheme::ECDSA_NISTP384_SHA384
            }
        }

        #[derive(Debug)]
        struct FixedClientCert(Arc<CertifiedKey>);

        impl ResolvesClientCert for FixedClientCert {
            fn resolve(
                &self,
                _root_hint_subjects: &[&[u8]],
                _sigschemes: &[SignatureScheme],
            ) -> Option<Arc<CertifiedKey>> {
                Some(Arc::clone(&self.0))
            }

            fn has_certs(&self) -> bool {
                true
            }
        }

        #[derive(Debug)]
        struct RawMappingCheckVerifier {
            inner: Arc<dyn ClientCertVerifier>,
            webpki_algs: WebPkiSupportedAlgorithms,
            saw_sig: Arc<AtomicBool>,
        }

        impl ClientCertVerifier for RawMappingCheckVerifier {
            fn root_hint_subjects(&self) -> &[DistinguishedName] {
                self.inner.root_hint_subjects()
            }

            fn verify_client_cert(
                &self,
                end_entity: &CertificateDer<'_>,
                intermediates: &[CertificateDer<'_>],
                now: UnixTime,
            ) -> Result<ClientCertVerified, TlsError> {
                self.inner
                    .verify_client_cert(end_entity, intermediates, now)
            }

            fn verify_tls12_signature(
                &self,
                message: &[u8],
                cert: &CertificateDer<'_>,
                dss: &DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, TlsError> {
                self.saw_sig.store(true, Ordering::Release);
                rustls::crypto::verify_tls12_signature(message, cert, dss, &self.webpki_algs)
            }

            fn verify_tls13_signature(
                &self,
                message: &[u8],
                cert: &CertificateDer<'_>,
                dss: &DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, TlsError> {
                self.inner.verify_tls13_signature(message, cert, dss)
            }

            fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
                self.webpki_algs.supported_schemes()
            }
        }

        let ca = TestCa::new("P384 CA", &PKCS_ECDSA_P384_SHA384);
        let server_leaf = ca.issue_leaf("localhost", &PKCS_ECDSA_P384_SHA384, false);
        let p384_client = ca.issue_leaf("p384.local", &PKCS_ECDSA_P384_SHA384, true);

        let mut p256_params = CertificateParams::new(vec!["p256.local".to_string()]).unwrap();
        p256_params
            .distinguished_name
            .push(DnType::CommonName, "p256.local");
        p256_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let p256_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let p256_cert = p256_params
            .signed_by(&p256_key, &Issuer::new(ca.params.clone(), &ca.key))
            .unwrap();
        let p256_ck = Arc::new(CertifiedKey::new(
            vec![p256_cert.der().clone().into_owned()],
            Arc::new(P256ClaimsP384Key {
                key_pem: p256_key.serialize_pem(),
            }),
        ));

        let enforce = Arc::new(CompiledRuleSet::compile(&p256_blocked_rule_set()).unwrap());

        // Structural guarantee: ECDSA_NISTP384_SHA384 mapping must contain zero P-256 algs.
        let p384_entry = enforce
            .webpki_algs
            .mapping
            .iter()
            .find(|(s, _)| *s == SignatureScheme::ECDSA_NISTP384_SHA384)
            .unwrap();
        assert!(!p384_entry.1.is_empty());
        for alg in p384_entry.1 {
            assert_ne!(alg.public_key_alg_id(), alg_id::ECDSA_P256);
        }

        let roots = Arc::new(root_store(std::slice::from_ref(&ca.cert_der)));
        let spoof_client = Arc::new(
            ClientConfig::builder_with_provider(crate::tls::crypto_provider())
                .with_protocol_versions(&[&rustls::version::TLS12])
                .unwrap()
                .with_root_certificates(Arc::clone(&roots))
                .with_client_cert_resolver(Arc::new(FixedClientCert(p256_ck))),
        );

        // Baseline: stock TLS 1.2 verifier ACCEPTS P-256 claiming ECDSA_NISTP384_SHA384.
        let stock_verifier = WebPkiClientVerifier::builder_with_provider(
            Arc::clone(&roots),
            crate::tls::crypto_provider(),
        )
        .build()
        .unwrap();
        let stock_server = Arc::new(
            ServerConfig::builder_with_provider(crate::tls::crypto_provider())
                .with_protocol_versions(&[&rustls::version::TLS12])
                .unwrap()
                .with_client_cert_verifier(Arc::clone(&stock_verifier))
                .with_single_cert(
                    vec![server_leaf.cert_der.clone()],
                    server_leaf.key_der.clone_key(),
                )
                .unwrap(),
        );
        let (srv, cli) =
            run_duplex_handshake(stock_server, Arc::clone(&spoof_client), "localhost").await;
        assert_eq!(
            srv,
            Ok(true),
            "stock TLS 1.2 accepts P-256 with P-384 scheme"
        );
        assert!(cli.is_ok());

        // Filtered webpki_algs alone (without SPKI pre-check) REJECTS it.
        let saw_sig = Arc::new(AtomicBool::new(false));
        let raw_mapping_verifier = Arc::new(RawMappingCheckVerifier {
            inner: Arc::clone(&stock_verifier),
            webpki_algs: enforce.webpki_algs,
            saw_sig: Arc::clone(&saw_sig),
        });
        let raw_mapping_server = Arc::new(
            ServerConfig::builder_with_provider(Arc::clone(&enforce.provider))
                .with_protocol_versions(&[&rustls::version::TLS12])
                .unwrap()
                .with_client_cert_verifier(raw_mapping_verifier)
                .with_single_cert(
                    vec![server_leaf.cert_der.clone()],
                    server_leaf.key_der.clone_key(),
                )
                .unwrap(),
        );
        let (srv, cli) =
            run_duplex_handshake(raw_mapping_server, Arc::clone(&spoof_client), "localhost").await;
        assert!(
            srv.is_err() && cli.is_err(),
            "filtered webpki_algs must reject"
        );
        assert!(saw_sig.load(Ordering::Acquire));

        // Full PolicyClientCertVerifier REJECTS P-256 claiming ECDSA_NISTP384_SHA384...
        let policy_verifier = Arc::new(PolicyClientCertVerifier::from_root_store(
            stock_verifier,
            &roots,
            Arc::clone(&enforce),
            false,
        ));
        let policy_server = Arc::new(
            ServerConfig::builder_with_provider(Arc::clone(&enforce.provider))
                .with_protocol_versions(&[&rustls::version::TLS12])
                .unwrap()
                .with_client_cert_verifier(policy_verifier)
                .with_single_cert(vec![server_leaf.cert_der], server_leaf.key_der)
                .unwrap(),
        );
        let (srv, cli) =
            run_duplex_handshake(Arc::clone(&policy_server), spoof_client, "localhost").await;
        assert!(srv.is_err() && cli.is_err(), "policy verifier must reject");

        // ...while a genuine P-384 client succeeds over TLS 1.2!
        let p384_client_cfg = Arc::new(
            ClientConfig::builder_with_provider(Arc::clone(&enforce.provider))
                .with_protocol_versions(&[&rustls::version::TLS12])
                .unwrap()
                .with_root_certificates(roots)
                .with_client_auth_cert(vec![p384_client.cert_der], p384_client.key_der)
                .unwrap(),
        );
        let (srv, cli) = run_duplex_handshake(policy_server, p384_client_cfg, "localhost").await;
        assert_eq!(srv, Ok(true));
        assert!(cli.is_ok());
    }

    #[test]
    fn omitted_p256_root_ca_and_cross_signed_alternate_chain() {
        // Scenario 1: P-384 leaf signed directly by a P-256 root CA.
        let p256_root = TestCa::new("P256 Root", &PKCS_ECDSA_P256_SHA256);
        let p384_leaf_under_p256 =
            p256_root.issue_leaf("svc.local", &PKCS_ECDSA_P384_SHA384, false);

        let enforce = Arc::new(CompiledRuleSet::compile(&p256_blocked_rule_set()).unwrap());
        let raw_roots = root_store(std::slice::from_ref(&p256_root.cert_der));
        let inner = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(raw_roots.clone()),
            crate::tls::crypto_provider(),
        )
        .build()
        .unwrap();
        let verifier = PolicyServerCertVerifier::verified(inner, &raw_roots, Arc::clone(&enforce));
        let name = ServerName::try_from("svc.local".to_string()).unwrap();
        assert!(
            verifier
                .verify_server_cert(
                    &p384_leaf_under_p256.cert_der,
                    &[],
                    &name,
                    &[],
                    UnixTime::now()
                )
                .is_err(),
            "P-384 leaf chaining only to a P-256 root CA must be rejected"
        );

        // Scenario 2: Cross-signed intermediate — same key pair issued by both a
        // P-256 root CA and a P-384 root CA. Compliant path succeeds!
        let p384_root = TestCa::new("P384 Root", &PKCS_ECDSA_P384_SHA384);
        let mut inter_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        inter_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        inter_params
            .distinguished_name
            .push(DnType::CommonName, "Cross Inter");
        let inter_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
        let inter_by_p256 = inter_params
            .signed_by(
                &inter_key,
                &Issuer::new(p256_root.params.clone(), &p256_root.key),
            )
            .unwrap();
        let inter_by_p384 = inter_params
            .signed_by(
                &inter_key,
                &Issuer::new(p384_root.params.clone(), &p384_root.key),
            )
            .unwrap();
        let inter_ca = TestCa {
            params: inter_params,
            key: inter_key,
            cert_der: inter_by_p384.der().clone().into_owned(),
        };
        let leaf = inter_ca.issue_leaf("cross.local", &PKCS_ECDSA_P384_SHA384, false);

        let both_roots = root_store(&[p256_root.cert_der.clone(), p384_root.cert_der.clone()]);
        let inner = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(both_roots.clone()),
            crate::tls::crypto_provider(),
        )
        .build()
        .unwrap();
        let verifier = PolicyServerCertVerifier::verified(inner, &both_roots, Arc::clone(&enforce));
        let cross_name = ServerName::try_from("cross.local".to_string()).unwrap();
        assert!(
            verifier
                .verify_server_cert(
                    &leaf.cert_der,
                    &[
                        inter_by_p256.der().clone().into_owned(),
                        inter_by_p384.der().clone().into_owned(),
                    ],
                    &cross_name,
                    &[],
                    UnixTime::now(),
                )
                .is_ok(),
            "compliant cross-signed alternate chain must succeed"
        );
    }

    #[test]
    fn policy_signing_key_rejects_disallowed_schemes_and_sets_withheld_flag() {
        let p256_ca = TestCa::new("P256", &PKCS_ECDSA_P256_SHA256);
        let p256_leaf = p256_ca.issue_leaf("client.local", &PKCS_ECDSA_P256_SHA256, true);
        let ed_ca = TestCa::new("Ed", &PKCS_ED25519);
        let ed_leaf = ed_ca.issue_leaf("client.local", &PKCS_ED25519, true);

        let enforce = CompiledRuleSet::compile(&p256_blocked_rule_set()).unwrap();
        let flag = Arc::new(AtomicBool::new(false));
        let p256_policy_key = PolicySigningKey::new(
            signing_key(&p256_leaf.key_der),
            &enforce,
            Some(Arc::clone(&flag)),
        );
        // Only P-256 offered -> filtered empty -> None + flag set.
        assert!(
            p256_policy_key
                .choose_scheme(&[SignatureScheme::ECDSA_NISTP256_SHA256])
                .is_none()
        );
        assert!(flag.load(Ordering::Acquire));

        // Permitted scheme offered, but P-256 key cannot sign with P-384 scheme -> None + flag set.
        let flag2 = Arc::new(AtomicBool::new(false));
        let p256_policy_key2 = p256_policy_key.with_client_identity_withheld(Arc::clone(&flag2));
        assert!(
            p256_policy_key2
                .choose_scheme(&[SignatureScheme::ECDSA_NISTP384_SHA384])
                .is_none()
        );
        assert!(flag2.load(Ordering::Acquire));

        // Ed25519 succeeds and leaves flag false.
        let flag3 = Arc::new(AtomicBool::new(false));
        let ed_policy_key = PolicySigningKey::new(
            signing_key(&ed_leaf.key_der),
            &enforce,
            Some(Arc::clone(&flag3)),
        );
        assert!(
            ed_policy_key
                .choose_scheme(&[
                    SignatureScheme::ECDSA_NISTP256_SHA256,
                    SignatureScheme::ED25519
                ])
                .is_some()
        );
        assert!(!flag3.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn allow_insecure_fallback_both_outcomes_and_untrusted_p256_rejected() {
        let p384_ca = TestCa::new("P384 CA", &PKCS_ECDSA_P384_SHA384);
        let p256_ca = TestCa::new("P256 CA", &PKCS_ECDSA_P256_SHA256);
        let untrusted_p256_ca = TestCa::new("Untrusted P256 CA", &PKCS_ECDSA_P256_SHA256);
        let untrusted_p384_ca = TestCa::new("Untrusted P384 CA", &PKCS_ECDSA_P384_SHA384);

        let server_leaf = p384_ca.issue_leaf("localhost", &PKCS_ECDSA_P384_SHA384, false);
        let p256_untrusted_client =
            untrusted_p256_ca.issue_leaf("c", &PKCS_ECDSA_P256_SHA256, true);
        let p384_expired_client = p384_ca.issue_expired_leaf("c", &PKCS_ECDSA_P384_SHA384, true);
        let p384_untrusted_client =
            untrusted_p384_ca.issue_leaf("c", &PKCS_ECDSA_P384_SHA384, true);
        let p384_under_trusted_p256 = p256_ca.issue_leaf("c", &PKCS_ECDSA_P384_SHA384, true);

        let enforce = Arc::new(CompiledRuleSet::compile(&p256_blocked_rule_set()).unwrap());
        let raw_roots = root_store(&[p384_ca.cert_der.clone(), p256_ca.cert_der.clone()]);
        let strict_inner = WebPkiClientVerifier::builder_with_provider(
            Arc::new(raw_roots.clone()),
            crate::tls::crypto_provider(),
        )
        .allow_unauthenticated()
        .build()
        .unwrap();
        let fallback_inner = Arc::new(crate::tls::InsecureFallbackVerifier {
            inner: strict_inner,
        });
        let verifier = Arc::new(PolicyClientCertVerifier::from_root_store(
            fallback_inner,
            &raw_roots,
            Arc::clone(&enforce),
            true,
        ));

        let server_config = Arc::new(
            ServerConfig::builder_with_provider(Arc::clone(&enforce.provider))
                .with_protocol_versions(enforce.protocol_versions)
                .unwrap()
                .with_client_cert_verifier(Arc::clone(&verifier) as Arc<dyn ClientCertVerifier>)
                .with_single_cert(
                    vec![server_leaf.cert_der.clone()],
                    server_leaf.key_der.clone_key(),
                )
                .unwrap(),
        );

        let client_roots = Arc::new(root_store(std::slice::from_ref(&p384_ca.cert_der)));

        // Outcome 1: no client cert sent -> accepted as anonymous.
        let anon_client = Arc::new(
            ClientConfig::builder_with_provider(crate::tls::crypto_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(Arc::clone(&client_roots))
                .with_no_client_auth(),
        );
        let (srv, cli) =
            run_duplex_handshake(Arc::clone(&server_config), anon_client, "localhost").await;
        assert_eq!(srv, Ok(false), "no cert should succeed as anonymous");
        assert!(cli.is_ok());

        // Outcome 2: P-256 client cert signed by an UNTRUSTED CA -> STILL REJECTED before fallback!
        // Direct verifier check guarantees rejection even for non-conforming stacks that ignore
        // CertificateRequest scheme filtering.
        let p256_err = verifier
            .verify_client_cert(&p256_untrusted_client.cert_der, &[], UnixTime::now())
            .expect_err(
                "untrusted P-256 client cert must be rejected even under AllowInsecureFallback",
            );
        assert_eq!(
            crate::tls_compliance::attribute_frontend_handshake_error(&p256_err, None, None, false),
            FailureReason::ClientCertKey
        );

        // Outcome 3: P-384 leaf signed by a TRUSTED P-256 CA -> fails only policy -> REJECTED!
        let anchor_err = verifier
            .verify_client_cert(&p384_under_trusted_p256.cert_der, &[], UnixTime::now())
            .expect_err("P-384 client cert chaining to blocked trusted P-256 CA must be rejected");
        assert_eq!(
            crate::tls_compliance::attribute_frontend_handshake_error(
                &anchor_err,
                None,
                None,
                false
            ),
            FailureReason::TrustAnchorKey
        );
        let io_anchor_err = std::io::Error::new(std::io::ErrorKind::InvalidData, anchor_err);
        assert_eq!(
            crate::tls_compliance::attribute_frontend_handshake_error(
                &io_anchor_err,
                None,
                None,
                false
            ),
            FailureReason::TrustAnchorKey
        );

        // Outcome 3b: Simulate an issuer-signature-only failure where `p384_ca`
        // remains in `compliant_anchors` (and passes stock verification) while
        // `enforce.webpki_algs.all` rejects the issuer's signature algorithm.
        // Attribution must NOT misclassify this as `TrustAnchorKey`.
        let ed25519_under_trusted_p384 = p384_ca.issue_leaf("c", &PKCS_ED25519, true);
        let base_default = CompiledRuleSet::compile(&TlsCryptoRuleSet::default()).unwrap();
        let issuer_sig_enforce = Arc::new(CompiledRuleSet {
            rule_set: base_default.rule_set,
            provider: base_default.provider,
            protocol_versions: base_default.protocol_versions,
            allowed_signature_schemes: base_default.allowed_signature_schemes,
            webpki_algs: WebPkiSupportedAlgorithms {
                all: &[],
                mapping: base_default.webpki_algs.mapping,
            },
            min_rsa_bits: base_default.min_rsa_bits,
            blocked_key_algorithms: base_default.blocked_key_algorithms,
        });
        let issuer_sig_verifier = PolicyClientCertVerifier::from_root_store(
            Arc::new(crate::tls::InsecureFallbackVerifier {
                inner: WebPkiClientVerifier::builder_with_provider(
                    Arc::new(raw_roots.clone()),
                    crate::tls::crypto_provider(),
                )
                .allow_unauthenticated()
                .build()
                .unwrap(),
            }),
            &raw_roots,
            issuer_sig_enforce,
            true,
        );
        let issuer_sig_err = issuer_sig_verifier
            .verify_client_cert(&ed25519_under_trusted_p384.cert_der, &[], UnixTime::now())
            .expect_err("issuer signature disallowed by webpki_algs.all must be rejected");
        assert_eq!(extract_tls_policy_rejection_reason(&issuer_sig_err), None);
        assert_eq!(
            crate::tls_compliance::attribute_frontend_handshake_error(
                &issuer_sig_err,
                None,
                None,
                false
            ),
            FailureReason::Other
        );

        // Outcome 3c: Strict AllowValidOnly with compliant_store inner AND raw_roots inner
        // both attribute a filtered P-256 root as TrustAnchorKey, while keeping an ordinary
        // untrusted P-384 client cert as non-policy FailureReason::Other.
        let (compliant_roots, _excluded) = enforce.filter_root_store(&raw_roots);
        for inner_roots in [compliant_roots, raw_roots.clone()] {
            let strict_v = PolicyClientCertVerifier::from_root_store(
                WebPkiClientVerifier::builder_with_provider(
                    Arc::new(inner_roots),
                    crate::tls::crypto_provider(),
                )
                .build()
                .unwrap(),
                &raw_roots,
                Arc::clone(&enforce),
                false,
            );
            let strict_anchor_err = strict_v
                .verify_client_cert(&p384_under_trusted_p256.cert_der, &[], UnixTime::now())
                .expect_err("strict AllowValidOnly must reject P-384 leaf under filtered P-256 CA");
            assert_eq!(
                crate::tls_compliance::attribute_frontend_handshake_error(
                    &strict_anchor_err,
                    None,
                    None,
                    false
                ),
                FailureReason::TrustAnchorKey
            );
            let strict_untrusted_err = strict_v
                .verify_client_cert(&p384_untrusted_client.cert_der, &[], UnixTime::now())
                .expect_err("untrusted P-384 client cert must be rejected");
            assert_eq!(
                extract_tls_policy_rejection_reason(&strict_untrusted_err),
                None
            );
            assert_eq!(
                crate::tls_compliance::attribute_frontend_handshake_error(
                    &strict_untrusted_err,
                    None,
                    None,
                    false
                ),
                FailureReason::Other
            );
        }

        // Outcome 3d: PolicyServerCertVerifier::verified also attributes filtered P-256 root
        // as TrustAnchorKey, while leaving untrusted P-384 server cert as FailureReason::Other.
        let p384_srv_under_p256 = p256_ca.issue_leaf("svc.local", &PKCS_ECDSA_P384_SHA384, false);
        let p384_srv_untrusted =
            untrusted_p384_ca.issue_leaf("svc.local", &PKCS_ECDSA_P384_SHA384, false);
        let (srv_compliant_roots, _excluded) = enforce.filter_root_store(&raw_roots);
        let srv_v = PolicyServerCertVerifier::verified(
            rustls::client::WebPkiServerVerifier::builder_with_provider(
                Arc::new(srv_compliant_roots),
                crate::tls::crypto_provider(),
            )
            .build()
            .unwrap(),
            &raw_roots,
            Arc::clone(&enforce),
        );
        let svc_name = ServerName::try_from("svc.local".to_string()).unwrap();
        let srv_anchor_err = srv_v
            .verify_server_cert(
                &p384_srv_under_p256.cert_der,
                &[],
                &svc_name,
                &[],
                UnixTime::now(),
            )
            .expect_err("filtered P-256 root CA must fail PolicyServerCertVerifier");
        assert_eq!(
            extract_tls_policy_rejection_reason(&srv_anchor_err),
            Some(FailureReason::TrustAnchorKey)
        );
        let srv_untrusted_err = srv_v
            .verify_server_cert(
                &p384_srv_untrusted.cert_der,
                &[],
                &svc_name,
                &[],
                UnixTime::now(),
            )
            .expect_err("untrusted P-384 server cert must fail");
        assert_eq!(
            extract_tls_policy_rejection_reason(&srv_untrusted_err),
            None
        );

        // Outcome 4: expired P-384 client cert -> ordinary trust error -> fallback succeeds!
        let expired_client = Arc::new(
            ClientConfig::builder_with_provider(crate::tls::crypto_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(Arc::clone(&client_roots))
                .with_client_auth_cert(
                    vec![p384_expired_client.cert_der],
                    p384_expired_client.key_der,
                )
                .unwrap(),
        );
        let (srv, cli) =
            run_duplex_handshake(Arc::clone(&server_config), expired_client, "localhost").await;
        assert!(
            srv.is_ok(),
            "expired P-384 cert should preserve fallback: {srv:?}"
        );
        assert!(cli.is_ok());

        // Outcome 5: untrusted P-384 client cert -> ordinary trust error -> fallback succeeds!
        let untrusted_client = Arc::new(
            ClientConfig::builder_with_provider(crate::tls::crypto_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(client_roots)
                .with_client_auth_cert(
                    vec![p384_untrusted_client.cert_der],
                    p384_untrusted_client.key_der,
                )
                .unwrap(),
        );
        let (srv, cli) = run_duplex_handshake(server_config, untrusted_client, "localhost").await;
        assert!(
            srv.is_ok(),
            "untrusted P-384 cert should preserve fallback: {srv:?}"
        );
        assert!(cli.is_ok());
    }

    #[tokio::test]
    async fn duplex_p256_blocked_server_and_mtls_and_no_chain_check() {
        let p384_ca = TestCa::new("P384 CA", &PKCS_ECDSA_P384_SHA384);
        let p256_ca = TestCa::new("P256 CA", &PKCS_ECDSA_P256_SHA256);

        let p384_server = p384_ca.issue_leaf("localhost", &PKCS_ECDSA_P384_SHA384, false);
        let p256_server = p256_ca.issue_leaf("localhost", &PKCS_ECDSA_P256_SHA256, false);
        let p384_client = p384_ca.issue_leaf("client", &PKCS_ECDSA_P384_SHA384, true);

        let enforce = Arc::new(CompiledRuleSet::compile(&p256_blocked_rule_set()).unwrap());

        // 1. P-256-only client kx fails against P-256-blocked server.
        let mut p256_kx_provider = (*crate::tls::crypto_provider()).clone();
        p256_kx_provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::SECP256R1];
        let server_cfg = Arc::new(
            ServerConfig::builder_with_provider(Arc::clone(&enforce.provider))
                .with_protocol_versions(enforce.protocol_versions)
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![p384_server.cert_der.clone()],
                    p384_server.key_der.clone_key(),
                )
                .unwrap(),
        );
        let p256_kx_client = Arc::new(
            ClientConfig::builder_with_provider(Arc::new(p256_kx_provider))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(root_store(std::slice::from_ref(&p384_ca.cert_der)))
                .with_no_client_auth(),
        );
        let (srv, cli) =
            run_duplex_handshake(Arc::clone(&server_cfg), p256_kx_client, "localhost").await;
        assert!(srv.is_err() && cli.is_err(), "P-256 kx must fail");

        // 2. NoChainCheckVerifier wrapped in PolicyServerCertVerifier rejects P-256 server cert
        //    and allows P-384 server cert.
        let no_chain = Arc::new(PolicyServerCertVerifier::no_chain_check(
            Arc::new(NoChainCheckVerifier::default()),
            Arc::clone(&enforce),
        ));
        let policy_client = Arc::new(
            ClientConfig::builder_with_provider(Arc::clone(&enforce.provider))
                .with_protocol_versions(enforce.protocol_versions)
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(no_chain)
                .with_no_client_auth(),
        );
        let p256_server_cfg = Arc::new(
            ServerConfig::builder_with_provider(crate::tls::crypto_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![p256_server.cert_der], p256_server.key_der)
                .unwrap(),
        );
        let (srv, cli) =
            run_duplex_handshake(p256_server_cfg, Arc::clone(&policy_client), "localhost").await;
        assert!(
            srv.is_err() && cli.is_err(),
            "NoChainCheck must reject P-256 server cert"
        );

        let (srv, cli) = run_duplex_handshake(server_cfg, policy_client, "localhost").await;
        assert!(
            srv.is_ok() && cli.is_ok(),
            "NoChainCheck must allow P-384 server cert"
        );

        // 3. mTLS client with P-384 succeeds under AllowValidOnly.
        let roots = Arc::new(root_store(std::slice::from_ref(&p384_ca.cert_der)));
        let strict_inner = WebPkiClientVerifier::builder_with_provider(
            Arc::clone(&roots),
            crate::tls::crypto_provider(),
        )
        .build()
        .unwrap();
        let mtls_verifier = Arc::new(PolicyClientCertVerifier::from_root_store(
            strict_inner,
            &roots,
            Arc::clone(&enforce),
            false,
        ));
        let mtls_server_cfg = Arc::new(
            ServerConfig::builder_with_provider(Arc::clone(&enforce.provider))
                .with_protocol_versions(enforce.protocol_versions)
                .unwrap()
                .with_client_cert_verifier(mtls_verifier)
                .with_single_cert(vec![p384_server.cert_der], p384_server.key_der)
                .unwrap(),
        );
        let mtls_client = Arc::new(
            ClientConfig::builder_with_provider(Arc::clone(&enforce.provider))
                .with_protocol_versions(enforce.protocol_versions)
                .unwrap()
                .with_root_certificates(roots)
                .with_client_auth_cert(vec![p384_client.cert_der], p384_client.key_der)
                .unwrap(),
        );
        let (srv, cli) = run_duplex_handshake(mtls_server_cfg, mtls_client, "localhost").await;
        assert_eq!(srv, Ok(true));
        assert!(cli.is_ok());
    }

    #[test]
    fn disjoint_allowlists_in_compile_from_proto_fail_closed() {
        for (enforce, audit) in [
            (
                TlsCryptoRuleSet {
                    kx_groups: vec!["X25519".to_string()],
                    ..Default::default()
                },
                TlsCryptoRuleSet {
                    kx_groups: vec!["secp384r1".to_string()],
                    ..Default::default()
                },
            ),
            (
                TlsCryptoRuleSet {
                    signature_algorithms: vec!["ed25519".to_string()],
                    ..Default::default()
                },
                TlsCryptoRuleSet {
                    signature_algorithms: vec!["ecdsa_secp384r1_sha384".to_string()],
                    ..Default::default()
                },
            ),
            (
                TlsCryptoRuleSet {
                    cipher_suites: vec!["TLS13_AES_256_GCM_SHA384".to_string()],
                    ..Default::default()
                },
                TlsCryptoRuleSet {
                    cipher_suites: vec!["TLS13_CHACHA20_POLY1305_SHA256".to_string()],
                    ..Default::default()
                },
            ),
        ] {
            let policy = GatewayTlsCryptoPolicy {
                gateway_namespace: "infra".to_string(),
                gateway_name: "edge".to_string(),
                enforce: Some(enforce.clone()),
                audit: Some(audit.clone()),
                enforce_policy_digest: "1111222233334444".to_string(),
                audit_policy_digest: "aaaabbbbccccdddd".to_string(),
            };
            assert!(intersect_rule_sets(&enforce, &audit).is_err());
            assert!(CompiledTlsPolicy::compile_from_proto(&policy).is_err());
        }
    }

    #[test]
    fn allow_insecure_fallback_accepts_cross_signed_chain_with_unused_p256_inter() {
        let p256_root = TestCa::new("P256 Root", &PKCS_ECDSA_P256_SHA256);
        let p384_root = TestCa::new("P384 Root", &PKCS_ECDSA_P384_SHA384);

        // Compliant P-384 intermediate cross-signed by both P-256 and P-384 roots.
        let mut inter_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        inter_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        inter_params
            .distinguished_name
            .push(DnType::CommonName, "Cross Inter");
        let inter_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
        let compliant_inter = inter_params
            .signed_by(
                &inter_key,
                &Issuer::new(p384_root.params.clone(), &p384_root.key),
            )
            .unwrap();

        // Separate unused P-256 intermediate issued under P-256 root.
        let (unused_p256_inter, _) =
            p256_root.issue_intermediate("Unused P256 Inter", &PKCS_ECDSA_P256_SHA256);

        let inter_ca = TestCa {
            params: inter_params,
            key: inter_key,
            cert_der: compliant_inter.der().clone().into_owned(),
        };
        let client_leaf = inter_ca.issue_leaf("client.local", &PKCS_ECDSA_P384_SHA384, true);

        let enforce = Arc::new(CompiledRuleSet::compile(&p256_blocked_rule_set()).unwrap());
        let raw_roots = root_store(&[p256_root.cert_der.clone(), p384_root.cert_der.clone()]);
        let strict_inner = WebPkiClientVerifier::builder_with_provider(
            Arc::new(raw_roots.clone()),
            crate::tls::crypto_provider(),
        )
        .allow_unauthenticated()
        .build()
        .unwrap();
        let fallback_inner = Arc::new(crate::tls::InsecureFallbackVerifier {
            inner: strict_inner,
        });
        let verifier = PolicyClientCertVerifier::from_root_store(
            fallback_inner,
            &raw_roots,
            Arc::clone(&enforce),
            true,
        );

        // Compliant cross-signed chain MUST succeed even with an unused P-256 intermediate attached.
        assert!(
            verifier
                .verify_client_cert(
                    &client_leaf.cert_der,
                    &[
                        unused_p256_inter,
                        compliant_inter.der().clone().into_owned(),
                    ],
                    UnixTime::now(),
                )
                .is_ok(),
            "AllowInsecureFallback must accept compliant VerifiedPath despite unused blocked intermediate"
        );

        // Unparseable leaf DER must still be rejected rather than falling back to anonymous.
        let bogus_leaf = CertificateDer::from(b"not-valid-x509-der".to_vec());
        assert!(
            verifier
                .verify_client_cert(&bogus_leaf, &[], UnixTime::now())
                .is_err(),
            "unparseable DER leaf must be rejected under AllowInsecureFallback"
        );
    }

    #[test]
    fn wrap_der_sequence_handles_all_length_encodings_and_rejects_oversize() {
        let short = wrap_der_sequence(&[0xaa; 10]).unwrap();
        assert_eq!(&short[..2], &[0x30, 10]);
        assert_eq!(short.len(), 12);

        let len_128 = wrap_der_sequence(&[0xbb; 128]).unwrap();
        assert_eq!(&len_128[..3], &[0x30, 0x81, 128]);
        assert_eq!(len_128.len(), 131);

        let len_255 = wrap_der_sequence(&[0xbb; 255]).unwrap();
        assert_eq!(&len_255[..3], &[0x30, 0x81, 255]);
        assert_eq!(len_255.len(), 258);

        let len_256 = wrap_der_sequence(&[0xcc; 256]).unwrap();
        assert_eq!(&len_256[..4], &[0x30, 0x82, 0x01, 0x00]);
        assert_eq!(len_256.len(), 260);

        let len_65536 = wrap_der_sequence(&vec![0xdd; 65_536]).unwrap();
        assert_eq!(&len_65536[..5], &[0x30, 0x83, 0x01, 0x00, 0x00]);
        assert_eq!(len_65536.len(), 65_541);

        let oversize = vec![0u8; 0x100_0000];
        assert!(
            wrap_der_sequence(&oversize)
                .unwrap_err()
                .contains("exceeds 24-bit DER limit")
        );
    }

    #[test]
    fn cross_version_cipher_and_sig_mismatch_rejected() {
        let single_bad = TlsCryptoRuleSet {
            min_tls_version: "TLS1_2".to_string(),
            cipher_suites: vec!["TLS13_AES_256_GCM_SHA384".to_string()],
            signature_algorithms: vec!["rsa_pkcs1_sha256".to_string()],
            ..Default::default()
        };
        assert!(CompiledRuleSet::compile(&single_bad).is_err());

        let intersected_bad = GatewayTlsCryptoPolicy {
            gateway_namespace: "infra".to_string(),
            gateway_name: "edge".to_string(),
            enforce: Some(TlsCryptoRuleSet {
                min_tls_version: "TLS1_2".to_string(),
                cipher_suites: vec!["TLS13_AES_256_GCM_SHA384".to_string()],
                ..Default::default()
            }),
            audit: Some(TlsCryptoRuleSet {
                min_tls_version: "TLS1_2".to_string(),
                signature_algorithms: vec!["rsa_pkcs1_sha256".to_string()],
                ..Default::default()
            }),
            enforce_policy_digest: "1111222233334444".to_string(),
            audit_policy_digest: "aaaabbbbccccdddd".to_string(),
        };
        assert!(CompiledTlsPolicy::compile_from_proto(&intersected_bad).is_err());

        let intersected_ok = GatewayTlsCryptoPolicy {
            audit: Some(TlsCryptoRuleSet {
                min_tls_version: "TLS1_2".to_string(),
                signature_algorithms: vec!["rsa_pss_rsae_sha256".to_string()],
                ..Default::default()
            }),
            ..intersected_bad
        };
        assert!(CompiledTlsPolicy::compile_from_proto(&intersected_ok).is_ok());

        // Hybrid-only X25519MLKEM768 with TLS 1.2-only cipher suites cannot negotiate.
        for suite in [
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        ] {
            let hybrid_only = TlsCryptoRuleSet {
                kx_groups: vec!["X25519MLKEM768".to_string()],
                cipher_suites: vec![suite.to_string()],
                ..Default::default()
            };
            assert!(
                CompiledRuleSet::compile(&hybrid_only).is_err(),
                "hybrid-only X25519MLKEM768 must reject {suite}"
            );

            let with_x25519 = TlsCryptoRuleSet {
                kx_groups: vec!["X25519MLKEM768".to_string(), "X25519".to_string()],
                cipher_suites: vec![suite.to_string()],
                ..Default::default()
            };
            assert!(
                CompiledRuleSet::compile(&with_x25519).is_ok(),
                "adding standalone X25519 must allow {suite}"
            );
        }

        // Intersection of hybrid-only enforce with TLS 1.2-only audit fails closed.
        let hybrid_x_tls12 = GatewayTlsCryptoPolicy {
            gateway_namespace: "infra".to_string(),
            gateway_name: "edge".to_string(),
            enforce: Some(TlsCryptoRuleSet {
                kx_groups: vec!["X25519MLKEM768".to_string()],
                ..Default::default()
            }),
            audit: Some(TlsCryptoRuleSet {
                cipher_suites: vec!["TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384".to_string()],
                ..Default::default()
            }),
            enforce_policy_digest: "1111222233334444".to_string(),
            audit_policy_digest: "aaaabbbbccccdddd".to_string(),
        };
        assert!(CompiledTlsPolicy::compile_from_proto(&hybrid_x_tls12).is_err());

        // Adding standalone X25519 to enforce makes the intersection valid.
        let hybrid_plus_x25519_x_tls12 = GatewayTlsCryptoPolicy {
            enforce: Some(TlsCryptoRuleSet {
                kx_groups: vec!["X25519MLKEM768".to_string(), "X25519".to_string()],
                ..Default::default()
            }),
            ..hybrid_x_tls12
        };
        assert!(CompiledTlsPolicy::compile_from_proto(&hybrid_plus_x25519_x_tls12).is_ok());
    }

    #[tokio::test]
    async fn with_no_chain_check_enforces_policy_and_delegate_still_runs() {
        #[derive(Debug)]
        struct CountingDelegate {
            inner: NoChainCheckVerifier,
            tls13_calls: Arc<std::sync::atomic::AtomicUsize>,
        }

        impl ServerCertVerifier for CountingDelegate {
            fn verify_server_cert(
                &self,
                end_entity: &CertificateDer<'_>,
                intermediates: &[CertificateDer<'_>],
                server_name: &ServerName<'_>,
                ocsp_response: &[u8],
                now: UnixTime,
            ) -> Result<ServerCertVerified, TlsError> {
                self.inner.verify_server_cert(
                    end_entity,
                    intermediates,
                    server_name,
                    ocsp_response,
                    now,
                )
            }

            fn verify_tls12_signature(
                &self,
                message: &[u8],
                cert: &CertificateDer<'_>,
                dss: &DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, TlsError> {
                self.inner.verify_tls12_signature(message, cert, dss)
            }

            fn verify_tls13_signature(
                &self,
                message: &[u8],
                cert: &CertificateDer<'_>,
                dss: &DigitallySignedStruct,
            ) -> Result<HandshakeSignatureValid, TlsError> {
                self.tls13_calls.fetch_add(1, Ordering::AcqRel);
                self.inner.verify_tls13_signature(message, cert, dss)
            }

            fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
                self.inner.supported_verify_schemes()
            }
        }

        let p384_ca = TestCa::new("P384 CA", &PKCS_ECDSA_P384_SHA384);
        let p256_ca = TestCa::new("P256 CA", &PKCS_ECDSA_P256_SHA256);
        let p384_srv = p384_ca.issue_leaf("localhost", &PKCS_ECDSA_P384_SHA384, false);
        let p256_srv = p256_ca.issue_leaf("localhost", &PKCS_ECDSA_P256_SHA256, false);

        let enforce = Arc::new(CompiledRuleSet::compile(&p256_blocked_rule_set()).unwrap());

        // Built-in `with_no_chain_check` allows P-384 and rejects P-256.
        let direct = Arc::new(PolicyServerCertVerifier::with_no_chain_check(Arc::clone(
            &enforce,
        )));
        let direct_client = Arc::new(
            ClientConfig::builder_with_provider(Arc::clone(&enforce.provider))
                .with_protocol_versions(enforce.protocol_versions)
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(direct)
                .with_no_client_auth(),
        );
        let p384_server_cfg = Arc::new(
            ServerConfig::builder_with_provider(crate::tls::crypto_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![p384_srv.cert_der.clone()],
                    p384_srv.key_der.clone_key(),
                )
                .unwrap(),
        );
        let p256_server_cfg = Arc::new(
            ServerConfig::builder_with_provider(crate::tls::crypto_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![p256_srv.cert_der], p256_srv.key_der)
                .unwrap(),
        );
        let (srv, cli) = run_duplex_handshake(
            Arc::clone(&p384_server_cfg),
            Arc::clone(&direct_client),
            "localhost",
        )
        .await;
        assert!(srv.is_ok() && cli.is_ok());

        let (srv, cli) = run_duplex_handshake(p256_server_cfg, direct_client, "localhost").await;
        assert!(srv.is_err() && cli.is_err());

        // Arbitrary delegate passed to `no_chain_check` still runs its own signature verify.
        let tls13_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let delegate = Arc::new(CountingDelegate {
            inner: NoChainCheckVerifier::default(),
            tls13_calls: Arc::clone(&tls13_calls),
        });
        let wrapped = Arc::new(PolicyServerCertVerifier::no_chain_check(delegate, enforce));
        let wrapped_client = Arc::new(
            ClientConfig::builder_with_provider(crate::tls::crypto_provider())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(wrapped)
                .with_no_client_auth(),
        );
        let (srv, cli) = run_duplex_handshake(p384_server_cfg, wrapped_client, "localhost").await;
        assert!(srv.is_ok() && cli.is_ok());
        assert_eq!(tls13_calls.load(Ordering::Acquire), 1);
    }

    #[tokio::test]
    async fn pkcs1_only_policy_caps_server_at_tls12_for_default_client() {
        use std::process::Command;

        let dir = std::env::temp_dir().join(format!(
            "minkgw-rsa-pkcs1-test-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let ca_key = dir.join("ca.key");
        let ca_cert = dir.join("ca.crt");
        let leaf_key = dir.join("leaf.key");
        let leaf_csr = dir.join("leaf.csr");
        let leaf_cert = dir.join("leaf.crt");
        let ext_file = dir.join("leaf.ext");
        std::fs::write(
            &ext_file,
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\n",
        )
        .unwrap();

        let run = |args: &[&str]| {
            let status = Command::new("openssl")
                .args(args)
                .status()
                .expect("openssl is installed");
            assert!(status.success(), "openssl failed for {args:?}");
        };
        run(&[
            "req",
            "-x509",
            "-newkey",
            "rsa:3072",
            "-keyout",
            ca_key.to_str().unwrap(),
            "-out",
            ca_cert.to_str().unwrap(),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=RSA Test CA",
        ]);
        run(&[
            "req",
            "-newkey",
            "rsa:3072",
            "-keyout",
            leaf_key.to_str().unwrap(),
            "-out",
            leaf_csr.to_str().unwrap(),
            "-nodes",
            "-subj",
            "/CN=localhost",
        ]);
        run(&[
            "x509",
            "-req",
            "-in",
            leaf_csr.to_str().unwrap(),
            "-CA",
            ca_cert.to_str().unwrap(),
            "-CAkey",
            ca_key.to_str().unwrap(),
            "-CAcreateserial",
            "-out",
            leaf_cert.to_str().unwrap(),
            "-days",
            "1",
            "-extfile",
            ext_file.to_str().unwrap(),
        ]);

        let ca_der = CertificateDer::from_pem_slice(&std::fs::read(&ca_cert).unwrap()).unwrap();
        let leaf_der = CertificateDer::from_pem_slice(&std::fs::read(&leaf_cert).unwrap()).unwrap();
        let leaf_key_der =
            PrivateKeyDer::from_pem_slice(&std::fs::read(&leaf_key).unwrap()).unwrap();
        let _ = std::fs::remove_dir_all(&dir);

        let enforce = Arc::new(
            CompiledRuleSet::compile(&TlsCryptoRuleSet {
                signature_algorithms: vec![
                    "rsa_pkcs1_sha256".to_string(),
                    "rsa_pkcs1_sha384".to_string(),
                ],
                ..Default::default()
            })
            .unwrap(),
        );
        assert_eq!(enforce.protocol_versions, &[&rustls::version::TLS12]);

        #[derive(Debug)]
        struct RecordingSigningKey {
            inner: Arc<dyn SigningKey>,
            chosen: Arc<Mutex<Vec<SignatureScheme>>>,
        }

        impl SigningKey for RecordingSigningKey {
            fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
                let signer = self.inner.choose_scheme(offered)?;
                self.chosen
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .push(signer.scheme());
                Some(signer)
            }

            fn algorithm(&self) -> SignatureAlgorithm {
                self.inner.algorithm()
            }

            fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
                self.inner.public_key()
            }
        }

        #[derive(Debug)]
        struct FixedCertResolver(Arc<rustls::sign::CertifiedKey>);

        impl rustls::server::ResolvesServerCert for FixedCertResolver {
            fn resolve(
                &self,
                _client_hello: rustls::server::ClientHello<'_>,
            ) -> Option<Arc<rustls::sign::CertifiedKey>> {
                Some(Arc::clone(&self.0))
            }
        }

        let base_key = crate::tls::crypto_provider()
            .key_provider
            .load_private_key(leaf_key_der)
            .unwrap();
        let chosen_schemes = Arc::new(Mutex::new(Vec::new()));
        let recording_key: Arc<dyn SigningKey> = Arc::new(RecordingSigningKey {
            inner: base_key,
            chosen: Arc::clone(&chosen_schemes),
        });
        let policy_key: Arc<dyn SigningKey> =
            Arc::new(PolicySigningKey::new(recording_key, &enforce, None));
        let certified_key = Arc::new(rustls::sign::CertifiedKey::new(vec![leaf_der], policy_key));

        let server_cfg = Arc::new(
            ServerConfig::builder_with_provider(Arc::clone(&enforce.provider))
                .with_protocol_versions(enforce.protocol_versions)
                .unwrap()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(FixedCertResolver(certified_key))),
        );
        let client_cfg = Arc::new(
            ClientConfig::builder_with_provider(crate::tls::crypto_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(root_store(std::slice::from_ref(&ca_der)))
                .with_no_client_auth(),
        );

        let (server_io, client_io) = tokio::io::duplex(64 * 1024);
        let acceptor = TlsAcceptor::from(server_cfg);
        let connector = TlsConnector::from(client_cfg);
        let name = ServerName::try_from("localhost".to_string()).unwrap();

        let server_task = tokio::spawn(async move {
            let mut stream = acceptor.accept(server_io).await.unwrap();
            let proto = stream.get_ref().1.protocol_version();
            stream.write_all(b"ok").await.unwrap();
            stream.shutdown().await.unwrap();
            proto
        });

        let mut client_stream = connector.connect(name, client_io).await.unwrap();
        let client_proto = client_stream.get_ref().1.protocol_version();
        let mut buf = [0u8; 2];
        client_stream.read_exact(&mut buf).await.unwrap();
        let server_proto = server_task.await.unwrap();

        assert_eq!(server_proto, Some(rustls::ProtocolVersion::TLSv1_2));
        assert_eq!(client_proto, Some(rustls::ProtocolVersion::TLSv1_2));
        let recorded = chosen_schemes.lock().unwrap().clone();
        assert!(
            !recorded.is_empty(),
            "PolicySigningKey must record at least one chosen signature scheme"
        );
        for scheme in &recorded {
            assert!(
                matches!(
                    *scheme,
                    SignatureScheme::RSA_PKCS1_SHA256 | SignatureScheme::RSA_PKCS1_SHA384
                ),
                "expected PKCS#1-only scheme, got {scheme:?} (all recorded: {recorded:?})"
            );
        }
    }

    #[test]
    fn legacy_v080_audit_rules_are_ignored_while_preserving_enforce() {
        let legacy_audits = [
            (
                "tls12_rsa_suite_with_ecdsa_sig",
                TlsCryptoRuleSet {
                    cipher_suites: vec!["TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384".to_string()],
                    signature_algorithms: vec!["ecdsa_secp384r1_sha384".to_string()],
                    ..Default::default()
                },
            ),
            (
                "tls13_suite_with_pkcs1_sig",
                TlsCryptoRuleSet {
                    cipher_suites: vec!["TLS13_AES_256_GCM_SHA384".to_string()],
                    signature_algorithms: vec!["rsa_pkcs1_sha256".to_string()],
                    ..Default::default()
                },
            ),
            (
                "hybrid_kx_with_tls12_rsa_suite",
                TlsCryptoRuleSet {
                    kx_groups: vec!["X25519MLKEM768".to_string()],
                    cipher_suites: vec!["TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384".to_string()],
                    ..Default::default()
                },
            ),
        ];

        let valid_enforce = p256_blocked_rule_set();

        for (label, audit_rs) in legacy_audits {
            // Standalone audit-only policy
            let standalone = CompiledTlsPolicy::compile_from_proto(&GatewayTlsCryptoPolicy {
                gateway_namespace: "infra".to_string(),
                gateway_name: "gw".to_string(),
                enforce: None,
                audit: Some(audit_rs.clone()),
                enforce_policy_digest: DIGEST_DEFAULT.to_string(),
                audit_policy_digest: "aaaabbbbccccdddd".to_string(),
            })
            .unwrap_or_else(|e| panic!("{label} standalone should ignore legacy audit: {e}"));
            assert!(standalone.enforce_frontend.is_none(), "{label}");
            assert!(standalone.enforce_backend.is_none(), "{label}");
            assert!(standalone.audit_frontend.is_none(), "{label}");
            assert!(standalone.audit_backend.is_none(), "{label}");
            assert_eq!(standalone.enforce_digest, DIGEST_DEFAULT, "{label}");
            assert_eq!(standalone.audit_digest, DIGEST_NONE, "{label}");

            // Alongside a valid enforce rule set: enforce stays intact, audit is ignored
            let with_enforce = CompiledTlsPolicy::compile_from_proto(&GatewayTlsCryptoPolicy {
                gateway_namespace: "infra".to_string(),
                gateway_name: "gw".to_string(),
                enforce: Some(valid_enforce.clone()),
                audit: Some(audit_rs),
                enforce_policy_digest: "1111222233334444".to_string(),
                audit_policy_digest: "aaaabbbbccccdddd".to_string(),
            })
            .unwrap_or_else(|e| panic!("{label} with enforce should ignore legacy audit: {e}"));
            assert!(with_enforce.enforce_frontend.is_some(), "{label}");
            assert!(with_enforce.enforce_backend.is_some(), "{label}");
            assert!(with_enforce.audit_frontend.is_none(), "{label}");
            assert!(with_enforce.audit_backend.is_none(), "{label}");
            assert_eq!(with_enforce.enforce_digest, "1111222233334444", "{label}");
            assert_eq!(with_enforce.audit_digest, DIGEST_NONE, "{label}");
        }

        // Truly invalid audit (min_rsa_bits: 1024) must still fail closed.
        let invalid = CompiledTlsPolicy::compile_from_proto(&GatewayTlsCryptoPolicy {
            gateway_namespace: "infra".to_string(),
            gateway_name: "gw".to_string(),
            enforce: None,
            audit: Some(TlsCryptoRuleSet {
                min_rsa_bits: 1024,
                ..Default::default()
            }),
            enforce_policy_digest: DIGEST_DEFAULT.to_string(),
            audit_policy_digest: "aaaabbbbccccdddd".to_string(),
        });
        assert!(
            invalid.is_err(),
            "truly invalid audit rule set (min_rsa_bits: 1024) must return Err"
        );
    }

    #[test]
    fn hostname_and_san_mismatch_on_compliant_cert_are_not_policy_rejections() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let mut ca_p = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_p.distinguished_name.push(DnType::CommonName, "ca-p384");
        let ca_k = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let ca_c = ca_p.self_signed(&ca_k).unwrap();
        let mut lf_p = CertificateParams::new(vec!["expected.example.com".to_string()]).unwrap();
        lf_p.distinguished_name
            .push(DnType::CommonName, "expected.example.com");
        lf_p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let lf_k = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let lf_c = lf_p.signed_by(&lf_k, &Issuer::new(ca_p, &ca_k)).unwrap();

        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(ca_c.der().to_vec()))
            .unwrap();
        let leaf_chain: Vec<CertificateDer<'static>> =
            vec![CertificateDer::from(lf_c.der().to_vec())];
        let enforce = Arc::new(
            CompiledRuleSet::compile(&TlsCryptoRuleSet {
                min_tls_version: "TLS1_2".to_string(),
                blocked_key_algorithms: vec!["P-256".to_string()],
                ..Default::default()
            })
            .unwrap(),
        );
        let webpki_verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots.clone()),
            Arc::clone(&enforce.provider),
        )
        .build()
        .unwrap();
        let san_verifier = Arc::new(crate::tls::SanCheckingVerifier::new(
            Arc::clone(&webpki_verifier),
            Arc::new(vec![(
                "Hostname".to_string(),
                "required-san.example.com".to_string(),
            )]),
        ));

        // 1. Hostname mismatch on compliant P-384 chain must NOT be a TlsPolicyRejection.
        let v_host =
            PolicyServerCertVerifier::verified(webpki_verifier, &roots, Arc::clone(&enforce));
        let err_host = v_host
            .verify_server_cert(
                &leaf_chain[0],
                &leaf_chain[1..],
                &ServerName::try_from("wrong-host.example.com").unwrap(),
                &[],
                UnixTime::now(),
            )
            .expect_err("wrong hostname must fail verification");
        assert!(
            extract_tls_policy_rejection(&err_host).is_none(),
            "hostname mismatch on compliant P-384 cert must not be classified as TlsPolicyRejection: {err_host}"
        );

        // 2. SanCheckingVerifier mismatch on compliant P-384 chain must NOT be a TlsPolicyRejection.
        let v_san = PolicyServerCertVerifier::verified(san_verifier, &roots, enforce);
        let err_san = v_san
            .verify_server_cert(
                &leaf_chain[0],
                &leaf_chain[1..],
                &ServerName::try_from("expected.example.com").unwrap(),
                &[],
                UnixTime::now(),
            )
            .expect_err("missing required SAN must fail verification");
        assert!(
            extract_tls_policy_rejection(&err_san).is_none(),
            "SAN mismatch on compliant P-384 cert must not be classified as TlsPolicyRejection: {err_san}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn policy_signing_key_audit_avoids_rsa_preference_overreporting() {
        let rsa = issue_rsa_self_signed(2048, "rsa-audit.local");
        let (metrics, _reg) = crate::metrics::ProxyMetrics::isolated();
        let recorder = Arc::new(TlsComplianceRecorder::new(&metrics));

        let enforce = CompiledRuleSet::compile(&TlsCryptoRuleSet::default()).unwrap();
        let audit = Arc::new(
            CompiledRuleSet::compile(&TlsCryptoRuleSet {
                signature_algorithms: vec![
                    "rsa_pss_rsae_sha384".to_string(),
                    "ecdsa_secp384r1_sha384".to_string(),
                ],
                ..Default::default()
            })
            .unwrap(),
        );

        let key = PolicySigningKey::new(signing_key(&rsa.key_der), &enforce, None).with_audit(
            TlsDirection::Frontend,
            Some(Arc::clone(&audit)),
            Some(Arc::clone(&recorder)),
        );

        let violations = |dir: &str, alg: &str| {
            metrics
                .tls_policy_violations_total
                .with_label_values(&[dir, "audited", "signature_scheme", alg])
                .get()
        };

        // Case A: both rsa_pss_rsae_sha256 and rsa_pss_rsae_sha384 offered ->
        // allowed scheme is usable by RSA key, so ZERO violations recorded.
        assert!(
            key.choose_scheme(&[
                SignatureScheme::RSA_PSS_SHA256,
                SignatureScheme::RSA_PSS_SHA384,
            ])
            .is_some()
        );
        assert_eq!(violations("frontend", "rsa_pss_rsae_sha256"), 0);

        // Case B: only disallowed rsa_pss_rsae_sha256 offered -> still succeeds
        // under enforce, records 1 audited violation.
        assert!(
            key.choose_scheme(&[SignatureScheme::RSA_PSS_SHA256])
                .is_some()
        );
        assert_eq!(violations("frontend", "rsa_pss_rsae_sha256"), 1);

        // Case C: rsa_pss_rsae_sha256 + ecdsa_secp384r1_sha384 offered to RSA key ->
        // RSA key cannot sign ECDSA, so records another audited violation.
        assert!(
            key.choose_scheme(&[
                SignatureScheme::RSA_PSS_SHA256,
                SignatureScheme::ECDSA_NISTP384_SHA384,
            ])
            .is_some()
        );
        assert_eq!(violations("frontend", "rsa_pss_rsae_sha256"), 2);

        // Case D: audit_only constructor works without enforce filtering.
        let audit_only_key = PolicySigningKey::audit_only(
            signing_key(&rsa.key_der),
            TlsDirection::Backend,
            audit,
            recorder,
            None,
        );
        assert!(
            audit_only_key
                .choose_scheme(&[
                    SignatureScheme::RSA_PSS_SHA256,
                    SignatureScheme::RSA_PSS_SHA384,
                ])
                .is_some()
        );
        assert_eq!(violations("backend", "rsa_pss_rsae_sha256"), 0);
        assert!(
            audit_only_key
                .choose_scheme(&[SignatureScheme::RSA_PSS_SHA256])
                .is_some()
        );
        assert_eq!(violations("backend", "rsa_pss_rsae_sha256"), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn verifier_callback_audit_catches_dss_scheme_and_omitted_p256_root() {
        let (metrics, _reg) = crate::metrics::ProxyMetrics::isolated();
        let recorder = Arc::new(TlsComplianceRecorder::new(&metrics));

        let enforce_default =
            Arc::new(CompiledRuleSet::compile(&TlsCryptoRuleSet::default()).unwrap());

        // Part A: RSA-PSS SHA-256 vs SHA-384 peer dss.scheme via real TLS 1.3 handshakes (no rejection).
        #[derive(Debug)]
        struct FixedSchemeKey {
            inner: Arc<dyn SigningKey>,
            scheme: SignatureScheme,
        }

        impl SigningKey for FixedSchemeKey {
            fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
                offered
                    .contains(&self.scheme)
                    .then(|| self.inner.choose_scheme(&[self.scheme]))
                    .flatten()
            }

            fn algorithm(&self) -> SignatureAlgorithm {
                self.inner.algorithm()
            }

            fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
                self.inner.public_key()
            }
        }

        fn issue_rsa_ca_and_leaf(bits: u32, cn: &str) -> (CertificateDer<'static>, TestCert) {
            use std::process::Command;
            let dir = std::env::temp_dir().join(format!(
                "minkgw-rsa-chain-{}-{}-{}",
                std::process::id(),
                bits,
                rand::random::<u32>()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            let ca_key = dir.join("ca.key");
            let ca_cert = dir.join("ca.crt");
            let leaf_key = dir.join("leaf.key");
            let leaf_csr = dir.join("leaf.csr");
            let leaf_ext = dir.join("leaf.ext");
            let leaf_cert = dir.join("leaf.crt");

            let st = Command::new("openssl")
                .args([
                    "req",
                    "-x509",
                    "-newkey",
                    &format!("rsa:{bits}"),
                    "-keyout",
                    ca_key.to_str().unwrap(),
                    "-out",
                    ca_cert.to_str().unwrap(),
                    "-days",
                    "1",
                    "-nodes",
                    "-subj",
                    "/CN=RSA Test CA",
                    "-addext",
                    "basicConstraints=critical,CA:TRUE",
                    "-addext",
                    "keyUsage=critical,keyCertSign,cRLSign",
                ])
                .status()
                .expect("openssl is installed");
            assert!(st.success());

            let st = Command::new("openssl")
                .args([
                    "req",
                    "-newkey",
                    &format!("rsa:{bits}"),
                    "-keyout",
                    leaf_key.to_str().unwrap(),
                    "-out",
                    leaf_csr.to_str().unwrap(),
                    "-nodes",
                    "-subj",
                    &format!("/CN={cn}"),
                ])
                .status()
                .expect("openssl is installed");
            assert!(st.success());

            std::fs::write(
                &leaf_ext,
                format!(
                    "basicConstraints=critical,CA:FALSE\n\
                     keyUsage=critical,digitalSignature\n\
                     extendedKeyUsage=serverAuth,clientAuth\n\
                     subjectAltName=DNS:{cn}\n"
                ),
            )
            .unwrap();

            let st = Command::new("openssl")
                .args([
                    "x509",
                    "-req",
                    "-in",
                    leaf_csr.to_str().unwrap(),
                    "-CA",
                    ca_cert.to_str().unwrap(),
                    "-CAkey",
                    ca_key.to_str().unwrap(),
                    "-CAcreateserial",
                    "-out",
                    leaf_cert.to_str().unwrap(),
                    "-days",
                    "1",
                    "-extfile",
                    leaf_ext.to_str().unwrap(),
                ])
                .status()
                .expect("openssl is installed");
            assert!(st.success());

            let ca_pem = std::fs::read(&ca_cert).unwrap();
            let leaf_pem = std::fs::read(&leaf_cert).unwrap();
            let leaf_key_pem = std::fs::read(&leaf_key).unwrap();
            let _ = std::fs::remove_dir_all(&dir);

            (
                CertificateDer::from_pem_slice(&ca_pem).unwrap(),
                TestCert {
                    cert_der: CertificateDer::from_pem_slice(&leaf_pem).unwrap(),
                    key_der: PrivateKeyDer::from_pem_slice(&leaf_key_pem).unwrap(),
                },
            )
        }

        let (rsa_ca_der, rsa) = issue_rsa_ca_and_leaf(3072, "rsa-dss.local");
        let rsa_sk = signing_key(&rsa.key_der);

        let make_rsa_server = |scheme: SignatureScheme| {
            let ck = rustls::sign::CertifiedKey::new(
                vec![rsa.cert_der.clone()],
                Arc::new(FixedSchemeKey {
                    inner: Arc::clone(&rsa_sk),
                    scheme,
                }),
            );
            #[derive(Debug)]
            struct OneCert(Arc<rustls::sign::CertifiedKey>);
            impl rustls::server::ResolvesServerCert for OneCert {
                fn resolve(
                    &self,
                    _client_hello: rustls::server::ClientHello<'_>,
                ) -> Option<Arc<rustls::sign::CertifiedKey>> {
                    Some(Arc::clone(&self.0))
                }
            }
            Arc::new(
                ServerConfig::builder_with_provider(crate::tls::crypto_provider())
                    .with_protocol_versions(&[&rustls::version::TLS13])
                    .unwrap()
                    .with_no_client_auth()
                    .with_cert_resolver(Arc::new(OneCert(Arc::new(ck)))),
            )
        };

        let audit_sha384 = Arc::new(
            CompiledRuleSet::compile(&TlsCryptoRuleSet {
                signature_algorithms: vec![
                    "rsa_pss_rsae_sha384".to_string(),
                    "ecdsa_secp384r1_sha384".to_string(),
                ],
                ..Default::default()
            })
            .unwrap(),
        );

        let server_no_chain = Arc::new(
            PolicyServerCertVerifier::no_chain_check(
                Arc::new(NoChainCheckVerifier::default()),
                Arc::clone(&enforce_default),
            )
            .with_audit(Some(Arc::clone(&audit_sha384)), Some(Arc::clone(&recorder))),
        );
        let client_auditing_server = Arc::new(
            ClientConfig::builder_with_provider(crate::tls::crypto_provider())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(server_no_chain)
                .with_no_client_auth(),
        );

        let (srv, cli) = run_duplex_handshake(
            make_rsa_server(SignatureScheme::RSA_PSS_SHA384),
            Arc::clone(&client_auditing_server),
            "rsa-dss.local",
        )
        .await;
        assert!(srv.is_ok() && cli.is_ok());
        assert_eq!(
            metrics
                .tls_policy_violations_total
                .with_label_values(&[
                    "backend",
                    "audited",
                    "signature_scheme",
                    "rsa_pss_rsae_sha256"
                ])
                .get(),
            0
        );

        let (srv, cli) = run_duplex_handshake(
            make_rsa_server(SignatureScheme::RSA_PSS_SHA256),
            client_auditing_server,
            "rsa-dss.local",
        )
        .await;
        assert!(
            srv.is_ok() && cli.is_ok(),
            "audit must not reject rsa_pss_rsae_sha256"
        );
        assert_eq!(
            metrics
                .tls_policy_violations_total
                .with_label_values(&[
                    "backend",
                    "audited",
                    "signature_scheme",
                    "rsa_pss_rsae_sha256"
                ])
                .get(),
            1
        );

        // Also test frontend client CertificateVerify dss.scheme via real mTLS handshake.
        #[derive(Debug)]
        struct OneClientCert(Arc<rustls::sign::CertifiedKey>);
        impl rustls::client::ResolvesClientCert for OneClientCert {
            fn resolve(
                &self,
                _root_hint_subjects: &[&[u8]],
                _sigschemes: &[SignatureScheme],
            ) -> Option<Arc<rustls::sign::CertifiedKey>> {
                Some(Arc::clone(&self.0))
            }
            fn has_certs(&self) -> bool {
                true
            }
        }
        let rsa_roots = Arc::new(root_store(std::slice::from_ref(&rsa_ca_der)));
        let client_inner = WebPkiClientVerifier::builder_with_provider(
            Arc::clone(&rsa_roots),
            crate::tls::crypto_provider(),
        )
        .build()
        .unwrap();
        let client_verifier = Arc::new(
            PolicyClientCertVerifier::from_root_store(
                client_inner,
                &rsa_roots,
                Arc::clone(&enforce_default),
                false,
            )
            .with_audit(Some(Arc::clone(&audit_sha384)), Some(Arc::clone(&recorder))),
        );
        let mtls_server = Arc::new(
            ServerConfig::builder_with_provider(crate::tls::crypto_provider())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_client_cert_verifier(client_verifier)
                .with_single_cert(vec![rsa.cert_der.clone()], rsa.key_der.clone_key())
                .unwrap(),
        );
        let rsa_client_ck = Arc::new(rustls::sign::CertifiedKey::new(
            vec![rsa.cert_der.clone()],
            Arc::new(FixedSchemeKey {
                inner: Arc::clone(&rsa_sk),
                scheme: SignatureScheme::RSA_PSS_SHA256,
            }),
        ));
        let mtls_client = Arc::new(
            ClientConfig::builder_with_provider(crate::tls::crypto_provider())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(rsa_roots)
                .with_client_cert_resolver(Arc::new(OneClientCert(rsa_client_ck))),
        );
        let (srv, cli) = run_duplex_handshake(mtls_server, mtls_client, "rsa-dss.local").await;
        assert!(
            srv.is_ok() && cli.is_ok(),
            "audit must not reject client rsa_pss_rsae_sha256: srv={srv:?} cli={cli:?}"
        );
        assert_eq!(
            metrics
                .tls_policy_violations_total
                .with_label_values(&[
                    "frontend",
                    "audited",
                    "signature_scheme",
                    "rsa_pss_rsae_sha256"
                ])
                .get(),
            1
        );

        // Part B: omitted P-256 root CA audited without rejecting (both backend and frontend).
        let p256_root = TestCa::new("P256 Root", &PKCS_ECDSA_P256_SHA256);
        let p384_server_leaf = p256_root.issue_leaf("svc.local", &PKCS_ECDSA_P384_SHA384, false);
        let p384_client_leaf = p256_root.issue_leaf("cli.local", &PKCS_ECDSA_P384_SHA384, true);

        let audit_p256 = Arc::new(CompiledRuleSet::compile(&p256_blocked_rule_set()).unwrap());
        let p256_roots = Arc::new(root_store(std::slice::from_ref(&p256_root.cert_der)));

        let srv_inner = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::clone(&p256_roots),
            crate::tls::crypto_provider(),
        )
        .build()
        .unwrap();
        let srv_verifier = PolicyServerCertVerifier::verified(
            srv_inner,
            &p256_roots,
            Arc::clone(&enforce_default),
        )
        .with_audit(Some(Arc::clone(&audit_p256)), Some(Arc::clone(&recorder)));

        let name = ServerName::try_from("svc.local".to_string()).unwrap();
        assert!(
            srv_verifier
                .verify_server_cert(&p384_server_leaf.cert_der, &[], &name, &[], UnixTime::now())
                .is_ok(),
            "audit must not reject P-384 leaf chaining to P-256 root CA"
        );
        assert_eq!(
            metrics
                .tls_policy_violations_total
                .with_label_values(&["backend", "audited", "trust_anchor_key", "p256"])
                .get(),
            1
        );

        let cli_inner = WebPkiClientVerifier::builder_with_provider(
            Arc::clone(&p256_roots),
            crate::tls::crypto_provider(),
        )
        .build()
        .unwrap();
        let cli_verifier = PolicyClientCertVerifier::from_root_store(
            cli_inner,
            &p256_roots,
            Arc::clone(&enforce_default),
            false,
        )
        .with_audit(Some(Arc::clone(&audit_p256)), Some(Arc::clone(&recorder)));

        assert!(
            cli_verifier
                .verify_client_cert(&p384_client_leaf.cert_der, &[], UnixTime::now())
                .is_ok(),
            "audit must not reject P-384 client leaf chaining to P-256 root CA"
        );
        assert_eq!(
            metrics
                .tls_policy_violations_total
                .with_label_values(&["frontend", "audited", "trust_anchor_key", "p256"])
                .get(),
            1
        );

        // Part C: NoChainCheck audits presented P-256 leaf SPKI without rejecting.
        let p256_leaf = p256_root.issue_leaf("p256.local", &PKCS_ECDSA_P256_SHA256, false);
        let no_chain_p256 = PolicyServerCertVerifier::no_chain_check(
            Arc::new(NoChainCheckVerifier::default()),
            enforce_default,
        )
        .with_audit(Some(audit_p256), Some(recorder));
        let p256_name = ServerName::try_from("p256.local".to_string()).unwrap();
        assert!(
            no_chain_p256
                .verify_server_cert(&p256_leaf.cert_der, &[], &p256_name, &[], UnixTime::now())
                .is_ok(),
            "NoChainCheck audit must not reject P-256 backend cert"
        );
        assert_eq!(
            metrics
                .tls_policy_violations_total
                .with_label_values(&["backend", "audited", "backend_cert_key", "p256"])
                .get(),
            1
        );

        // Part D: Full duplex TLS handshake through with_no_chain_check(...).with_audit(...)
        // verifies: (1) blocked P-256 leaf SPKI is recorded ONCE (not double-counted by
        // verify_tls13_signature), and (2) disallowed signature_scheme is still audited on
        // the skip_inner_sig_verify: true path.
        let (duplex_metrics, _duplex_reg) = crate::metrics::ProxyMetrics::isolated();
        let duplex_recorder = Arc::new(TlsComplianceRecorder::new(&duplex_metrics));
        let audit_p256_and_sha384 = Arc::new(
            CompiledRuleSet::compile(&TlsCryptoRuleSet {
                blocked_key_algorithms: vec!["P-256".to_string()],
                signature_algorithms: vec!["ecdsa_secp384r1_sha384".to_string()],
                ..Default::default()
            })
            .unwrap(),
        );
        let p256_duplex_leaf =
            p256_root.issue_leaf("p256-dup.local", &PKCS_ECDSA_P256_SHA256, false);
        let p256_srv = Arc::new(
            ServerConfig::builder_with_provider(crate::tls::crypto_provider())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![p256_duplex_leaf.cert_der.clone()],
                    p256_duplex_leaf.key_der.clone_key(),
                )
                .unwrap(),
        );
        let fast_no_chain_verifier = Arc::new(
            PolicyServerCertVerifier::with_no_chain_check(Arc::new(
                CompiledRuleSet::compile(&TlsCryptoRuleSet::default()).unwrap(),
            ))
            .with_audit(
                Some(Arc::clone(&audit_p256_and_sha384)),
                Some(Arc::clone(&duplex_recorder)),
            ),
        );
        let fast_no_chain_client = Arc::new(
            ClientConfig::builder_with_provider(crate::tls::crypto_provider())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .dangerous()
                .with_custom_certificate_verifier(fast_no_chain_verifier)
                .with_no_client_auth(),
        );
        let (srv, cli) =
            run_duplex_handshake(p256_srv, fast_no_chain_client, "p256-dup.local").await;
        assert!(
            srv.is_ok() && cli.is_ok(),
            "with_no_chain_check audit must not reject handshake: srv={srv:?} cli={cli:?}"
        );
        assert_eq!(
            duplex_metrics
                .tls_policy_violations_total
                .with_label_values(&["backend", "audited", "backend_cert_key", "p256"])
                .get(),
            1,
            "leaf SPKI violation must be counted exactly once across verify_server_cert + verify_tls13_signature"
        );
        assert_eq!(
            duplex_metrics
                .tls_policy_violations_total
                .with_label_values(&[
                    "backend",
                    "audited",
                    "signature_scheme",
                    "ecdsa_secp256r1_sha256"
                ])
                .get(),
            1,
            "with_no_chain_check(skip_inner_sig_verify=true) must still audit handshake signature_scheme"
        );
    }

    #[test]
    fn audit_skips_cross_signed_chain_when_compliant_path_exists() {
        let p256_root = TestCa::new("P256 Root", &PKCS_ECDSA_P256_SHA256);
        let p384_root = TestCa::new("P384 Root", &PKCS_ECDSA_P384_SHA384);
        let mut inter_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        inter_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        inter_params
            .distinguished_name
            .push(DnType::CommonName, "Cross Inter");
        let inter_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
        let inter_by_p256 = inter_params
            .signed_by(
                &inter_key,
                &Issuer::new(p256_root.params.clone(), &p256_root.key),
            )
            .unwrap();
        let inter_by_p384 = inter_params
            .signed_by(
                &inter_key,
                &Issuer::new(p384_root.params.clone(), &p384_root.key),
            )
            .unwrap();
        let inter_ca = TestCa {
            params: inter_params,
            key: inter_key,
            cert_der: inter_by_p384.der().clone().into_owned(),
        };
        let server_leaf = inter_ca.issue_leaf("cross.local", &PKCS_ECDSA_P384_SHA384, false);
        let client_leaf = inter_ca.issue_leaf("cross-cli.local", &PKCS_ECDSA_P384_SHA384, true);

        let enforce_default =
            Arc::new(CompiledRuleSet::compile(&TlsCryptoRuleSet::default()).unwrap());
        let audit_p256 = Arc::new(CompiledRuleSet::compile(&p256_blocked_rule_set()).unwrap());
        let both_roots = root_store(&[p256_root.cert_der.clone(), p384_root.cert_der.clone()]);
        let cross_name = ServerName::try_from("cross.local".to_string()).unwrap();

        let p256_first = vec![
            inter_by_p256.der().clone().into_owned(),
            inter_by_p384.der().clone().into_owned(),
        ];
        let p384_first = vec![
            inter_by_p384.der().clone().into_owned(),
            inter_by_p256.der().clone().into_owned(),
        ];
        let p256_only = vec![inter_by_p256.der().clone().into_owned()];

        let count_anchor_violations = |metrics: &crate::metrics::ProxyMetrics, dir: &str| {
            metrics
                .tls_policy_violations_total
                .with_label_values(&[dir, "audited", "trust_anchor_key", "p256"])
                .get()
        };

        // Both orders record 0 violations on backend and frontend verifiers.
        for (label, chain) in [("p256_first", &p256_first), ("p384_first", &p384_first)] {
            let (metrics, _reg) = crate::metrics::ProxyMetrics::isolated();
            let recorder = Arc::new(TlsComplianceRecorder::new(&metrics));

            let srv_inner = rustls::client::WebPkiServerVerifier::builder_with_provider(
                Arc::new(both_roots.clone()),
                crate::tls::crypto_provider(),
            )
            .build()
            .unwrap();
            let srv_v = PolicyServerCertVerifier::verified(
                srv_inner,
                &both_roots,
                Arc::clone(&enforce_default),
            )
            .with_audit(Some(Arc::clone(&audit_p256)), Some(Arc::clone(&recorder)));
            assert!(
                srv_v
                    .verify_server_cert(
                        &server_leaf.cert_der,
                        chain,
                        &cross_name,
                        &[],
                        UnixTime::now()
                    )
                    .is_ok(),
                "{label}: backend cross-signed chain must succeed"
            );
            assert_eq!(
                count_anchor_violations(&metrics, "backend"),
                0,
                "{label}: backend cross-signed chain with compliant alternate path must not record a violation"
            );

            let cli_inner = WebPkiClientVerifier::builder_with_provider(
                Arc::new(both_roots.clone()),
                crate::tls::crypto_provider(),
            )
            .build()
            .unwrap();
            let cli_v = PolicyClientCertVerifier::from_root_store(
                cli_inner,
                &both_roots,
                Arc::clone(&enforce_default),
                false,
            )
            .with_audit(Some(Arc::clone(&audit_p256)), Some(Arc::clone(&recorder)));
            assert!(
                cli_v
                    .verify_client_cert(&client_leaf.cert_der, chain, UnixTime::now())
                    .is_ok(),
                "{label}: frontend cross-signed chain must succeed"
            );
            assert_eq!(
                count_anchor_violations(&metrics, "frontend"),
                0,
                "{label}: frontend cross-signed chain with compliant alternate path must not record a violation"
            );
        }

        // Control: only the P-256-signed intermediate (no compliant alternate path)
        // MUST still record 1 trust_anchor_key/p256 violation on both sides.
        let (ctrl_metrics, _ctrl_reg) = crate::metrics::ProxyMetrics::isolated();
        let ctrl_recorder = Arc::new(TlsComplianceRecorder::new(&ctrl_metrics));

        let srv_inner = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(both_roots.clone()),
            crate::tls::crypto_provider(),
        )
        .build()
        .unwrap();
        let srv_v = PolicyServerCertVerifier::verified(
            srv_inner,
            &both_roots,
            Arc::clone(&enforce_default),
        )
        .with_audit(
            Some(Arc::clone(&audit_p256)),
            Some(Arc::clone(&ctrl_recorder)),
        );
        assert!(
            srv_v
                .verify_server_cert(
                    &server_leaf.cert_der,
                    &p256_only,
                    &cross_name,
                    &[],
                    UnixTime::now()
                )
                .is_ok()
        );
        assert_eq!(count_anchor_violations(&ctrl_metrics, "backend"), 1);

        let cli_inner = WebPkiClientVerifier::builder_with_provider(
            Arc::new(both_roots.clone()),
            crate::tls::crypto_provider(),
        )
        .build()
        .unwrap();
        let cli_v = PolicyClientCertVerifier::from_root_store(
            cli_inner,
            &both_roots,
            enforce_default,
            false,
        )
        .with_audit(Some(audit_p256), Some(ctrl_recorder));
        assert!(
            cli_v
                .verify_client_cert(&client_leaf.cert_der, &p256_only, UnixTime::now())
                .is_ok()
        );
        assert_eq!(count_anchor_violations(&ctrl_metrics, "frontend"), 1);
    }

    #[test]
    fn rejected_trust_anchor_emits_violation_for_client_and_server_verifiers() {
        let p384_ca = TestCa::new("P384 CA", &PKCS_ECDSA_P384_SHA384);
        let p256_ca = TestCa::new("P256 CA", &PKCS_ECDSA_P256_SHA256);
        let client_leaf = p256_ca.issue_leaf("client", &PKCS_ECDSA_P384_SHA384, true);
        let server_leaf = p256_ca.issue_leaf("backend.local", &PKCS_ECDSA_P384_SHA384, false);
        let enforce = Arc::new(CompiledRuleSet::compile(&p256_blocked_rule_set()).unwrap());
        let both_roots = root_store(&[p384_ca.cert_der.clone(), p256_ca.cert_der.clone()]);
        let single_p256_root = root_store(std::slice::from_ref(&p256_ca.cert_der));
        let server_name = ServerName::try_from("backend.local".to_string()).unwrap();

        let count_rejected = |m: &crate::metrics::ProxyMetrics, dir: &str| -> u64 {
            m.tls_policy_violations_total
                .with_label_values(&[dir, "rejected", "trust_anchor_key", "p256"])
                .get()
        };

        // 1. Frontend AllowValidOnly: P-384 leaf signed by P-256 CA.
        let (m1, _r1) = crate::metrics::ProxyMetrics::isolated();
        let rec1 = Arc::new(TlsComplianceRecorder::new(&m1));
        let inner_strict = WebPkiClientVerifier::builder_with_provider(
            Arc::new(both_roots.clone()),
            crate::tls::crypto_provider(),
        )
        .build()
        .unwrap();
        let v_strict = PolicyClientCertVerifier::from_root_store(
            inner_strict,
            &both_roots,
            Arc::clone(&enforce),
            false,
        )
        .with_audit(None, Some(Arc::clone(&rec1)));
        let err = v_strict
            .verify_client_cert(&client_leaf.cert_der, &[], UnixTime::now())
            .unwrap_err();
        assert_eq!(
            crate::tls_compliance::attribute_frontend_handshake_error(&err, None, None, false),
            FailureReason::TrustAnchorKey
        );
        assert_eq!(count_rejected(&m1, "frontend"), 1);

        // 2. Frontend AllowInsecureFallback: P-384 leaf signed by P-256 CA.
        let (m2, _r2) = crate::metrics::ProxyMetrics::isolated();
        let rec2 = Arc::new(TlsComplianceRecorder::new(&m2));
        let inner_unauth = WebPkiClientVerifier::builder_with_provider(
            Arc::new(both_roots.clone()),
            crate::tls::crypto_provider(),
        )
        .allow_unauthenticated()
        .build()
        .unwrap();
        let inner_fb = Arc::new(crate::tls::InsecureFallbackVerifier {
            inner: inner_unauth,
        });
        let v_fb = PolicyClientCertVerifier::from_root_store(
            inner_fb,
            &both_roots,
            Arc::clone(&enforce),
            true,
        )
        .with_audit(None, Some(Arc::clone(&rec2)));
        let err = v_fb
            .verify_client_cert(&client_leaf.cert_der, &[], UnixTime::now())
            .unwrap_err();
        assert_eq!(
            crate::tls_compliance::attribute_frontend_handshake_error(&err, None, None, false),
            FailureReason::TrustAnchorKey
        );
        assert_eq!(count_rejected(&m2, "frontend"), 1);

        // 3. Backend single-CA (P-256 CA only) and dual-CA ([P-384 CA, P-256 CA]).
        for (label, roots) in [
            ("single-p256-ca", &single_p256_root),
            ("dual-ca", &both_roots),
        ] {
            let (m, _r) = crate::metrics::ProxyMetrics::isolated();
            let rec = Arc::new(TlsComplianceRecorder::new(&m));
            let inner = rustls::client::WebPkiServerVerifier::builder_with_provider(
                Arc::new(roots.clone()),
                crate::tls::crypto_provider(),
            )
            .build()
            .unwrap();
            let v = PolicyServerCertVerifier::verified(inner, roots, Arc::clone(&enforce))
                .with_audit(None, Some(rec));
            let err = v
                .verify_server_cert(
                    &server_leaf.cert_der,
                    &[],
                    &server_name,
                    &[],
                    UnixTime::now(),
                )
                .unwrap_err();
            assert_eq!(
                crate::tls_compliance::attribute_backend_handshake_error(&err, None),
                FailureReason::TrustAnchorKey,
                "{label}: expected TrustAnchorKey failure reason"
            );
            assert_eq!(
                count_rejected(&m, "backend"),
                1,
                "{label}: expected 1 rejected trust_anchor_key/p256 violation"
            );
        }

        // 4. Production inner_err branch: inner built with compliant-only (P-384) roots
        //    while wrapper tracks both_roots.
        let p384_only_roots = root_store(std::slice::from_ref(&p384_ca.cert_der));

        let (m4, _r4) = crate::metrics::ProxyMetrics::isolated();
        let rec4 = Arc::new(TlsComplianceRecorder::new(&m4));
        let inner_cli_filtered = WebPkiClientVerifier::builder_with_provider(
            Arc::new(p384_only_roots.clone()),
            crate::tls::crypto_provider(),
        )
        .build()
        .unwrap();
        let v_cli_filtered = PolicyClientCertVerifier::from_root_store(
            inner_cli_filtered,
            &both_roots,
            Arc::clone(&enforce),
            false,
        )
        .with_audit(None, Some(rec4));
        let err = v_cli_filtered
            .verify_client_cert(&client_leaf.cert_der, &[], UnixTime::now())
            .unwrap_err();
        assert_eq!(
            crate::tls_compliance::attribute_frontend_handshake_error(&err, None, None, false),
            FailureReason::TrustAnchorKey
        );
        assert_eq!(count_rejected(&m4, "frontend"), 1);

        let (m5, _r5) = crate::metrics::ProxyMetrics::isolated();
        let rec5 = Arc::new(TlsComplianceRecorder::new(&m5));
        let inner_srv_filtered = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(p384_only_roots),
            crate::tls::crypto_provider(),
        )
        .build()
        .unwrap();
        let v_srv_filtered =
            PolicyServerCertVerifier::verified(inner_srv_filtered, &both_roots, enforce)
                .with_audit(None, Some(rec5));
        let err = v_srv_filtered
            .verify_server_cert(
                &server_leaf.cert_der,
                &[],
                &server_name,
                &[],
                UnixTime::now(),
            )
            .unwrap_err();
        assert_eq!(
            crate::tls_compliance::attribute_backend_handshake_error(&err, None),
            FailureReason::TrustAnchorKey
        );
        assert_eq!(count_rejected(&m5, "backend"), 1);
    }
}
