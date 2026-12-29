//! MIP-0002 Phase 3 dataplane TLS compliance telemetry, upfront `ClientHello`
//! classification, failure attribution, rate-limited compliance logging, and
//! linearizable stale-policy connection tracking.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::error::Error as StdError;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arc_swap::ArcSwap;
use minkgw_types::spki::CertKeyAlgorithm;
use minkgw_types::tls_policy_schema::DIGEST_DEFAULT;
use prometheus::IntGauge;
use rustls::server::ClientHello;
use rustls::{
    CipherSuite, Error as TlsError, NamedGroup, PeerIncompatible, ProtocolVersion,
    SignatureAlgorithm, SignatureScheme,
};
use tokio::time::Instant;

use crate::metrics::{ProxyMetrics, TlsMetricsHandles};
use crate::tls_policy::CompiledRuleSet;

/// Structured compliance log target (MIP-0002 §4.2).
pub const COMPLIANCE_LOG_TARGET: &str = "minkgw_dataplane::tls_compliance";

/// Token-bucket burst size per `(direction, reason, algorithm)`.
pub const LOG_BUCKET_BURST: u64 = 10;

/// Token-bucket refill interval (1 token per second).
pub const LOG_BUCKET_REFILL_INTERVAL: Duration = Duration::from_secs(1);

/// High bit marking a [`StalePolicyEpoch`] as superseded by a newer `enforce_policy_digest`.
const STALE_BIT: u64 = 1 << 63;

/// Maximum Unicode scalar values retained for `cert_subject_cn` in compliance logs.
const MAX_LOG_CN_CHARS: usize = 128;

/// Maximum Unicode scalar values retained for `sni` in compliance logs.
const MAX_LOG_SNI_CHARS: usize = 255;

// ---------------------------------------------------------------------------
// Bounded label enums
// ---------------------------------------------------------------------------

/// TLS connection direction for compliance metrics and logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TlsDirection {
    Frontend,
    Backend,
}

impl TlsDirection {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Frontend => "frontend",
            Self::Backend => "backend",
        }
    }
}

/// Enforcement disposition for a recorded TLS policy violation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ComplianceAction {
    Rejected,
    Audited,
}

impl ComplianceAction {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rejected => "rejected",
            Self::Audited => "audited",
        }
    }
}

/// Bounded reason label for `minkgw_tls_handshake_failures_total`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FailureReason {
    KxGroup,
    SignatureScheme,
    TlsVersion,
    CipherSuite,
    ServerCertKey,
    ClientCertKey,
    BackendCertKey,
    TrustAnchorKey,
    NoClientCert,
    PeerAlert,
    Timeout,
    Other,
}

impl FailureReason {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::KxGroup => "kx_group",
            Self::SignatureScheme => "signature_scheme",
            Self::TlsVersion => "tls_version",
            Self::CipherSuite => "cipher_suite",
            Self::ServerCertKey => "server_cert_key",
            Self::ClientCertKey => "client_cert_key",
            Self::BackendCertKey => "backend_cert_key",
            Self::TrustAnchorKey => "trust_anchor_key",
            Self::NoClientCert => "no_client_cert",
            Self::PeerAlert => "peer_alert",
            Self::Timeout => "timeout",
            Self::Other => "other",
        }
    }
}

/// Bounded reason label for `minkgw_tls_policy_violations_total`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ViolationReason {
    KxGroup,
    SignatureScheme,
    ServerCertKey,
    ClientCertKey,
    BackendCertKey,
    TrustAnchorKey,
    TlsVersion,
    CipherSuite,
}

impl ViolationReason {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::KxGroup => "kx_group",
            Self::SignatureScheme => "signature_scheme",
            Self::ServerCertKey => "server_cert_key",
            Self::ClientCertKey => "client_cert_key",
            Self::BackendCertKey => "backend_cert_key",
            Self::TrustAnchorKey => "trust_anchor_key",
            Self::TlsVersion => "tls_version",
            Self::CipherSuite => "cipher_suite",
        }
    }
}

/// Bounded role label for `minkgw_tls_noncompliant_certs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CertRole {
    Listener,
    BackendClient,
    FrontendCa,
    BackendCa,
}

impl CertRole {
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Listener => "listener",
            Self::BackendClient => "backend_client",
            Self::FrontendCa => "frontend_ca",
            Self::BackendCa => "backend_ca",
        }
    }
}

// ---------------------------------------------------------------------------
// IANA & bounded algorithm label helpers
// ---------------------------------------------------------------------------

/// IANA protocol version label for Prometheus metrics and compliance logs.
#[inline]
pub fn protocol_version_label(version: ProtocolVersion) -> &'static str {
    match version {
        ProtocolVersion::TLSv1_3 => "TLSv1.3",
        ProtocolVersion::TLSv1_2 => "TLSv1.2",
        ProtocolVersion::TLSv1_1 => "TLSv1.1",
        ProtocolVersion::TLSv1_0 => "TLSv1.0",
        _ => "unknown",
    }
}

/// Bounded IANA named group label for Prometheus metrics and compliance logs.
#[inline]
pub fn kx_group_label(group: NamedGroup) -> &'static str {
    match group {
        NamedGroup::X25519 => "X25519",
        NamedGroup::secp256r1 => "secp256r1",
        NamedGroup::secp384r1 => "secp384r1",
        NamedGroup::secp521r1 => "secp521r1",
        NamedGroup::X25519MLKEM768 => "X25519MLKEM768",
        NamedGroup::MLKEM768 => "MLKEM768",
        NamedGroup::MLKEM1024 => "MLKEM1024",
        NamedGroup::FFDHE2048 => "ffdhe2048",
        NamedGroup::FFDHE3072 => "ffdhe3072",
        NamedGroup::FFDHE4096 => "ffdhe4096",
        _ => "other",
    }
}

/// Bounded IANA cipher suite label for Prometheus metrics and compliance logs.
#[inline]
pub fn cipher_suite_label(suite: CipherSuite) -> &'static str {
    match suite {
        CipherSuite::TLS13_AES_256_GCM_SHA384 => "TLS_AES_256_GCM_SHA384",
        CipherSuite::TLS13_AES_128_GCM_SHA256 => "TLS_AES_128_GCM_SHA256",
        CipherSuite::TLS13_CHACHA20_POLY1305_SHA256 => "TLS_CHACHA20_POLY1305_SHA256",
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 => {
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
        }
        CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 => {
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"
        }
        CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 => {
            "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"
        }
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 => {
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
        }
        CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 => {
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
        }
        CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 => {
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"
        }
        _ => "other",
    }
}

/// Bounded IANA signature scheme label for Prometheus metrics and compliance logs.
#[inline]
pub fn signature_scheme_label(scheme: SignatureScheme) -> &'static str {
    match scheme {
        SignatureScheme::ECDSA_NISTP256_SHA256 => "ecdsa_secp256r1_sha256",
        SignatureScheme::ECDSA_NISTP384_SHA384 => "ecdsa_secp384r1_sha384",
        SignatureScheme::ECDSA_NISTP521_SHA512 => "ecdsa_secp521r1_sha512",
        SignatureScheme::RSA_PKCS1_SHA256 => "rsa_pkcs1_sha256",
        SignatureScheme::RSA_PKCS1_SHA384 => "rsa_pkcs1_sha384",
        SignatureScheme::RSA_PKCS1_SHA512 => "rsa_pkcs1_sha512",
        SignatureScheme::RSA_PSS_SHA256 => "rsa_pss_rsae_sha256",
        SignatureScheme::RSA_PSS_SHA384 => "rsa_pss_rsae_sha384",
        SignatureScheme::RSA_PSS_SHA512 => "rsa_pss_rsae_sha512",
        SignatureScheme::ED25519 => "ed25519",
        SignatureScheme::ED448 => "ed448",
        _ => "other",
    }
}

/// Strictly bounded algorithm label for certificate key violations and gauges.
#[inline]
pub fn algorithm_label(alg: &CertKeyAlgorithm) -> &'static str {
    match alg {
        CertKeyAlgorithm::P256 => "p256",
        CertKeyAlgorithm::P384 => "p384",
        CertKeyAlgorithm::P521 => "p521",
        CertKeyAlgorithm::Ed25519 => "ed25519",
        CertKeyAlgorithm::Rsa(bits) => match *bits {
            0..=2047 => "rsa_lt2048",
            2048 => "rsa2048",
            2049..=3071 => "rsa_lt3072",
            3072 => "rsa3072",
            3073..=4095 => "rsa_lt4096",
            4096 => "rsa4096",
            _ => "rsa_gt4096",
        },
        CertKeyAlgorithm::Other(_) => "other",
    }
}

#[inline]
fn is_tls13_suite(suite: CipherSuite) -> bool {
    matches!(
        suite,
        CipherSuite::TLS13_AES_128_GCM_SHA256
            | CipherSuite::TLS13_AES_256_GCM_SHA384
            | CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
            | CipherSuite::TLS13_AES_128_CCM_SHA256
            | CipherSuite::TLS13_AES_128_CCM_8_SHA256
    )
}

/// Extract `(serial_hex, subject_cn)` from a DER-encoded X.509 certificate for
/// compliance logs without invoking `webpki`.
pub(crate) fn extract_cert_log_metadata(cert_der: &[u8]) -> (Option<String>, Option<String>) {
    let Ok(([], cert)) = x509_parser::parse_x509_certificate(cert_der) else {
        return (None, None);
    };
    let serial = Some(cert.tbs_certificate.raw_serial_as_string());
    let cn = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|attr| attr.as_str().ok())
        .map(str::to_string);
    (serial, cn)
}

// ---------------------------------------------------------------------------
// Upfront ClientHello classification & audit evaluation
// ---------------------------------------------------------------------------

/// Bounded snapshot of a peer's TLS `ClientHello` captured before the handshake
/// executes so compliance auditing and failure attribution remain accurate even
/// if `rustls` drops the buffered hello on error.
///
/// `rustls 0.23` exposes no `supported_versions()` accessor on `ClientHello`, so
/// `offers_tls13` is inferred from the presence of any TLS 1.3 cipher suite in
/// `cipher_suites()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientHelloSummary {
    pub sni: Option<String>,
    /// Deduplicated provider-supported offered named groups (bounded by provider table).
    pub named_groups: Vec<NamedGroup>,
    /// Deduplicated provider-supported offered signature schemes (bounded by provider table).
    pub signature_schemes: Vec<SignatureScheme>,
    /// Deduplicated provider-supported offered cipher suites (bounded by provider table).
    pub cipher_suites: Vec<CipherSuite>,
    pub has_named_groups_ext: bool,
    pub offered_any_named_group: bool,
    pub sample_named_group_label: &'static str,
    pub offered_any_signature_scheme: bool,
    pub sample_signature_scheme_label: &'static str,
    pub offered_any_cipher_suite: bool,
    pub sample_cipher_suite_label: &'static str,
    pub offers_tls13: bool,
}

impl ClientHelloSummary {
    /// Construct a summary directly from offered protocol slices by scanning
    /// the full offer once and retaining only deduplicated provider-supported
    /// IDs, presence flags, and first known diagnostic labels.
    pub fn from_offered(
        sni: Option<String>,
        named_groups: Option<&[NamedGroup]>,
        signature_schemes: &[SignatureScheme],
        cipher_suites: &[CipherSuite],
    ) -> Self {
        let provider = crate::tls::crypto_provider();
        let has_named_groups_ext = named_groups.is_some();

        let mut retained_groups = Vec::new();
        let mut offered_any_named_group = false;
        let mut sample_named_group_label = "other";
        if let Some(groups) = named_groups {
            offered_any_named_group = !groups.is_empty();
            for &g in groups {
                if sample_named_group_label == "other" {
                    let lbl = kx_group_label(g);
                    if lbl != "other" {
                        sample_named_group_label = lbl;
                    }
                }
                if provider.kx_groups.iter().any(|k| k.name() == g) && !retained_groups.contains(&g)
                {
                    retained_groups.push(g);
                }
            }
        }

        let mut retained_schemes = Vec::new();
        let offered_any_signature_scheme = !signature_schemes.is_empty();
        let mut sample_signature_scheme_label = "other";
        for &s in signature_schemes {
            if sample_signature_scheme_label == "other" {
                let lbl = signature_scheme_label(s);
                if lbl != "other" {
                    sample_signature_scheme_label = lbl;
                }
            }
            if provider
                .signature_verification_algorithms
                .mapping
                .iter()
                .any(|(scheme, _)| *scheme == s)
                && !retained_schemes.contains(&s)
            {
                retained_schemes.push(s);
            }
        }

        let mut retained_suites = Vec::new();
        let offered_any_cipher_suite = !cipher_suites.is_empty();
        let mut sample_cipher_suite_label = "other";
        let mut offers_tls13 = false;
        for &c in cipher_suites {
            if is_tls13_suite(c) {
                offers_tls13 = true;
            }
            if sample_cipher_suite_label == "other" {
                let lbl = cipher_suite_label(c);
                if lbl != "other" {
                    sample_cipher_suite_label = lbl;
                }
            }
            if provider.cipher_suites.iter().any(|cs| cs.suite() == c)
                && !retained_suites.contains(&c)
            {
                retained_suites.push(c);
            }
        }

        Self {
            sni,
            named_groups: retained_groups,
            signature_schemes: retained_schemes,
            cipher_suites: retained_suites,
            has_named_groups_ext,
            offered_any_named_group,
            sample_named_group_label,
            offered_any_signature_scheme,
            sample_signature_scheme_label,
            offered_any_cipher_suite,
            sample_cipher_suite_label,
            offers_tls13,
        }
    }
}

/// Capture a bounded [`ClientHelloSummary`] from a `rustls::server::ClientHello`.
pub fn classify_client_hello(client_hello: &ClientHello<'_>) -> ClientHelloSummary {
    ClientHelloSummary::from_offered(
        client_hello.server_name().map(str::to_string),
        client_hello.named_groups(),
        client_hello.signature_schemes(),
        client_hello.cipher_suites(),
    )
}

fn rule_set_allows_group(rs: &CompiledRuleSet, group: NamedGroup) -> bool {
    rs.provider.kx_groups.iter().any(|g| g.name() == group)
}

fn rule_set_allows_cipher_suite(rs: &CompiledRuleSet, suite: CipherSuite) -> bool {
    rs.provider.cipher_suites.iter().any(|s| s.suite() == suite)
}

fn rule_set_allows_cipher_suite_for_version(
    rs: &CompiledRuleSet,
    suite: CipherSuite,
    version: ProtocolVersion,
    resolved_key_alg: Option<SignatureAlgorithm>,
) -> bool {
    rs.provider.cipher_suites.iter().any(|s| {
        s.suite() == suite
            && s.version().version == version
            && resolved_key_alg.is_none_or(|alg| s.usable_for_signature_algorithm(alg))
    })
}

/// Evaluate a [`ClientHelloSummary`] against an **effective `enforce ∩ audit`**
/// [`CompiledRuleSet`].
///
/// Restricts cipher-suite overlap to the protocol version that `rustls` will
/// select from `audit_rule_set.protocol_versions` (TLS 1.3 first when offered
/// and enabled; otherwise TLS 1.2), matching `rustls`'s negotiation behavior.
/// Because `rustls 0.23` exposes no `supported_versions()` accessor on
/// `ClientHello`, `offers_tls13` is a hint inferred from TLS 1.3 cipher suites;
/// callers with post-handshake access should confirm the negotiated version on
/// handshake success.
///
/// When `resolved_leaf_key` is provided, both TLS 1.2 cipher suites and
/// signature schemes are restricted to algorithms usable with that listener
/// key and the effective TLS version, matching `SigningKey::choose_scheme`
/// even on resumed handshakes where the signing callback does not run.
///
/// Records a violation for a dimension **only when the offered set contains zero
/// allowed members**: e.g. `[secp256r1, X25519]` is NOT flagged when `X25519` is
/// permitted, while `secp256r1`-only IS flagged, and `[X25519, secp256r1]` IS
/// flagged when `enforce` blocks `P-256` and `audit` blocks `X25519`.
pub fn evaluate_client_hello_audit(
    summary: &ClientHelloSummary,
    audit_rule_set: &CompiledRuleSet,
    resolved_leaf_key: Option<&CertKeyAlgorithm>,
) -> Vec<(ViolationReason, &'static str)> {
    let resolved_key_alg = resolved_leaf_key.and_then(crate::tls_policy::cert_key_to_sig_alg);
    let mut violations = Vec::new();

    let server_allows_tls13 = audit_rule_set
        .protocol_versions
        .iter()
        .any(|v| v.version == ProtocolVersion::TLSv1_3);
    let server_allows_tls12 = audit_rule_set
        .protocol_versions
        .iter()
        .any(|v| v.version == ProtocolVersion::TLSv1_2);

    if !server_allows_tls12 && !summary.offers_tls13 {
        violations.push((ViolationReason::TlsVersion, "TLSv1.2"));
    }

    if summary.has_named_groups_ext
        && summary.offered_any_named_group
        && !summary
            .named_groups
            .iter()
            .copied()
            .any(|g| rule_set_allows_group(audit_rule_set, g))
    {
        violations.push((ViolationReason::KxGroup, summary.sample_named_group_label));
    }

    let effective_version = if server_allows_tls13 && (summary.offers_tls13 || !server_allows_tls12)
    {
        ProtocolVersion::TLSv1_3
    } else {
        ProtocolVersion::TLSv1_2
    };

    let has_usable_allowed_scheme = summary.signature_schemes.iter().copied().any(|s| {
        audit_rule_set.allows_scheme(s)
            && resolved_leaf_key
                .is_none_or(|k| crate::tls_policy::key_usable_for_scheme(k, s, effective_version))
    });
    if summary.offered_any_signature_scheme && !has_usable_allowed_scheme {
        let alg = summary
            .signature_schemes
            .iter()
            .copied()
            .find(|s| {
                !audit_rule_set.allows_scheme(*s)
                    && resolved_leaf_key.is_none_or(|k| {
                        crate::tls_policy::key_usable_for_scheme(k, *s, effective_version)
                    })
                    && signature_scheme_label(*s) != "other"
            })
            .or_else(|| {
                summary.signature_schemes.iter().copied().find(|s| {
                    !audit_rule_set.allows_scheme(*s) && signature_scheme_label(*s) != "other"
                })
            })
            .map(signature_scheme_label)
            .unwrap_or(summary.sample_signature_scheme_label);
        violations.push((ViolationReason::SignatureScheme, alg));
    }

    if summary.offered_any_cipher_suite
        && !summary.cipher_suites.iter().copied().any(|c| {
            rule_set_allows_cipher_suite_for_version(
                audit_rule_set,
                c,
                effective_version,
                resolved_key_alg,
            )
        })
    {
        violations.push((
            ViolationReason::CipherSuite,
            summary.sample_cipher_suite_label,
        ));
    }

    violations
}

// ---------------------------------------------------------------------------
// Frontend handshake error attribution
// ---------------------------------------------------------------------------

fn attribute_peer_incompatible(
    incompat: &PeerIncompatible,
    summary: Option<&ClientHelloSummary>,
    enforce: Option<&CompiledRuleSet>,
) -> FailureReason {
    // Prefer TLS version mismatch when `enforce`'s effective `protocol_versions`
    // exclude TLS 1.2 (e.g. `min_tls_version: TLS1_3` or TLS 1.3-only suites)
    // and the client offered no TLS 1.3 suites (rustls often surfaces this as
    // `NoCipherSuitesInCommon`).
    if let (Some(summary), Some(enforce)) = (summary, enforce)
        && !enforce
            .protocol_versions
            .iter()
            .any(|v| v.version == ProtocolVersion::TLSv1_2)
        && !summary.offers_tls13
    {
        return FailureReason::TlsVersion;
    }

    match incompat {
        PeerIncompatible::NoKxGroupsInCommon
        | PeerIncompatible::NamedGroupsExtensionRequired
        | PeerIncompatible::KeyShareExtensionRequired => FailureReason::KxGroup,
        PeerIncompatible::NoSignatureSchemesInCommon
        | PeerIncompatible::NoCertificateRequestSignatureSchemesInCommon
        | PeerIncompatible::SignatureAlgorithmsExtensionRequired => FailureReason::SignatureScheme,
        PeerIncompatible::NoCipherSuitesInCommon => FailureReason::CipherSuite,
        PeerIncompatible::Tls12NotOffered
        | PeerIncompatible::Tls12NotOfferedOrEnabled
        | PeerIncompatible::Tls13RequiredForQuic
        | PeerIncompatible::ServerDoesNotSupportTls12Or13
        | PeerIncompatible::ServerTlsVersionIsDisabledByOurConfig
        | PeerIncompatible::SupportedVersionsExtensionRequired => FailureReason::TlsVersion,
        _ => {
            if let (Some(summary), Some(enforce)) = (summary, enforce) {
                if summary.has_named_groups_ext
                    && summary.offered_any_named_group
                    && !summary
                        .named_groups
                        .iter()
                        .copied()
                        .any(|g| rule_set_allows_group(enforce, g))
                {
                    return FailureReason::KxGroup;
                }
                if summary.offered_any_signature_scheme
                    && !summary
                        .signature_schemes
                        .iter()
                        .copied()
                        .any(|s| enforce.allows_scheme(s))
                {
                    return FailureReason::SignatureScheme;
                }
                if summary.offered_any_cipher_suite
                    && !summary
                        .cipher_suites
                        .iter()
                        .copied()
                        .any(|c| rule_set_allows_cipher_suite(enforce, c))
                {
                    return FailureReason::CipherSuite;
                }
            }
            FailureReason::Other
        }
    }
}

fn extract_peer_incompatible<'a>(
    err: &'a (dyn StdError + 'static),
) -> Option<&'a PeerIncompatible> {
    let mut current: Option<&'a (dyn StdError + 'static)> = Some(err);
    while let Some(e) = current {
        if let Some(TlsError::PeerIncompatible(incompat)) = e.downcast_ref::<TlsError>() {
            return Some(incompat);
        }
        if let Some(io_err) = e.downcast_ref::<std::io::Error>()
            && let Some(inner) = io_err.get_ref()
            && let Some(TlsError::PeerIncompatible(incompat)) = inner.downcast_ref::<TlsError>()
        {
            return Some(incompat);
        }
        current = e.source();
    }
    None
}

fn infer_rejected_tls_version(
    err: &(dyn StdError + 'static),
    summary: Option<&ClientHelloSummary>,
    enforce: Option<&CompiledRuleSet>,
) -> &'static str {
    let allows_tls12 = enforce.is_some_and(|rs| {
        rs.protocol_versions
            .iter()
            .any(|v| v.version == ProtocolVersion::TLSv1_2)
    });
    let allows_tls13 = enforce.is_some_and(|rs| {
        rs.protocol_versions
            .iter()
            .any(|v| v.version == ProtocolVersion::TLSv1_3)
    });
    let client_offers_tls13 = summary.is_some_and(|s| s.offers_tls13);
    let client_offers_tls12 =
        summary.is_some_and(|s| s.cipher_suites.iter().any(|c| !is_tls13_suite(*c)));
    let incompat = extract_peer_incompatible(err);

    if matches!(
        incompat,
        Some(PeerIncompatible::Tls12NotOffered | PeerIncompatible::Tls12NotOfferedOrEnabled)
    ) {
        return if allows_tls12 && !allows_tls13 && client_offers_tls13 {
            "TLSv1.3"
        } else {
            "other"
        };
    }
    if allows_tls13 && !allows_tls12 {
        return if (!client_offers_tls13
            || matches!(
                incompat,
                Some(PeerIncompatible::SupportedVersionsExtensionRequired)
            ))
            && client_offers_tls12
        {
            "TLSv1.2"
        } else {
            "other"
        };
    }
    if allows_tls12 && !allows_tls13 {
        return if client_offers_tls13 && !client_offers_tls12 {
            "TLSv1.3"
        } else {
            "other"
        };
    }
    "other"
}

/// Map a frontend handshake [`FailureReason`] under an active `enforce` policy
/// to `(ViolationReason, algorithm_label)` for reasons rejected directly by
/// `rustls` before policy callbacks run (`KxGroup`, `TlsVersion`, `CipherSuite`).
pub fn frontend_policy_rejection_violation(
    err: &(dyn StdError + 'static),
    reason: FailureReason,
    summary: Option<&ClientHelloSummary>,
    enforce: Option<&CompiledRuleSet>,
) -> Option<(ViolationReason, &'static str)> {
    match reason {
        FailureReason::KxGroup => Some((
            ViolationReason::KxGroup,
            summary.map_or("other", |s| s.sample_named_group_label),
        )),
        FailureReason::TlsVersion => Some((
            ViolationReason::TlsVersion,
            infer_rejected_tls_version(err, summary, enforce),
        )),
        FailureReason::CipherSuite => Some((
            ViolationReason::CipherSuite,
            summary.map_or("other", |s| s.sample_cipher_suite_label),
        )),
        _ => None,
    }
}

/// Attribute a frontend TLS handshake failure to a bounded [`FailureReason`].
pub fn attribute_frontend_handshake_error(
    err: &(dyn StdError + 'static),
    summary: Option<&ClientHelloSummary>,
    enforce: Option<&CompiledRuleSet>,
    sni_blocked: bool,
) -> FailureReason {
    if sni_blocked {
        return FailureReason::ServerCertKey;
    }

    if let Some(reason) = crate::tls_policy::extract_tls_policy_rejection_reason(err) {
        return reason;
    }

    let mut current: Option<&(dyn StdError + 'static)> = Some(err);
    while let Some(e) = current {
        if e.downcast_ref::<tokio::time::error::Elapsed>().is_some() {
            return FailureReason::Timeout;
        }
        if let Some(io_err) = e.downcast_ref::<std::io::Error>() {
            if io_err.kind() == std::io::ErrorKind::TimedOut {
                return FailureReason::Timeout;
            }
            if let Some(inner) = io_err.get_ref() {
                if let Some(tls_err) = inner.downcast_ref::<TlsError>() {
                    return attribute_tls_error(tls_err, summary, enforce);
                }
                if inner
                    .downcast_ref::<tokio::time::error::Elapsed>()
                    .is_some()
                {
                    return FailureReason::Timeout;
                }
            }
        }
        if let Some(tls_err) = e.downcast_ref::<TlsError>() {
            return attribute_tls_error(tls_err, summary, enforce);
        }
        current = e.source();
    }

    FailureReason::Other
}

fn attribute_tls_error(
    tls_err: &TlsError,
    summary: Option<&ClientHelloSummary>,
    enforce: Option<&CompiledRuleSet>,
) -> FailureReason {
    match tls_err {
        TlsError::NoCertificatesPresented => FailureReason::NoClientCert,
        TlsError::AlertReceived(_) => FailureReason::PeerAlert,
        TlsError::General(msg) => {
            if msg.contains("incompatible signing key") {
                FailureReason::SignatureScheme
            } else if msg.contains("no server certificate") {
                FailureReason::ServerCertKey
            } else {
                FailureReason::Other
            }
        }
        TlsError::PeerIncompatible(incompat) => {
            attribute_peer_incompatible(incompat, summary, enforce)
        }
        other => crate::tls_policy::extract_tls_policy_rejection_reason(other)
            .unwrap_or(FailureReason::Other),
    }
}

/// Attribute a backend TLS handshake failure to a bounded [`FailureReason`].
pub fn attribute_backend_handshake_error(
    err: &(dyn StdError + 'static),
    enforce: Option<&CompiledRuleSet>,
) -> FailureReason {
    let mut current: Option<&(dyn StdError + 'static)> = Some(err);
    while let Some(e) = current {
        if e.downcast_ref::<tokio::time::error::Elapsed>().is_some()
            || e.downcast_ref::<crate::connect::ConnectTimeout>().is_some()
        {
            return FailureReason::Timeout;
        }
        if let Some(io_err) = e.downcast_ref::<std::io::Error>() {
            if io_err.kind() == std::io::ErrorKind::TimedOut {
                return FailureReason::Timeout;
            }
            if let Some(inner) = io_err.get_ref() {
                if let Some(tls_err) = inner.downcast_ref::<TlsError>() {
                    return attribute_backend_tls_error(tls_err, enforce);
                }
                if inner
                    .downcast_ref::<tokio::time::error::Elapsed>()
                    .is_some()
                    || inner
                        .downcast_ref::<crate::connect::ConnectTimeout>()
                        .is_some()
                {
                    return FailureReason::Timeout;
                }
            }
        }
        if let Some(tls_err) = e.downcast_ref::<TlsError>() {
            return attribute_backend_tls_error(tls_err, enforce);
        }
        current = e.source();
    }

    FailureReason::Other
}

fn attribute_backend_tls_error(
    tls_err: &TlsError,
    enforce: Option<&CompiledRuleSet>,
) -> FailureReason {
    if let Some(reason) = crate::tls_policy::extract_tls_policy_rejection_reason(tls_err) {
        return reason;
    }
    match tls_err {
        TlsError::AlertReceived(_) => FailureReason::PeerAlert,
        TlsError::PeerIncompatible(incompat) => {
            attribute_peer_incompatible(incompat, None, enforce)
        }
        _ => FailureReason::Other,
    }
}

/// Tracks whether an outbound TLS handshake is currently in flight and ensures
/// at most one backend `timeout` failure is recorded per dial across nested
/// timeouts (e.g. `ConnectLimit` + `STEP_TIMEOUT`, or `ext_authz` `timeout_at`).
///
/// Intentionally does not clear `in_flight` in `Drop`, because future
/// cancellation drops the dial future before the outer timeout handler calls
/// [`Self::record_timeout_if_in_flight`].
#[derive(Clone, Default)]
pub struct TlsHandshakePhase {
    in_flight: Arc<AtomicBool>,
}

impl TlsHandshakePhase {
    pub fn new() -> Self {
        Self::default()
    }

    /// Mark that TCP connect succeeded and the TLS handshake is starting.
    #[inline]
    pub fn enter_tls(&self) {
        self.in_flight.store(true, Ordering::Release);
    }

    /// Mark that the TLS handshake completed (whether `Ok` or `Err`).
    #[inline]
    pub fn exit_tls(&self) {
        self.in_flight.store(false, Ordering::Release);
    }

    /// If cancelled while a TLS handshake was in flight, atomically clear
    /// the flag and record a single backend `timeout` handshake failure.
    #[inline]
    pub fn record_timeout_if_in_flight(&self, recorder: &TlsComplianceRecorder) -> bool {
        if self.in_flight.swap(false, Ordering::AcqRel) {
            recorder.record_handshake_failure(TlsDirection::Backend, FailureReason::Timeout);
            true
        } else {
            false
        }
    }
}

/// Record a backend TLS client-config build failure consistently across
/// HTTPRoute, `TLSRoute` `Terminate`, `RequestMirror`, and `ext_authz` based on
/// the typed [`crate::tls::BackendTlsConfigError`] returned by the builder.
pub fn record_backend_config_build_failure(
    recorder: &TlsComplianceRecorder,
    err: &crate::tls::BackendTlsConfigError,
    backend_service: Option<&str>,
    backend_port: Option<u16>,
    sni: Option<&str>,
) {
    let record_policy_err =
        |failure: FailureReason, reason: ViolationReason, alg: Option<&CertKeyAlgorithm>| {
            recorder.record_handshake_failure(TlsDirection::Backend, failure);
            let mut ev = ComplianceEvent::new(
                TlsDirection::Backend,
                ComplianceAction::Rejected,
                reason,
                alg.map_or("other", algorithm_label),
            );
            ev.backend_service = backend_service.map(str::to_string);
            ev.backend_port = backend_port;
            ev.sni = sni.map(str::to_string);
            recorder.record_violation(&ev);
        };
    match err {
        crate::tls::BackendTlsConfigError::AllTrustAnchorsBlockedByPolicy {
            blocked_alg, ..
        } => record_policy_err(
            FailureReason::TrustAnchorKey,
            ViolationReason::TrustAnchorKey,
            blocked_alg.as_ref(),
        ),
        crate::tls::BackendTlsConfigError::ClientCertBlockedByPolicy { blocked_alg, .. } => {
            record_policy_err(
                FailureReason::ClientCertKey,
                ViolationReason::ClientCertKey,
                blocked_alg.as_ref(),
            );
        }
        crate::tls::BackendTlsConfigError::UnusableTrustAnchors(_)
        | crate::tls::BackendTlsConfigError::Other(_) => {
            recorder.record_handshake_failure(TlsDirection::Backend, FailureReason::Other);
        }
    }
}

/// Record a controller-blocked Gateway backend client certificate
/// (`GatewayBackendTls.cert_blocked == true`) uniformly across HTTPRoute,
/// `TLSRoute` `Terminate`, `RequestMirror`, and `ext_authz`.
#[cold]
pub fn record_controller_blocked_client_cert(
    recorder: &TlsComplianceRecorder,
    backend_service: Option<&str>,
    backend_port: Option<u16>,
    sni: Option<&str>,
) {
    let err = crate::tls::BackendTlsConfigError::ClientCertBlockedByPolicy {
        blocked_alg: None,
        message: "Gateway backend client certificate is blocked by TLS crypto policy".to_string(),
    };
    record_backend_config_build_failure(recorder, &err, backend_service, backend_port, sni);
}

// ---------------------------------------------------------------------------
// Structured compliance logging (token bucket clocked by tokio::time::Instant)
// ---------------------------------------------------------------------------

/// Structured payload emitted at `WARN` to target `minkgw_dataplane::tls_compliance`.
/// Never contains private keys, PEM material, or request payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComplianceEvent {
    pub direction: TlsDirection,
    pub action: ComplianceAction,
    pub reason: ViolationReason,
    pub algorithm: &'static str,
    pub listener_port: Option<u16>,
    pub backend_service: Option<String>,
    pub backend_port: Option<u16>,
    pub sni: Option<String>,
    pub peer_ip: Option<IpAddr>,
    pub tls_version: Option<&'static str>,
    pub kx_group: Option<&'static str>,
    pub signature_scheme: Option<&'static str>,
    pub cert_serial: Option<String>,
    pub cert_subject_cn: Option<String>,
}

impl ComplianceEvent {
    /// Construct a compliance event with all optional contextual fields unset.
    pub fn new(
        direction: TlsDirection,
        action: ComplianceAction,
        reason: ViolationReason,
        algorithm: &'static str,
    ) -> Self {
        Self {
            direction,
            action,
            reason,
            algorithm,
            listener_port: None,
            backend_service: None,
            backend_port: None,
            sni: None,
            peer_ip: None,
            tls_version: None,
            kx_group: None,
            signature_scheme: None,
            cert_serial: None,
            cert_subject_cn: None,
        }
    }
}

/// Result of submitting a [`ComplianceEvent`] to [`ComplianceLogger`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogDecision {
    /// The event was emitted at `WARN`, reporting `suppressed` previously dropped events.
    Emitted { suppressed: u64 },
    /// The event was suppressed by the token bucket; `suppressed_total` events are pending summary.
    Suppressed { suppressed_total: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct BucketKey {
    direction: TlsDirection,
    reason: ViolationReason,
    algorithm: &'static str,
}

#[derive(Debug)]
struct TokenBucket {
    tokens: u64,
    last_refill: Instant,
    suppressed: u64,
}

impl TokenBucket {
    fn new(now: Instant, burst: u64) -> Self {
        Self {
            tokens: burst,
            last_refill: now,
            suppressed: 0,
        }
    }

    fn refill(&mut self, now: Instant, burst: u64, refill_interval: Duration) {
        if now <= self.last_refill || refill_interval.is_zero() {
            return;
        }
        let elapsed_nanos = now.duration_since(self.last_refill).as_nanos();
        let interval_nanos = refill_interval.as_nanos();
        let gained = elapsed_nanos / interval_nanos;
        if gained > 0 {
            let gained_u64 = u64::try_from(gained).unwrap_or(u64::MAX);
            self.tokens = self.tokens.saturating_add(gained_u64).min(burst);
            let consumed_nanos = gained.saturating_mul(interval_nanos);
            let advance = Duration::from_nanos(u64::try_from(consumed_nanos).unwrap_or(u64::MAX));
            self.last_refill += advance;
        }
    }
}

fn format_escaped_log_field(value: Option<&str>, max_chars: usize) -> String {
    let Some(raw) = value else {
        return "\"\"".to_string();
    };
    let mut chars = raw.chars();
    let truncated: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{:?}", format!("{truncated}..."))
    } else {
        format!("{truncated:?}")
    }
}

pub(crate) fn format_compliance_log_line(event: &ComplianceEvent, suppressed: u64) -> String {
    format!(
        "direction={} action={} reason={} algorithm={} suppressed={} listener_port={} backend_service={} backend_port={} sni={} peer_ip={} tls_version={} kx_group={} signature_scheme={} cert_serial={} cert_subject_cn={}",
        event.direction.as_str(),
        event.action.as_str(),
        event.reason.as_str(),
        event.algorithm,
        suppressed,
        event
            .listener_port
            .map(|p| p.to_string())
            .unwrap_or_default(),
        event.backend_service.as_deref().unwrap_or(""),
        event
            .backend_port
            .map(|p| p.to_string())
            .unwrap_or_default(),
        format_escaped_log_field(event.sni.as_deref(), MAX_LOG_SNI_CHARS),
        event.peer_ip.map(|ip| ip.to_string()).unwrap_or_default(),
        event.tls_version.unwrap_or(""),
        event.kx_group.unwrap_or(""),
        event.signature_scheme.unwrap_or(""),
        event.cert_serial.as_deref().unwrap_or(""),
        format_escaped_log_field(event.cert_subject_cn.as_deref(), MAX_LOG_CN_CHARS),
    )
}

/// Per-`(direction, reason, algorithm)` token-bucket rate limiter clocked
/// strictly by `tokio::time::Instant` so paused-clock tests are deterministic.
pub struct ComplianceLogger {
    burst: u64,
    refill_interval: Duration,
    buckets: Mutex<HashMap<BucketKey, TokenBucket>>,
}

impl Default for ComplianceLogger {
    fn default() -> Self {
        Self::new()
    }
}

impl ComplianceLogger {
    /// Create a logger with MIP-0002 default rate limiting (burst 10, refill 1/s).
    pub fn new() -> Self {
        Self::with_rate(LOG_BUCKET_BURST, LOG_BUCKET_REFILL_INTERVAL)
    }

    /// Create a logger with custom burst and refill interval.
    pub fn with_rate(burst: u64, refill_interval: Duration) -> Self {
        Self {
            burst: burst.max(1),
            refill_interval,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Evaluate the rate limiter and emit a structured `WARN` log line to
    /// `minkgw_dataplane::tls_compliance` when a token is available.
    pub fn log(&self, event: &ComplianceEvent) -> LogDecision {
        let now = Instant::now();
        let key = BucketKey {
            direction: event.direction,
            reason: event.reason,
            algorithm: event.algorithm,
        };

        let decision = {
            let mut buckets = self
                .buckets
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let bucket = buckets
                .entry(key)
                .or_insert_with(|| TokenBucket::new(now, self.burst));
            bucket.refill(now, self.burst, self.refill_interval);
            if bucket.tokens > 0 {
                bucket.tokens -= 1;
                let suppressed = std::mem::take(&mut bucket.suppressed);
                LogDecision::Emitted { suppressed }
            } else {
                bucket.suppressed = bucket.suppressed.saturating_add(1);
                LogDecision::Suppressed {
                    suppressed_total: bucket.suppressed,
                }
            }
        };

        if let LogDecision::Emitted { suppressed } = decision {
            log::warn!(
                target: COMPLIANCE_LOG_TARGET,
                "{}",
                format_compliance_log_line(event, suppressed),
            );
        }

        decision
    }
}

// ---------------------------------------------------------------------------
// Linearizable packed-atomic stale policy tracker
// ---------------------------------------------------------------------------

/// Single `enforce_policy_digest` generation using a packed `AtomicU64`
/// (`STALE_BIT | live_count`).
///
/// The hot path (active non-stale epoch) performs only one atomic add on accept
/// and one atomic sub on drop — zero locks and zero gauge updates. Once
/// superseded by [`StalePolicyEpoch::mark_stale`], the cold-path `stale_mu`
/// serializes gauge publishing with stale `inc`/`dec` updates so the exported
/// Prometheus gauge never transiently dips below `0`.
pub struct StalePolicyEpoch {
    packed: AtomicU64,
    gauge: IntGauge,
    stale_mu: Mutex<()>,
}

impl StalePolicyEpoch {
    /// Create a fresh active epoch bound to `gauge`.
    pub fn new(gauge: IntGauge) -> Self {
        Self {
            packed: AtomicU64::new(0),
            gauge,
            stale_mu: Mutex::new(()),
        }
    }

    /// Register one live connection on this epoch and return an RAII guard that
    /// decrements it on drop.
    pub fn acquire(self: &Arc<Self>) -> StalePolicyGuard {
        let prev = self.packed.fetch_add(1, Ordering::AcqRel);
        if (prev & STALE_BIT) != 0 {
            let _guard = self
                .stale_mu
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            self.gauge.inc();
        }
        StalePolicyGuard {
            epoch: Arc::clone(self),
        }
    }

    /// Idempotently mark this epoch stale and add all currently active
    /// connections to the Prometheus stale-policy gauge.
    pub fn mark_stale(&self) {
        let _guard = self
            .stale_mu
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let prev = self.packed.fetch_or(STALE_BIT, Ordering::AcqRel);
        if (prev & STALE_BIT) == 0 {
            let live = i64::try_from(prev & !STALE_BIT).unwrap_or(i64::MAX);
            if live > 0 {
                self.gauge.add(live);
            }
        }
    }
}

impl std::fmt::Debug for StalePolicyEpoch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let packed = self.packed.load(Ordering::Relaxed);
        f.debug_struct("StalePolicyEpoch")
            .field("stale", &((packed & STALE_BIT) != 0))
            .field("live", &(packed & !STALE_BIT))
            .finish()
    }
}

/// Pending enforce-policy epoch rotation prepared before publishing new
/// immutable configs/snapshots so every newly published entry carries the
/// exact target `Arc<StalePolicyEpoch>`. Dropping without committing aborts
/// the rotation and leaves the previous active epoch active.
pub struct PreparedPolicyEpoch {
    direction: TlsDirection,
    digest: String,
    epoch: Arc<StalePolicyEpoch>,
}

impl PreparedPolicyEpoch {
    /// Clone the prepared target [`StalePolicyEpoch`] handle to attach to
    /// immutable configs/snapshots prior to committing the rotation.
    pub fn epoch(&self) -> Arc<StalePolicyEpoch> {
        Arc::clone(&self.epoch)
    }
}

/// RAII guard tracking a single live TLS connection against its accept/connect
/// [`StalePolicyEpoch`].
pub struct StalePolicyGuard {
    epoch: Arc<StalePolicyEpoch>,
}

impl Drop for StalePolicyGuard {
    fn drop(&mut self) {
        let prev = self.epoch.packed.fetch_sub(1, Ordering::AcqRel);
        if (prev & STALE_BIT) != 0 {
            let _guard = self
                .epoch
                .stale_mu
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            self.epoch.gauge.dec();
        }
    }
}

struct DirectionEpochState {
    digest: String,
    epoch: Arc<StalePolicyEpoch>,
}

struct DirectionTracker {
    state: ArcSwap<DirectionEpochState>,
    swap_mu: Mutex<()>,
    gauge: IntGauge,
}

impl DirectionTracker {
    fn new(gauge: IntGauge) -> Self {
        let initial = Arc::new(DirectionEpochState {
            digest: DIGEST_DEFAULT.to_string(),
            epoch: Arc::new(StalePolicyEpoch::new(gauge.clone())),
        });
        Self {
            state: ArcSwap::from(initial),
            swap_mu: Mutex::new(()),
            gauge,
        }
    }

    fn current_epoch(&self) -> Arc<StalePolicyEpoch> {
        Arc::clone(&self.state.load().epoch)
    }

    fn track(&self) -> StalePolicyGuard {
        let state = self.state.load();
        state.epoch.acquire()
    }

    fn prepare_swap(&self, direction: TlsDirection, new_digest: &str) -> PreparedPolicyEpoch {
        let current = self.state.load();
        if current.digest == new_digest {
            return PreparedPolicyEpoch {
                direction,
                digest: new_digest.to_string(),
                epoch: Arc::clone(&current.epoch),
            };
        }
        PreparedPolicyEpoch {
            direction,
            digest: new_digest.to_string(),
            epoch: Arc::new(StalePolicyEpoch::new(self.gauge.clone())),
        }
    }

    fn commit_swap(&self, prepared: PreparedPolicyEpoch) {
        let _guard = self
            .swap_mu
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let old = self.state.load_full();
        if Arc::ptr_eq(&old.epoch, &prepared.epoch) {
            return;
        }
        let next = Arc::new(DirectionEpochState {
            digest: prepared.digest,
            epoch: prepared.epoch,
        });
        self.state.store(next);
        old.epoch.mark_stale();
    }

    fn on_swap(&self, new_digest: &str) {
        if self.state.load().digest == new_digest {
            return;
        }
        let _guard = self
            .swap_mu
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let old = self.state.load_full();
        if old.digest == new_digest {
            return;
        }
        let next = Arc::new(DirectionEpochState {
            digest: new_digest.to_string(),
            epoch: Arc::new(StalePolicyEpoch::new(self.gauge.clone())),
        });
        self.state.store(next);
        old.epoch.mark_stale();
    }
}

/// Tracks live TLS connections accepted or dialed under superseded
/// `enforce_policy_digest` generations for both `frontend` and `backend`.
pub struct StalePolicyTracker {
    frontend: DirectionTracker,
    backend: DirectionTracker,
}

impl StalePolicyTracker {
    /// Construct a tracker bound to pre-resolved `stale_frontend` / `stale_backend` gauges.
    pub fn new(handles: &TlsMetricsHandles) -> Self {
        Self {
            frontend: DirectionTracker::new(handles.stale_frontend.clone()),
            backend: DirectionTracker::new(handles.stale_backend.clone()),
        }
    }

    /// Return the currently active [`StalePolicyEpoch`] for `direction`.
    pub fn current_epoch(&self, direction: TlsDirection) -> Arc<StalePolicyEpoch> {
        match direction {
            TlsDirection::Frontend => self.frontend.current_epoch(),
            TlsDirection::Backend => self.backend.current_epoch(),
        }
    }

    /// Prepare a rotation to `new_enforce_digest` for `direction` without
    /// marking the current epoch stale yet.
    pub fn prepare_enforce_policy_swap(
        &self,
        direction: TlsDirection,
        new_enforce_digest: &str,
    ) -> PreparedPolicyEpoch {
        match direction {
            TlsDirection::Frontend => self.frontend.prepare_swap(direction, new_enforce_digest),
            TlsDirection::Backend => self.backend.prepare_swap(direction, new_enforce_digest),
        }
    }

    /// Commit a previously prepared rotation, swapping the active epoch and
    /// marking the previous epoch stale.
    pub fn commit_enforce_policy_swap(&self, prepared: PreparedPolicyEpoch) {
        match prepared.direction {
            TlsDirection::Frontend => self.frontend.commit_swap(prepared),
            TlsDirection::Backend => self.backend.commit_swap(prepared),
        }
    }

    /// Rotate the active epoch for `direction` when `new_enforce_digest` changes.
    /// Idempotent when `new_enforce_digest` matches the current digest. Each
    /// digest change creates a new monotonic epoch (so a rollback `A -> B -> A`
    /// keeps connections opened under the first `A` counted as stale until drained).
    pub fn on_enforce_policy_swap(&self, direction: TlsDirection, new_enforce_digest: &str) {
        match direction {
            TlsDirection::Frontend => self.frontend.on_swap(new_enforce_digest),
            TlsDirection::Backend => self.backend.on_swap(new_enforce_digest),
        }
    }

    /// Acquire a live-connection guard stamped with the current epoch for `direction`.
    pub fn track_connection(&self, direction: TlsDirection) -> StalePolicyGuard {
        match direction {
            TlsDirection::Frontend => self.frontend.track(),
            TlsDirection::Backend => self.backend.track(),
        }
    }
}

// ---------------------------------------------------------------------------
// Unified compliance recorder
// ---------------------------------------------------------------------------

/// Bundles pre-resolved [`TlsMetricsHandles`], a rate-limited [`ComplianceLogger`],
/// and a [`StalePolicyTracker`] for one dataplane instance or isolated test fixture.
pub struct TlsComplianceRecorder {
    handles: TlsMetricsHandles,
    logger: ComplianceLogger,
    stale_tracker: StalePolicyTracker,
    applied_policy: Mutex<Option<(String, String)>>,
    active_noncompliant_labels: Mutex<BTreeSet<(CertRole, String)>>,
    #[cfg(any(test, feature = "test-support"))]
    recorded_events: Mutex<Vec<ComplianceEvent>>,
}

impl TlsComplianceRecorder {
    /// Create a recorder registered against `metrics`.
    pub fn new(metrics: &ProxyMetrics) -> Self {
        Self::from_handles(TlsMetricsHandles::from_metrics(metrics))
    }

    /// Create a recorder from pre-resolved [`TlsMetricsHandles`].
    pub fn from_handles(handles: TlsMetricsHandles) -> Self {
        let stale_tracker = StalePolicyTracker::new(&handles);
        Self {
            handles,
            logger: ComplianceLogger::new(),
            stale_tracker,
            applied_policy: Mutex::new(None),
            active_noncompliant_labels: Mutex::new(BTreeSet::new()),
            #[cfg(any(test, feature = "test-support"))]
            recorded_events: Mutex::new(Vec::new()),
        }
    }

    pub fn handles(&self) -> &TlsMetricsHandles {
        &self.handles
    }

    pub fn logger(&self) -> &ComplianceLogger {
        &self.logger
    }

    pub fn stale_tracker(&self) -> &StalePolicyTracker {
        &self.stale_tracker
    }

    /// Record a **successful** TLS handshake using IANA labels.
    pub fn record_handshake_success(
        &self,
        direction: TlsDirection,
        protocol_version: ProtocolVersion,
        kx_group: NamedGroup,
        cipher_suite: CipherSuite,
    ) {
        let dir = direction.as_str();
        self.handles
            .handshake_counter(
                dir,
                protocol_version_label(protocol_version),
                kx_group_label(kx_group),
            )
            .inc();
        self.handles
            .cipher_suite_counter(dir, cipher_suite_label(cipher_suite))
            .inc();
    }

    /// Record a **successful** TLS handshake when `rustls` yields optional
    /// negotiated fields (using `"resumed"` when `kx_group` is `None`).
    pub fn record_handshake_success_opt(
        &self,
        direction: TlsDirection,
        protocol_version: Option<ProtocolVersion>,
        kx_group: Option<NamedGroup>,
        cipher_suite: Option<CipherSuite>,
    ) {
        let dir = direction.as_str();
        let ver_label = protocol_version
            .map(protocol_version_label)
            .unwrap_or("unknown");
        let kx_label = kx_group.map(kx_group_label).unwrap_or("resumed");
        self.handles
            .handshake_counter(dir, ver_label, kx_label)
            .inc();
        if let Some(suite) = cipher_suite {
            self.handles
                .cipher_suite_counter(dir, cipher_suite_label(suite))
                .inc();
        }
    }

    /// Record a **failed** TLS handshake under its bounded [`FailureReason`].
    pub fn record_handshake_failure(&self, direction: TlsDirection, reason: FailureReason) {
        self.handles
            .failure_counter(direction.as_str(), reason.as_str())
            .inc();
    }

    /// Unconditionally increment `minkgw_tls_policy_violations_total` and submit
    /// `event` to the token-bucket rate-limited compliance logger.
    pub fn record_violation(&self, event: &ComplianceEvent) -> LogDecision {
        self.handles
            .violation_counter(
                event.direction.as_str(),
                event.action.as_str(),
                event.reason.as_str(),
                event.algorithm,
            )
            .inc();
        #[cfg(any(test, feature = "test-support"))]
        self.recorded_events
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(event.clone());
        self.logger.log(event)
    }

    /// Drain all [`ComplianceEvent`]s submitted to this recorder since the last call.
    #[cfg(any(test, feature = "test-support"))]
    pub fn take_recorded_events(&self) -> Vec<ComplianceEvent> {
        std::mem::take(
            &mut *self
                .recorded_events
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()),
        )
    }

    /// Set `minkgw_tls_policy_applied_info{enforce_digest, audit_digest} = 1` and
    /// remove the previous `(enforce_digest, audit_digest)` label set so stale
    /// policy series never accumulate. Idempotent when unchanged.
    pub fn set_applied_policy(&self, enforce_digest: &str, audit_digest: &str) {
        let mut current = self
            .applied_policy
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some((old_e, old_a)) = current.as_ref()
            && old_e == enforce_digest
            && old_a == audit_digest
        {
            return;
        }
        self.handles
            .policy_applied_info
            .with_label_values(&[enforce_digest, audit_digest])
            .set(1);
        if let Some((old_e, old_a)) =
            current.replace((enforce_digest.to_string(), audit_digest.to_string()))
        {
            let _ = self
                .handles
                .policy_applied_info
                .remove_label_values(&[old_e.as_str(), old_a.as_str()]);
        }
    }

    /// Reconcile `minkgw_tls_noncompliant_certs`, updating current counts and
    /// removing any `(role, algorithm)` label sets no longer present.
    pub fn set_noncompliant_certs(&self, counts: &BTreeMap<(CertRole, String), i64>) {
        let mut active = self
            .active_noncompliant_labels
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for ((role, alg), &count) in counts {
            self.handles
                .noncompliant_certs
                .with_label_values(&[role.as_str(), alg.as_str()])
                .set(count);
        }
        for (old_role, old_alg) in active.iter() {
            if !counts.contains_key(&(*old_role, old_alg.clone())) {
                let _ = self
                    .handles
                    .noncompliant_certs
                    .remove_label_values(&[old_role.as_str(), old_alg.as_str()]);
            }
        }
        *active = counts.keys().cloned().collect();
    }

    /// Return the currently active [`StalePolicyEpoch`] for `direction`.
    pub fn current_epoch(&self, direction: TlsDirection) -> Arc<StalePolicyEpoch> {
        self.stale_tracker.current_epoch(direction)
    }

    /// Prepare a rotation to `new_enforce_digest` for `direction` before
    /// publishing new immutable configs/snapshots.
    pub fn prepare_enforce_policy_swap(
        &self,
        direction: TlsDirection,
        new_enforce_digest: &str,
    ) -> PreparedPolicyEpoch {
        self.stale_tracker
            .prepare_enforce_policy_swap(direction, new_enforce_digest)
    }

    /// Commit a previously prepared rotation after publication completes.
    pub fn commit_enforce_policy_swap(&self, prepared: PreparedPolicyEpoch) {
        self.stale_tracker.commit_enforce_policy_swap(prepared);
    }

    /// Rotate the stale-policy epoch for `direction` when `new_enforce_digest` changes.
    pub fn on_enforce_policy_swap(&self, direction: TlsDirection, new_enforce_digest: &str) {
        self.stale_tracker
            .on_enforce_policy_swap(direction, new_enforce_digest);
    }

    /// Stamp a live TLS connection against the current enforce-policy epoch.
    pub fn track_connection(&self, direction: TlsDirection) -> StalePolicyGuard {
        self.stale_tracker.track_connection(direction)
    }
}

// ---------------------------------------------------------------------------
// Shared backend audit & tracked stream helpers
// ---------------------------------------------------------------------------

/// Context attached to backend audit violation events emitted by
/// [`audit_negotiated_backend_params`].
#[derive(Debug, Clone, Copy, Default)]
pub struct BackendAuditContext<'a> {
    pub backend_service: Option<&'a str>,
    pub backend_port: Option<u16>,
    pub sni: Option<&'a str>,
    pub peer_ip: Option<IpAddr>,
    pub client_identity_info: Option<&'a crate::tls_policy::CertKeyInfo>,
    pub client_identity_leaf_der: Option<&'a [u8]>,
}

/// Evaluate negotiated backend TLS parameters (`protocol_version`, `kx_group`,
/// `cipher_suite`) and optional Gateway backend client certificate SPKIs
/// against the effective `audit_backend` [`CompiledRuleSet`].
pub fn audit_negotiated_backend_params(
    audit: &CompiledRuleSet,
    recorder: &TlsComplianceRecorder,
    protocol_version: Option<ProtocolVersion>,
    kx_group: Option<NamedGroup>,
    cipher_suite: Option<CipherSuite>,
    ctx: &BackendAuditContext<'_>,
) {
    let tls_version_label = protocol_version.map(protocol_version_label);
    let kx_label = kx_group.map(kx_group_label);

    let make_event = |reason: ViolationReason, algorithm: &'static str| -> ComplianceEvent {
        let mut event = ComplianceEvent::new(
            TlsDirection::Backend,
            ComplianceAction::Audited,
            reason,
            algorithm,
        );
        event.backend_service = ctx.backend_service.map(str::to_string);
        event.backend_port = ctx.backend_port;
        event.sni = ctx.sni.map(str::to_string);
        event.peer_ip = ctx.peer_ip;
        event.tls_version = tls_version_label;
        event.kx_group = kx_label;
        event
    };

    if let Some(ver) = protocol_version
        && !audit.protocol_versions.iter().any(|pv| pv.version == ver)
    {
        recorder.record_violation(&make_event(
            ViolationReason::TlsVersion,
            protocol_version_label(ver),
        ));
    }

    if let Some(grp) = kx_group
        && !rule_set_allows_group(audit, grp)
    {
        recorder.record_violation(&make_event(ViolationReason::KxGroup, kx_group_label(grp)));
    }

    if let Some(cs) = cipher_suite
        && !rule_set_allows_cipher_suite(audit, cs)
    {
        recorder.record_violation(&make_event(
            ViolationReason::CipherSuite,
            cipher_suite_label(cs),
        ));
    }

    if let Some(info) = ctx.client_identity_info {
        if audit.blocks_key(&info.leaf).is_some() {
            let mut event = make_event(ViolationReason::ClientCertKey, algorithm_label(&info.leaf));
            if let Some(der) = ctx.client_identity_leaf_der {
                let (serial, cn) = extract_cert_log_metadata(der);
                event.cert_serial = serial;
                event.cert_subject_cn = cn;
            }
            recorder.record_violation(&event);
        }
        for inter in &info.intermediates {
            if audit.blocks_key(inter).is_some() {
                let event = make_event(ViolationReason::ClientCertKey, algorithm_label(inter));
                recorder.record_violation(&event);
            }
        }
    }
}

/// Async I/O wrapper holding an optional [`StalePolicyGuard`] for the exact
/// lifetime of an outbound TLS stream (used by `mirror` and `ext_authz`).
pub struct TrackedTlsStream<S> {
    inner: S,
    _guard: Option<StalePolicyGuard>,
}

impl<S> TrackedTlsStream<S> {
    /// Wrap `inner` with an optional stale-policy guard.
    pub fn new(inner: S, guard: Option<StalePolicyGuard>) -> Self {
        Self {
            inner,
            _guard: guard,
        }
    }

    /// Borrow the wrapped stream.
    pub fn get_ref(&self) -> &S {
        &self.inner
    }
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for TrackedTlsStream<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for TrackedTlsStream<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use minkgw_types::TlsCryptoRuleSet;
    use rustls::AlertDescription;
    use std::sync::atomic::AtomicBool;
    use std::thread;

    fn build_client_hello_record(
        sni: &str,
        cipher_suites: &[u16],
        groups: &[u16],
        sig_schemes: &[u16],
        include_supported_versions_tls13: bool,
    ) -> Vec<u8> {
        let mut body = Vec::new();
        // legacy_version = TLS 1.2
        body.extend_from_slice(&[0x03, 0x03]);
        // random (32 bytes)
        body.extend_from_slice(&[0x42; 32]);
        // session_id length = 0
        body.push(0x00);
        // cipher_suites
        let cs_len = (cipher_suites.len() * 2) as u16;
        body.extend_from_slice(&cs_len.to_be_bytes());
        for cs in cipher_suites {
            body.extend_from_slice(&cs.to_be_bytes());
        }
        // compression_methods = [null]
        body.extend_from_slice(&[0x01, 0x00]);

        let mut exts = Vec::new();
        // server_name
        if !sni.is_empty() {
            let sni_bytes = sni.as_bytes();
            let list_len = (3 + sni_bytes.len()) as u16;
            let ext_len = list_len + 2;
            exts.extend_from_slice(&[0x00, 0x00]);
            exts.extend_from_slice(&ext_len.to_be_bytes());
            exts.extend_from_slice(&list_len.to_be_bytes());
            exts.push(0x00);
            exts.extend_from_slice(&(sni_bytes.len() as u16).to_be_bytes());
            exts.extend_from_slice(sni_bytes);
        }
        // supported_groups
        if !groups.is_empty() {
            let list_len = (groups.len() * 2) as u16;
            let ext_len = list_len + 2;
            exts.extend_from_slice(&[0x00, 0x0a]);
            exts.extend_from_slice(&ext_len.to_be_bytes());
            exts.extend_from_slice(&list_len.to_be_bytes());
            for g in groups {
                exts.extend_from_slice(&g.to_be_bytes());
            }
        }
        // signature_algorithms
        if !sig_schemes.is_empty() {
            let list_len = (sig_schemes.len() * 2) as u16;
            let ext_len = list_len + 2;
            exts.extend_from_slice(&[0x00, 0x0d]);
            exts.extend_from_slice(&ext_len.to_be_bytes());
            exts.extend_from_slice(&list_len.to_be_bytes());
            for s in sig_schemes {
                exts.extend_from_slice(&s.to_be_bytes());
            }
        }
        // supported_versions
        if include_supported_versions_tls13 {
            exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03]);
        }

        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = Vec::with_capacity(4 + body.len());
        hs.push(0x01); // ClientHello
        let b_len = body.len() as u32;
        hs.push(((b_len >> 16) & 0xff) as u8);
        hs.push(((b_len >> 8) & 0xff) as u8);
        hs.push((b_len & 0xff) as u8);
        hs.extend_from_slice(&body);

        let mut record = Vec::with_capacity(5 + hs.len());
        record.extend_from_slice(&[0x16, 0x03, 0x01]);
        record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        record.extend_from_slice(&hs);
        record
    }

    #[test]
    fn classify_client_hello_parses_real_wire_record() {
        let wire = build_client_hello_record(
            "api.example.com",
            &[0x1302, 0xc02c],
            &[0x0017, 0x001d],
            &[0x0503, 0x0805],
            true,
        );
        let mut acceptor = rustls::server::Acceptor::default();
        acceptor.read_tls(&mut wire.as_slice()).unwrap();
        let accepted = acceptor.accept().unwrap().unwrap();
        let summary = classify_client_hello(&accepted.client_hello());

        assert_eq!(summary.sni.as_deref(), Some("api.example.com"));
        assert_eq!(
            summary.named_groups,
            vec![NamedGroup::secp256r1, NamedGroup::X25519]
        );
        assert_eq!(
            summary.signature_schemes,
            vec![
                SignatureScheme::ECDSA_NISTP384_SHA384,
                SignatureScheme::RSA_PSS_SHA384,
            ]
        );
        assert!(summary.has_named_groups_ext);
        assert!(summary.offers_tls13);

        // TLS 1.2-only hello inferred from cipher suites.
        let tls12_wire =
            build_client_hello_record("legacy.example.com", &[0xc02c], &[0x0017], &[0x0403], false);
        let mut acceptor12 = rustls::server::Acceptor::default();
        acceptor12.read_tls(&mut tls12_wire.as_slice()).unwrap();
        let accepted12 = acceptor12.accept().unwrap().unwrap();
        let summary12 = classify_client_hello(&accepted12.client_hello());
        assert!(!summary12.offers_tls13);
    }

    #[test]
    fn audit_client_hello_zero_allowed_semantics_and_intersection() {
        // Policy blocking P-256 only.
        let block_p256 = CompiledRuleSet::compile(&TlsCryptoRuleSet {
            blocked_key_algorithms: vec!["P-256".to_string()],
            ..Default::default()
        })
        .unwrap();

        // [secp256r1, X25519] must NOT be flagged when X25519 is allowed.
        let mixed = ClientHelloSummary::from_offered(
            None,
            Some(&[NamedGroup::secp256r1, NamedGroup::X25519]),
            &[
                SignatureScheme::ECDSA_NISTP256_SHA256,
                SignatureScheme::ECDSA_NISTP384_SHA384,
            ],
            &[CipherSuite::TLS13_AES_256_GCM_SHA384],
        );
        assert!(evaluate_client_hello_audit(&mixed, &block_p256, None).is_empty());

        // secp256r1-only IS flagged.
        let p256_only = ClientHelloSummary::from_offered(
            None,
            Some(&[NamedGroup::secp256r1]),
            &[SignatureScheme::ECDSA_NISTP256_SHA256],
            &[CipherSuite::TLS13_AES_256_GCM_SHA384],
        );
        let v = evaluate_client_hello_audit(&p256_only, &block_p256, None);
        assert_eq!(
            v,
            vec![
                (ViolationReason::KxGroup, "secp256r1"),
                (ViolationReason::SignatureScheme, "ecdsa_secp256r1_sha256"),
            ]
        );

        // enforce: ["P-256"] + audit: ["X25519"] -> effective intersection blocks both!
        let enforce = TlsCryptoRuleSet {
            blocked_key_algorithms: vec!["P-256".to_string()],
            ..Default::default()
        };
        let audit = TlsCryptoRuleSet {
            blocked_key_algorithms: vec!["X25519".to_string()],
            ..Default::default()
        };
        let effective = crate::tls_policy::intersect_rule_sets(&enforce, &audit).unwrap();
        let compiled_effective = CompiledRuleSet::compile(&effective).unwrap();

        let x25519_and_p256 = ClientHelloSummary::from_offered(
            None,
            Some(&[NamedGroup::X25519, NamedGroup::secp256r1]),
            &[SignatureScheme::ECDSA_NISTP384_SHA384],
            &[CipherSuite::TLS13_AES_256_GCM_SHA384],
        );
        let v = evaluate_client_hello_audit(&x25519_and_p256, &compiled_effective, None);
        assert_eq!(v, vec![(ViolationReason::KxGroup, "X25519")]);

        // TLS 1.3 requirement flags TLS 1.2-only hello.
        let tls13 = CompiledRuleSet::compile(&TlsCryptoRuleSet {
            min_tls_version: "TLS1_3".to_string(),
            ..Default::default()
        })
        .unwrap();
        let tls12_only = ClientHelloSummary::from_offered(
            None,
            Some(&[NamedGroup::X25519]),
            &[SignatureScheme::ED25519],
            &[CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384],
        );
        let v = evaluate_client_hello_audit(&tls12_only, &tls13, None);
        assert!(v.contains(&(ViolationReason::TlsVersion, "TLSv1.2")));
        assert!(v.contains(&(
            ViolationReason::CipherSuite,
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
        )));
    }

    #[test]
    fn attribute_frontend_handshake_error_covers_all_variants() {
        let dummy_io = std::io::Error::new(std::io::ErrorKind::ConnectionReset, "reset");
        assert_eq!(
            attribute_frontend_handshake_error(&dummy_io, None, None, true),
            FailureReason::ServerCertKey
        );

        let timeout_io = std::io::Error::new(std::io::ErrorKind::TimedOut, "deadline");
        assert_eq!(
            attribute_frontend_handshake_error(&timeout_io, None, None, false),
            FailureReason::Timeout
        );

        let no_cert = std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            TlsError::NoCertificatesPresented,
        );
        assert_eq!(
            attribute_frontend_handshake_error(&no_cert, None, None, false),
            FailureReason::NoClientCert
        );

        let alert = TlsError::AlertReceived(AlertDescription::AccessDenied);
        assert_eq!(
            attribute_frontend_handshake_error(&alert, None, None, false),
            FailureReason::PeerAlert
        );

        let general = TlsError::General("no server certificate chain resolved".to_string());
        assert_eq!(
            attribute_frontend_handshake_error(&general, None, None, false),
            FailureReason::ServerCertKey
        );
        let general_other = TlsError::General("other internal error".to_string());
        assert_eq!(
            attribute_frontend_handshake_error(&general_other, None, None, false),
            FailureReason::Other
        );

        let no_kx = TlsError::PeerIncompatible(PeerIncompatible::NoKxGroupsInCommon);
        assert_eq!(
            attribute_frontend_handshake_error(&no_kx, None, None, false),
            FailureReason::KxGroup
        );

        let no_sig = TlsError::PeerIncompatible(PeerIncompatible::NoSignatureSchemesInCommon);
        assert_eq!(
            attribute_frontend_handshake_error(&no_sig, None, None, false),
            FailureReason::SignatureScheme
        );

        let no_cs = TlsError::PeerIncompatible(PeerIncompatible::NoCipherSuitesInCommon);
        assert_eq!(
            attribute_frontend_handshake_error(&no_cs, None, None, false),
            FailureReason::CipherSuite
        );

        // NoCipherSuitesInCommon re-attributed to TlsVersion when enforce requires TLS 1.3.
        let tls13_enforce = CompiledRuleSet::compile(&TlsCryptoRuleSet {
            min_tls_version: "TLS1_3".to_string(),
            ..Default::default()
        })
        .unwrap();
        let tls12_summary = ClientHelloSummary::from_offered(
            None,
            Some(&[NamedGroup::X25519]),
            &[SignatureScheme::ED25519],
            &[CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384],
        );
        assert_eq!(
            attribute_frontend_handshake_error(
                &no_cs,
                Some(&tls12_summary),
                Some(&tls13_enforce),
                false
            ),
            FailureReason::TlsVersion
        );

        // Generic PeerIncompatible falls back to summary + enforce inspection.
        let generic_incompat =
            TlsError::PeerIncompatible(PeerIncompatible::EcPointsExtensionRequired);
        let p256_enforce = CompiledRuleSet::compile(&TlsCryptoRuleSet {
            blocked_key_algorithms: vec!["P-256".to_string()],
            ..Default::default()
        })
        .unwrap();
        let p256_summary = ClientHelloSummary::from_offered(
            None,
            Some(&[NamedGroup::secp256r1]),
            &[SignatureScheme::ECDSA_NISTP384_SHA384],
            &[CipherSuite::TLS13_AES_256_GCM_SHA384],
        );
        assert_eq!(
            attribute_frontend_handshake_error(
                &generic_incompat,
                Some(&p256_summary),
                Some(&p256_enforce),
                false
            ),
            FailureReason::KxGroup
        );

        assert_eq!(
            attribute_frontend_handshake_error(&dummy_io, None, None, false),
            FailureReason::Other
        );
    }

    #[test]
    fn applied_policy_and_noncompliant_certs_remove_stale_label_sets() {
        let (metrics, registry) = ProxyMetrics::isolated();
        let recorder = TlsComplianceRecorder::new(&metrics);

        recorder.set_applied_policy("default", "none");
        recorder.set_applied_policy("default", "none"); // idempotent
        recorder.set_applied_policy("enf-1", "aud-1");

        let applied_series: Vec<_> = registry
            .gather()
            .into_iter()
            .find(|mf| mf.name() == "minkgw_tls_policy_applied_info")
            .unwrap()
            .get_metric()
            .to_vec();
        assert_eq!(applied_series.len(), 1);
        let pairs: Vec<_> = applied_series[0]
            .get_label()
            .iter()
            .map(|lp| (lp.name(), lp.value()))
            .collect();
        assert_eq!(
            pairs,
            vec![("audit_digest", "aud-1"), ("enforce_digest", "enf-1")]
        );
        assert_eq!(applied_series[0].get_gauge().get_value(), 1.0);

        let mut certs1 = BTreeMap::new();
        certs1.insert((CertRole::Listener, "p256".to_string()), 2);
        certs1.insert((CertRole::FrontendCa, "rsa2048".to_string()), 1);
        recorder.set_noncompliant_certs(&certs1);

        let mut certs2 = BTreeMap::new();
        certs2.insert((CertRole::Listener, "p256".to_string()), 1);
        recorder.set_noncompliant_certs(&certs2);

        let cert_series: Vec<_> = registry
            .gather()
            .into_iter()
            .find(|mf| mf.name() == "minkgw_tls_noncompliant_certs")
            .unwrap()
            .get_metric()
            .to_vec();
        assert_eq!(cert_series.len(), 1);
        assert_eq!(cert_series[0].get_gauge().get_value(), 1.0);
    }

    #[test]
    fn stale_policy_tracker_linearizability_stress_never_negative_and_returns_zero() {
        let (metrics, _registry) = ProxyMetrics::isolated();
        let handles = TlsMetricsHandles::from_metrics(&metrics);
        let tracker = Arc::new(StalePolicyTracker::new(&handles));
        let stop = Arc::new(AtomicBool::new(false));

        let gauge = handles.stale_frontend.clone();
        let stop_obs = Arc::clone(&stop);
        let observer = thread::spawn(move || {
            let mut min_seen = i64::MAX;
            while !stop_obs.load(Ordering::Acquire) {
                let v = gauge.get();
                if v < min_seen {
                    min_seen = v;
                }
                assert!(v >= 0, "stale gauge dipped negative: {v}");
            }
            min_seen
        });

        let mut workers = Vec::new();
        for _ in 0..6 {
            let t = Arc::clone(&tracker);
            workers.push(thread::spawn(move || {
                let mut held = Vec::new();
                for i in 0..2_000 {
                    let g = t.track_connection(TlsDirection::Frontend);
                    if i % 3 == 0 {
                        held.push(g);
                        if held.len() > 8 {
                            drop(held.remove(0));
                        }
                    } else {
                        drop(g);
                    }
                }
                drop(held);
            }));
        }

        let swapper_tracker = Arc::clone(&tracker);
        let swapper = thread::spawn(move || {
            for round in 1..=200 {
                let digest = format!("digest-{round}");
                swapper_tracker.on_enforce_policy_swap(TlsDirection::Frontend, &digest);
                // Duplicate swap on same digest must be idempotent.
                swapper_tracker.on_enforce_policy_swap(TlsDirection::Frontend, &digest);
                thread::yield_now();
            }
        });

        for w in workers {
            w.join().unwrap();
        }
        swapper.join().unwrap();
        stop.store(true, Ordering::Release);
        let min_seen = observer.join().unwrap();
        assert!(min_seen >= 0);
        assert_eq!(
            handles.stale_frontend.get(),
            0,
            "stale gauge must return to exactly 0 after all guards drop"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn compliance_logger_token_bucket_burst_refill_and_suppressed_summary() {
        let logger = ComplianceLogger::new();
        let event = ComplianceEvent::new(
            TlsDirection::Frontend,
            ComplianceAction::Audited,
            ViolationReason::KxGroup,
            "secp256r1",
        );

        // First 10 events pass immediately (burst = 10).
        for i in 0..10 {
            assert_eq!(
                logger.log(&event),
                LogDecision::Emitted { suppressed: 0 },
                "burst event {i} should emit"
            );
        }

        // Next 5 events at the same instant are suppressed.
        for i in 1..=5 {
            assert_eq!(
                logger.log(&event),
                LogDecision::Suppressed {
                    suppressed_total: i
                }
            );
        }

        // Independent key has its own bucket.
        let other = ComplianceEvent::new(
            TlsDirection::Backend,
            ComplianceAction::Audited,
            ViolationReason::BackendCertKey,
            "p256",
        );
        assert_eq!(logger.log(&other), LogDecision::Emitted { suppressed: 0 });

        // Advance 1s: 1 token refills and emitted event carries suppressed=5 summary.
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(logger.log(&event), LogDecision::Emitted { suppressed: 5 });
        // Immediately exhausted again.
        assert_eq!(
            logger.log(&event),
            LogDecision::Suppressed {
                suppressed_total: 1
            }
        );

        // Advance 15s: refills capped at burst=10.
        tokio::time::advance(Duration::from_secs(15)).await;
        assert_eq!(logger.log(&event), LogDecision::Emitted { suppressed: 1 });
        for _ in 0..9 {
            assert_eq!(logger.log(&event), LogDecision::Emitted { suppressed: 0 });
        }
        assert_eq!(
            logger.log(&event),
            LogDecision::Suppressed {
                suppressed_total: 1
            }
        );
    }

    #[test]
    fn long_offers_scan_full_slice_before_truncating_diagnostics() {
        let default_rs = CompiledRuleSet::compile(&TlsCryptoRuleSet::default()).unwrap();
        let generic_incompat =
            TlsError::PeerIncompatible(PeerIncompatible::EcPointsExtensionRequired);

        // Cipher suites: 64 unsupported entries + allowed TLS_AES_128_GCM_SHA256 at pos 65.
        let mut suites_ok = vec![CipherSuite::Unknown(0x0a0a); 64];
        suites_ok.push(CipherSuite::TLS13_AES_128_GCM_SHA256);
        let summary_cs_ok = ClientHelloSummary::from_offered(
            None,
            Some(&[NamedGroup::X25519]),
            &[SignatureScheme::ECDSA_NISTP384_SHA384],
            &suites_ok,
        );
        assert!(summary_cs_ok.offers_tls13);
        assert!(
            evaluate_client_hello_audit(&summary_cs_ok, &default_rs, None).is_empty(),
            "allowed cipher suite at position 65 must not record a violation"
        );
        assert_eq!(
            attribute_frontend_handshake_error(
                &generic_incompat,
                Some(&summary_cs_ok),
                Some(&default_rs),
                false
            ),
            FailureReason::Other
        );

        let suites_bad = vec![CipherSuite::Unknown(0x0a0a); 65];
        let summary_cs_bad = ClientHelloSummary::from_offered(
            None,
            Some(&[NamedGroup::X25519]),
            &[SignatureScheme::ECDSA_NISTP384_SHA384],
            &suites_bad,
        );
        assert!(
            evaluate_client_hello_audit(&summary_cs_bad, &default_rs, None)
                .iter()
                .any(|(r, _)| *r == ViolationReason::CipherSuite),
            "65 unsupported cipher suites must record a cipher_suite violation"
        );
        let tls12_rs = CompiledRuleSet::compile(&TlsCryptoRuleSet {
            min_tls_version: "TLS1_2".to_string(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(
            attribute_frontend_handshake_error(
                &generic_incompat,
                Some(&summary_cs_bad),
                Some(&tls12_rs),
                false
            ),
            FailureReason::CipherSuite
        );

        // Named groups: 64 unsupported entries + allowed X25519 at pos 65.
        let mut groups_ok = vec![NamedGroup::Unknown(0x0b0b); 64];
        groups_ok.push(NamedGroup::X25519);
        let summary_kx_ok = ClientHelloSummary::from_offered(
            None,
            Some(&groups_ok),
            &[SignatureScheme::ECDSA_NISTP384_SHA384],
            &[CipherSuite::TLS13_AES_128_GCM_SHA256],
        );
        assert!(
            evaluate_client_hello_audit(&summary_kx_ok, &default_rs, None).is_empty(),
            "allowed kx group at position 65 must not record a violation"
        );
        assert_eq!(
            attribute_frontend_handshake_error(
                &generic_incompat,
                Some(&summary_kx_ok),
                Some(&default_rs),
                false
            ),
            FailureReason::Other
        );

        let groups_bad = vec![NamedGroup::Unknown(0x0b0b); 65];
        let summary_kx_bad = ClientHelloSummary::from_offered(
            None,
            Some(&groups_bad),
            &[SignatureScheme::ECDSA_NISTP384_SHA384],
            &[CipherSuite::TLS13_AES_128_GCM_SHA256],
        );
        assert_eq!(
            evaluate_client_hello_audit(&summary_kx_bad, &default_rs, None),
            vec![(ViolationReason::KxGroup, "other")]
        );
        assert_eq!(
            attribute_frontend_handshake_error(
                &generic_incompat,
                Some(&summary_kx_bad),
                Some(&default_rs),
                false
            ),
            FailureReason::KxGroup
        );

        // Signature schemes: 64 unsupported entries + allowed ecdsa_secp384r1_sha384 at pos 65.
        let mut schemes_ok = vec![SignatureScheme::Unknown(0x0c0c); 64];
        schemes_ok.push(SignatureScheme::ECDSA_NISTP384_SHA384);
        let summary_sig_ok = ClientHelloSummary::from_offered(
            None,
            Some(&[NamedGroup::X25519]),
            &schemes_ok,
            &[CipherSuite::TLS13_AES_128_GCM_SHA256],
        );
        assert!(
            evaluate_client_hello_audit(&summary_sig_ok, &default_rs, None).is_empty(),
            "allowed signature scheme at position 65 must not record a violation"
        );
        assert_eq!(
            attribute_frontend_handshake_error(
                &generic_incompat,
                Some(&summary_sig_ok),
                Some(&default_rs),
                false
            ),
            FailureReason::Other
        );

        let schemes_bad = vec![SignatureScheme::Unknown(0x0c0c); 65];
        let summary_sig_bad = ClientHelloSummary::from_offered(
            None,
            Some(&[NamedGroup::X25519]),
            &schemes_bad,
            &[CipherSuite::TLS13_AES_128_GCM_SHA256],
        );
        assert_eq!(
            evaluate_client_hello_audit(&summary_sig_bad, &default_rs, None),
            vec![(ViolationReason::SignatureScheme, "other")]
        );
        assert_eq!(
            attribute_frontend_handshake_error(
                &generic_incompat,
                Some(&summary_sig_bad),
                Some(&default_rs),
                false
            ),
            FailureReason::SignatureScheme
        );
    }

    #[test]
    fn frontend_attribution_preserves_typed_policy_rejection_reasons() {
        use rustls::pki_types::{CertificateDer, UnixTime};
        use rustls::server::WebPkiClientVerifier;
        use rustls::server::danger::ClientCertVerifier;
        use rustls::{CertificateError, DigitallySignedStruct, OtherError, RootCertStore};
        use std::sync::Arc;

        // 1. Direct and io::Error-wrapped typed rejections from PolicyClientCertVerifier.
        let mut ca_p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_p.distinguished_name
            .push(rcgen::DnType::CommonName, "P384 CA");
        let ca_k = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let ca_c = ca_p.self_signed(&ca_k).unwrap();

        let mut leaf_p = rcgen::CertificateParams::new(vec!["cli.local".to_string()]).unwrap();
        leaf_p
            .distinguished_name
            .push(rcgen::DnType::CommonName, "cli.local");
        leaf_p.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        let leaf_k = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let leaf_c = leaf_p
            .signed_by(&leaf_k, &rcgen::Issuer::new(ca_p, &ca_k))
            .unwrap();
        let leaf_der = CertificateDer::from(leaf_c.der().to_vec());

        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from(ca_c.der().to_vec()))
            .unwrap();
        let roots = Arc::new(roots);

        let enforce = Arc::new(
            CompiledRuleSet::compile(&TlsCryptoRuleSet {
                blocked_key_algorithms: vec!["P-256".to_string()],
                signature_algorithms: vec!["ecdsa_secp384r1_sha384".to_string()],
                ..Default::default()
            })
            .unwrap(),
        );
        let inner = WebPkiClientVerifier::builder_with_provider(
            Arc::clone(&roots),
            crate::tls::crypto_provider(),
        )
        .build()
        .unwrap();
        let verifier = crate::tls_policy::PolicyClientCertVerifier::from_root_store(
            inner, &roots, enforce, false,
        );

        let cert_err = verifier
            .verify_client_cert(&leaf_der, &[], UnixTime::now())
            .expect_err("P-256 client leaf must be rejected");
        assert_eq!(
            attribute_frontend_handshake_error(&cert_err, None, None, false),
            FailureReason::ClientCertKey
        );
        let io_cert_err = std::io::Error::new(std::io::ErrorKind::InvalidData, cert_err);
        assert_eq!(
            attribute_frontend_handshake_error(&io_cert_err, None, None, false),
            FailureReason::ClientCertKey
        );

        let dss_bytes = {
            // scheme (u16 BE) + sig len (u16 BE) + 64-byte dummy signature
            let mut buf = Vec::with_capacity(4 + 64);
            buf.extend_from_slice(&u16::from(SignatureScheme::ECDSA_NISTP256_SHA256).to_be_bytes());
            buf.extend_from_slice(&(64u16).to_be_bytes());
            buf.extend_from_slice(&[0u8; 64]);
            buf
        };
        let dss =
            <DigitallySignedStruct as rustls::internal::msgs::codec::Codec>::read_bytes(&dss_bytes)
                .unwrap();
        let sig_err = verifier
            .verify_tls13_signature(b"msg", &leaf_der, &dss)
            .expect_err("disallowed signature scheme must be rejected");
        assert_eq!(
            attribute_frontend_handshake_error(&sig_err, None, None, false),
            FailureReason::SignatureScheme
        );
        let io_sig_err = std::io::Error::new(std::io::ErrorKind::InvalidData, sig_err);
        assert_eq!(
            attribute_frontend_handshake_error(&io_sig_err, None, None, false),
            FailureReason::SignatureScheme
        );

        // 2. Direct TrustAnchorKey rejection.
        let anchor_err = TlsError::InvalidCertificate(CertificateError::Other(OtherError(
            Arc::new(crate::tls_policy::TlsPolicyRejection::new(
                Some(FailureReason::TrustAnchorKey),
                "trust anchor blocked",
            )),
        )));
        assert_eq!(
            attribute_frontend_handshake_error(&anchor_err, None, None, false),
            FailureReason::TrustAnchorKey
        );

        // 3. Unrelated certificate errors remain FailureReason::Other (direct & io-wrapped).
        let expired = TlsError::InvalidCertificate(CertificateError::Expired);
        assert_eq!(
            attribute_frontend_handshake_error(&expired, None, None, false),
            FailureReason::Other
        );
        let io_expired = std::io::Error::new(std::io::ErrorKind::InvalidData, expired);
        assert_eq!(
            attribute_frontend_handshake_error(&io_expired, None, None, false),
            FailureReason::Other
        );
        let non_policy_other = TlsError::InvalidCertificate(CertificateError::Other(OtherError(
            Arc::new(std::io::Error::other("unrelated cert error")),
        )));
        assert_eq!(
            attribute_frontend_handshake_error(&non_policy_other, None, None, false),
            FailureReason::Other
        );
    }

    #[test]
    fn compliance_log_escapes_and_truncates_cert_subject_cn_and_sni() {
        let mut event = ComplianceEvent::new(
            TlsDirection::Frontend,
            ComplianceAction::Audited,
            ViolationReason::ClientCertKey,
            "p256",
        );
        event.cert_subject_cn = Some(
            "x\n2026-12-28T00:00:00.000000Z  WARN direction=backend action=rejected reason=backend_cert_key\r\n"
                .to_string(),
        );
        event.sni = Some("bad\nsni host=evil".to_string());
        let line = format_compliance_log_line(&event, 0);
        assert!(!line.contains('\n'), "raw newline must be escaped: {line}");
        assert!(!line.contains('\r'), "raw CR must be escaped: {line}");
        assert!(
            line.contains(r#"cert_subject_cn="x\n2026-12-28T00:00:00.000000Z  WARN direction=backend action=rejected reason=backend_cert_key\r\n""#),
            "cert_subject_cn must be quoted and escaped: {line}"
        );
        assert!(
            line.contains(r#"sni="bad\nsni host=evil""#),
            "sni must be quoted and escaped: {line}"
        );

        event.cert_subject_cn = Some("a".repeat(300));
        let capped = format_compliance_log_line(&event, 0);
        let expected_cn = format!(
            "cert_subject_cn={:?}",
            format!("{}...", "a".repeat(MAX_LOG_CN_CHARS))
        );
        assert!(
            capped.contains(&expected_cn),
            "oversized CN must be truncated to {MAX_LOG_CN_CHARS} chars + ellipsis: {capped}"
        );
    }

    #[test]
    fn audit_client_hello_checks_tls12_cipher_suite_key_compatibility() {
        let default_tls12_suites = vec![
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        ];
        let tls12_summary = ClientHelloSummary::from_offered(
            None,
            Some(&[NamedGroup::X25519]),
            &[
                SignatureScheme::ECDSA_NISTP384_SHA384,
                SignatureScheme::RSA_PSS_SHA384,
            ],
            &default_tls12_suites,
        );
        let tls13_summary = ClientHelloSummary::from_offered(
            None,
            Some(&[NamedGroup::X25519]),
            &[SignatureScheme::ECDSA_NISTP384_SHA384],
            &[
                CipherSuite::TLS13_AES_256_GCM_SHA384,
                CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            ],
        );

        // RSA-only TLS 1.2 suite + TLS 1.3 suite.
        let rsa_tls12_policy = CompiledRuleSet::compile(&TlsCryptoRuleSet {
            min_tls_version: "TLS1_2".to_string(),
            cipher_suites: vec![
                "TLS13_AES_256_GCM_SHA384".to_string(),
                "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384".to_string(),
            ],
            ..Default::default()
        })
        .unwrap();
        assert_eq!(
            evaluate_client_hello_audit(
                &tls12_summary,
                &rsa_tls12_policy,
                Some(&CertKeyAlgorithm::P384)
            ),
            vec![(
                ViolationReason::CipherSuite,
                "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
            )],
            "ECDSA listener must flag TLS 1.2 client when only RSA TLS 1.2 suites are allowed"
        );
        assert!(
            evaluate_client_hello_audit(
                &tls12_summary,
                &rsa_tls12_policy,
                Some(&CertKeyAlgorithm::Rsa(2048))
            )
            .is_empty(),
            "RSA listener matches allowed RSA TLS 1.2 suite"
        );
        assert!(
            evaluate_client_hello_audit(
                &tls13_summary,
                &rsa_tls12_policy,
                Some(&CertKeyAlgorithm::P384)
            )
            .is_empty(),
            "TLS 1.3 suite is usable regardless of listener key algorithm"
        );

        // ECDSA-only TLS 1.2 suite + TLS 1.3 suite.
        let ecdsa_tls12_policy = CompiledRuleSet::compile(&TlsCryptoRuleSet {
            min_tls_version: "TLS1_2".to_string(),
            cipher_suites: vec![
                "TLS13_AES_256_GCM_SHA384".to_string(),
                "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384".to_string(),
            ],
            ..Default::default()
        })
        .unwrap();
        assert_eq!(
            evaluate_client_hello_audit(
                &tls12_summary,
                &ecdsa_tls12_policy,
                Some(&CertKeyAlgorithm::Rsa(2048))
            ),
            vec![(
                ViolationReason::CipherSuite,
                "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
            )],
            "RSA listener must flag TLS 1.2 client when only ECDSA TLS 1.2 suites are allowed"
        );
        assert!(
            evaluate_client_hello_audit(
                &tls12_summary,
                &ecdsa_tls12_policy,
                Some(&CertKeyAlgorithm::P384)
            )
            .is_empty(),
            "ECDSA listener matches allowed ECDSA TLS 1.2 suite"
        );
    }

    #[tokio::test]
    async fn tls12_and_tls13_blocked_signature_scheme_attributed_as_signature_scheme() {
        use rustls::pki_types::pem::PemObject;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
        use rustls::{ClientConfig, RootCertStore, ServerConfig};
        use std::process::Command;
        use std::sync::Arc;
        use tokio_rustls::{TlsAcceptor, TlsConnector};

        let dir = std::env::temp_dir().join(format!(
            "minkgw-tls12-sig-attr-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let ca_key = dir.join("ca.key");
        let ca_cert = dir.join("ca.crt");
        let leaf_key = dir.join("leaf.key");
        let leaf_csr = dir.join("leaf.csr");
        let leaf_ext = dir.join("leaf.ext");
        let leaf_cert = dir.join("leaf.crt");

        let run_openssl = |args: &[&str]| {
            let st = Command::new("openssl")
                .args(args)
                .status()
                .expect("openssl is installed");
            assert!(st.success(), "openssl {args:?} failed");
        };
        run_openssl(&[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-keyout",
            ca_key.to_str().unwrap(),
            "-out",
            ca_cert.to_str().unwrap(),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=SigAttr CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ]);
        run_openssl(&[
            "req",
            "-newkey",
            "rsa:2048",
            "-keyout",
            leaf_key.to_str().unwrap(),
            "-out",
            leaf_csr.to_str().unwrap(),
            "-nodes",
            "-subj",
            "/CN=sigattr.local",
        ]);
        std::fs::write(
            &leaf_ext,
            "basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature
extendedKeyUsage=serverAuth
subjectAltName=DNS:sigattr.local
",
        )
        .unwrap();
        run_openssl(&[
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
        ]);

        let ca_der = CertificateDer::from_pem_slice(&std::fs::read(&ca_cert).unwrap()).unwrap();
        let leaf_der = CertificateDer::from_pem_slice(&std::fs::read(&leaf_cert).unwrap()).unwrap();
        let leaf_key_der =
            PrivateKeyDer::from_pem_slice(&std::fs::read(&leaf_key).unwrap()).unwrap();
        let _ = std::fs::remove_dir_all(&dir);

        let enforce = CompiledRuleSet::compile(&TlsCryptoRuleSet {
            min_tls_version: "TLS1_2".to_string(),
            signature_algorithms: vec!["rsa_pss_rsae_sha384".to_string()],
            ..Default::default()
        })
        .unwrap();
        let base_key = crate::tls::crypto_provider()
            .key_provider
            .load_private_key(leaf_key_der)
            .unwrap();
        let policy_key = Arc::new(crate::tls_policy::PolicySigningKey::new(
            base_key, &enforce, None,
        ));
        let ck = Arc::new(rustls::sign::CertifiedKey::new(vec![leaf_der], policy_key));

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

        // Restrict client signature verifier to only advertise rsa_pss_rsae_sha256.
        #[derive(Debug)]
        struct Sha256OnlyVerifier(Arc<dyn rustls::client::danger::ServerCertVerifier>);
        impl rustls::client::danger::ServerCertVerifier for Sha256OnlyVerifier {
            fn verify_server_cert(
                &self,
                ee: &CertificateDer<'_>,
                inters: &[CertificateDer<'_>],
                name: &ServerName<'_>,
                ocsp: &[u8],
                now: rustls::pki_types::UnixTime,
            ) -> Result<rustls::client::danger::ServerCertVerified, TlsError> {
                self.0.verify_server_cert(ee, inters, name, ocsp, now)
            }
            fn verify_tls12_signature(
                &self,
                msg: &[u8],
                cert: &CertificateDer<'_>,
                dss: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, TlsError> {
                self.0.verify_tls12_signature(msg, cert, dss)
            }
            fn verify_tls13_signature(
                &self,
                msg: &[u8],
                cert: &CertificateDer<'_>,
                dss: &rustls::DigitallySignedStruct,
            ) -> Result<rustls::client::danger::HandshakeSignatureValid, TlsError> {
                self.0.verify_tls13_signature(msg, cert, dss)
            }
            fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
                vec![SignatureScheme::RSA_PSS_SHA256]
            }
        }

        let mut roots = RootCertStore::empty();
        roots.add(ca_der).unwrap();
        let inner_v = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            crate::tls::crypto_provider(),
        )
        .build()
        .unwrap();
        let verifier: Arc<dyn rustls::client::danger::ServerCertVerifier> =
            Arc::new(Sha256OnlyVerifier(inner_v));

        for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
            let srv_cfg = Arc::new(
                ServerConfig::builder_with_provider(Arc::clone(&enforce.provider))
                    .with_protocol_versions(enforce.protocol_versions)
                    .unwrap()
                    .with_no_client_auth()
                    .with_cert_resolver(Arc::new(OneCert(Arc::clone(&ck)))),
            );
            let cli_cfg = Arc::new(
                ClientConfig::builder_with_provider(crate::tls::crypto_provider())
                    .with_protocol_versions(&[version])
                    .unwrap()
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::clone(&verifier))
                    .with_no_client_auth(),
            );
            let (srv_io, cli_io) = tokio::io::duplex(64 * 1024);
            let srv_task = tokio::spawn(TlsAcceptor::from(srv_cfg).accept(srv_io));
            let name = ServerName::try_from("sigattr.local".to_string()).unwrap();
            let cli_res = TlsConnector::from(cli_cfg).connect(name, cli_io).await;
            let srv_res = srv_task.await.unwrap();
            assert!(cli_res.is_err());
            let srv_err = srv_res.expect_err("server must reject incompatible signature scheme");
            assert_eq!(
                attribute_frontend_handshake_error(&srv_err, None, Some(&enforce), false),
                FailureReason::SignatureScheme,
                "version {:?} error '{srv_err}' must map to SignatureScheme",
                version.version
            );
        }
    }

    #[test]
    fn audit_client_hello_checks_cipher_overlap_within_selected_protocol_version() {
        // Mixed-version ClientHello matching classify_client_hello_parses_real_wire_record:
        // offers TLS 1.3 AES-256 (0x1302) and TLS 1.2 ECDHE-ECDSA-AES-256 (0xc02c).
        let mixed_summary = ClientHelloSummary::from_offered(
            None,
            Some(&[NamedGroup::X25519]),
            &[SignatureScheme::ECDSA_NISTP384_SHA384],
            &[
                CipherSuite::TLS13_AES_256_GCM_SHA384,
                CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            ],
        );
        // TLS 1.2-only control offering only 0xc02c.
        let tls12_only_summary = ClientHelloSummary::from_offered(
            None,
            Some(&[NamedGroup::X25519]),
            &[SignatureScheme::ECDSA_NISTP384_SHA384],
            &[CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384],
        );
        // Policy allows TLS 1.2+ with TLS 1.3 AES-128 (0x1301) and TLS 1.2 0xc02c.
        // Rustls selects TLS 1.3 for mixed_summary and finds NO common TLS 1.3 suite.
        let policy = CompiledRuleSet::compile(&TlsCryptoRuleSet {
            min_tls_version: "TLS1_2".to_string(),
            cipher_suites: vec![
                "TLS13_AES_128_GCM_SHA256".to_string(),
                "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384".to_string(),
            ],
            ..Default::default()
        })
        .unwrap();

        let mixed_violations =
            evaluate_client_hello_audit(&mixed_summary, &policy, Some(&CertKeyAlgorithm::P384));
        assert!(
            mixed_violations
                .iter()
                .any(|(reason, _)| *reason == ViolationReason::CipherSuite),
            "mixed-version offer must flag cipher_suite when selected TLS 1.3 has no common suite: {mixed_violations:?}"
        );
        assert!(
            evaluate_client_hello_audit(
                &tls12_only_summary,
                &policy,
                Some(&CertKeyAlgorithm::P384)
            )
            .is_empty(),
            "TLS 1.2-only offer sharing 0xc02c must succeed with zero violations"
        );
    }

    #[test]
    fn tls12_excluded_by_cipher_suites_flags_tls_version_across_helpers() {
        let policy = CompiledRuleSet::compile(&TlsCryptoRuleSet {
            min_tls_version: "TLS1_2".to_string(),
            cipher_suites: vec!["TLS13_AES_256_GCM_SHA384".to_string()],
            ..Default::default()
        })
        .expect("min_tls_version=TLS1_2 with TLS 1.3-only cipher suite compiles");
        assert!(
            !policy
                .protocol_versions
                .iter()
                .any(|v| v.version == ProtocolVersion::TLSv1_2),
            "effective protocol_versions must exclude TLS 1.2"
        );

        let tls12_summary = ClientHelloSummary {
            sni: Some("app.example.com".to_string()),
            offers_tls13: false,
            offered_any_named_group: true,
            has_named_groups_ext: true,
            named_groups: vec![NamedGroup::X25519],
            sample_named_group_label: "x25519",
            offered_any_signature_scheme: true,
            signature_schemes: vec![SignatureScheme::ECDSA_NISTP384_SHA384],
            sample_signature_scheme_label: "ecdsa_secp384r1_sha384",
            offered_any_cipher_suite: true,
            cipher_suites: vec![CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384],
            sample_cipher_suite_label: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        };

        // 1. evaluate_client_hello_audit directly emits ViolationReason::TlsVersion.
        let ch_violations =
            evaluate_client_hello_audit(&tls12_summary, &policy, Some(&CertKeyAlgorithm::P384));
        assert!(
            ch_violations
                .iter()
                .any(|(reason, alg)| *reason == ViolationReason::TlsVersion && *alg == "TLSv1.2"),
            "expected ViolationReason::TlsVersion for TLSv1.2, got {ch_violations:?}"
        );

        // 2. attribute_peer_incompatible attributes NoCipherSuitesInCommon as TlsVersion.
        assert_eq!(
            attribute_peer_incompatible(
                &PeerIncompatible::NoCipherSuitesInCommon,
                Some(&tls12_summary),
                Some(&policy),
            ),
            FailureReason::TlsVersion
        );

        // 3. audit_negotiated_backend_params emits ViolationReason::TlsVersion for TLSv1.2.
        let (metrics, _reg) = crate::metrics::ProxyMetrics::isolated();
        let ctx = BackendAuditContext {
            backend_service: Some("svc"),
            backend_port: Some(8443),
            sni: Some("backend.example.com"),
            peer_ip: None,
            client_identity_info: None,
            client_identity_leaf_der: None,
        };
        audit_negotiated_backend_params(
            &policy,
            &metrics.tls_compliance,
            Some(ProtocolVersion::TLSv1_2),
            Some(NamedGroup::X25519),
            Some(CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384),
            &ctx,
        );
        assert_eq!(
            metrics
                .tls_policy_violations_total
                .with_label_values(&["backend", "audited", "tls_version", "TLSv1.2"])
                .get(),
            1,
            "audit_negotiated_backend_params must flag TLSv1.2 when excluded by cipher_suites"
        );
    }

    #[test]
    fn prepare_commit_enforce_policy_swap_binds_epochs_cleanly() {
        let (metrics, _reg) = crate::metrics::ProxyMetrics::isolated();
        let rec = &metrics.tls_compliance;
        let gauge = &metrics
            .tls_connections_stale_policy
            .with_label_values(&["frontend"]);

        // 1. Dropping a prepared epoch without committing leaves A active and gauge at 0.
        let epoch_a = rec.current_epoch(TlsDirection::Frontend);
        let aborted = rec.prepare_enforce_policy_swap(TlsDirection::Frontend, "enf-aborted");
        assert!(!Arc::ptr_eq(&epoch_a, &aborted.epoch()));
        drop(aborted);
        assert!(Arc::ptr_eq(
            &epoch_a,
            &rec.current_epoch(TlsDirection::Frontend)
        ));
        assert_eq!(gauge.get(), 0);

        // 2. Prepare B, acquire B BEFORE commit and acquire A AFTER commit:
        //    only A is stale (gauge == 1), B is active (not stale).
        let prepared_b = rec.prepare_enforce_policy_swap(TlsDirection::Frontend, "enf-b");
        let epoch_b = prepared_b.epoch();
        let guard_b = epoch_b.acquire();
        assert_eq!(gauge.get(), 0);

        rec.commit_enforce_policy_swap(prepared_b);
        assert!(Arc::ptr_eq(
            &epoch_b,
            &rec.current_epoch(TlsDirection::Frontend)
        ));
        assert_eq!(
            gauge.get(),
            0,
            "connection bound to newly committed B must not be stale"
        );

        let guard_a = epoch_a.acquire();
        assert_eq!(
            gauge.get(),
            1,
            "connection bound to superseded A must count as stale"
        );

        drop(guard_b);
        assert_eq!(
            gauge.get(),
            1,
            "dropping active B guard must not decrement stale gauge"
        );

        drop(guard_a);
        assert_eq!(
            gauge.get(),
            0,
            "dropping stale A guard must return gauge to 0"
        );
    }

    #[test]
    fn evaluate_client_hello_audit_checks_listener_key_compatibility() {
        let p384_only_audit = CompiledRuleSet::compile(&TlsCryptoRuleSet {
            min_tls_version: "TLS1_2".to_string(),
            signature_algorithms: vec!["ecdsa_secp384r1_sha384".to_string()],
            ..Default::default()
        })
        .unwrap();

        let mixed = summarize_test_hello(
            true,
            Some(&[NamedGroup::X25519]),
            &[
                SignatureScheme::ECDSA_NISTP384_SHA384,
                SignatureScheme::ECDSA_NISTP256_SHA256,
            ],
            &[CipherSuite::TLS13_AES_256_GCM_SHA384],
        );
        // P-256 listener can only pick ecdsa_secp256r1_sha256, so audit must fire.
        let p256_hits =
            evaluate_client_hello_audit(&mixed, &p384_only_audit, Some(&CertKeyAlgorithm::P256));
        assert_eq!(
            p256_hits,
            vec![(ViolationReason::SignatureScheme, "ecdsa_secp256r1_sha256")]
        );
        // P-384 listener can pick ecdsa_secp384r1_sha384, so audit must NOT fire.
        let p384_hits =
            evaluate_client_hello_audit(&mixed, &p384_only_audit, Some(&CertKeyAlgorithm::P384));
        assert!(p384_hits.is_empty(), "got {p384_hits:?}");

        // RSA listener in TLS 1.3 cannot use rsa_pkcs1_sha256 even if offered first.
        let pkcs1_only_audit = CompiledRuleSet::compile(&TlsCryptoRuleSet {
            min_tls_version: "TLS1_2".to_string(),
            signature_algorithms: vec![
                "rsa_pkcs1_sha256".to_string(),
                "ecdsa_secp384r1_sha384".to_string(),
            ],
            ..Default::default()
        })
        .unwrap();
        let rsa_mixed = summarize_test_hello(
            true,
            Some(&[NamedGroup::X25519]),
            &[
                SignatureScheme::RSA_PKCS1_SHA256,
                SignatureScheme::RSA_PSS_SHA256,
            ],
            &[CipherSuite::TLS13_AES_256_GCM_SHA384],
        );
        let rsa_hits = evaluate_client_hello_audit(
            &rsa_mixed,
            &pkcs1_only_audit,
            Some(&CertKeyAlgorithm::Rsa(2048)),
        );
        assert!(
            rsa_hits.contains(&(ViolationReason::SignatureScheme, "rsa_pss_rsae_sha256")),
            "expected rsa_pss_rsae_sha256 violation in TLS 1.3, got {rsa_hits:?}"
        );

        // In TLS 1.2, rsa_pkcs1_sha256 is usable for an RSA listener, so no violation fires.
        let rsa_tls12 = summarize_test_hello(
            false,
            Some(&[NamedGroup::X25519]),
            &[
                SignatureScheme::RSA_PKCS1_SHA256,
                SignatureScheme::RSA_PSS_SHA256,
            ],
            &[CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384],
        );
        let rsa_tls12_hits = evaluate_client_hello_audit(
            &rsa_tls12,
            &pkcs1_only_audit,
            Some(&CertKeyAlgorithm::Rsa(2048)),
        );
        assert!(
            !rsa_tls12_hits
                .iter()
                .any(|(reason, _)| *reason == ViolationReason::SignatureScheme),
            "expected no SignatureScheme violation in TLS 1.2 for RSA listener, got {rsa_tls12_hits:?}"
        );
    }

    #[test]
    fn frontend_policy_rejection_violation_infers_rejected_tls_version() {
        let tls13_only = CompiledRuleSet::compile(&TlsCryptoRuleSet {
            min_tls_version: "TLS1_3".to_string(),
            ..Default::default()
        })
        .unwrap();
        let tls12_only = CompiledRuleSet::compile(&TlsCryptoRuleSet {
            min_tls_version: "TLS1_2".to_string(),
            cipher_suites: vec!["TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384".to_string()],
            ..Default::default()
        })
        .unwrap();

        let hello_tls12_only = summarize_test_hello(
            false,
            Some(&[NamedGroup::X25519]),
            &[SignatureScheme::ECDSA_NISTP256_SHA256],
            &[CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384],
        );
        let hello_tls13_only = summarize_test_hello(
            true,
            Some(&[NamedGroup::X25519]),
            &[SignatureScheme::ECDSA_NISTP256_SHA256],
            &[CipherSuite::TLS13_AES_256_GCM_SHA384],
        );

        let err_13_req = TlsError::PeerIncompatible(
            rustls::PeerIncompatible::SupportedVersionsExtensionRequired,
        );
        assert_eq!(
            frontend_policy_rejection_violation(
                &err_13_req,
                FailureReason::TlsVersion,
                Some(&hello_tls12_only),
                Some(&tls13_only),
            ),
            Some((ViolationReason::TlsVersion, "TLSv1.2"))
        );

        let err_12_only =
            TlsError::PeerIncompatible(rustls::PeerIncompatible::Tls12NotOfferedOrEnabled);
        assert_eq!(
            frontend_policy_rejection_violation(
                &err_12_only,
                FailureReason::TlsVersion,
                Some(&hello_tls13_only),
                Some(&tls12_only),
            ),
            Some((ViolationReason::TlsVersion, "TLSv1.3"))
        );

        // Ambiguous (no summary / enforce) falls back to "other".
        assert_eq!(
            frontend_policy_rejection_violation(
                &err_12_only,
                FailureReason::TlsVersion,
                None,
                None,
            ),
            Some((ViolationReason::TlsVersion, "other"))
        );
    }

    #[tokio::test]
    async fn attribute_backend_handshake_error_handles_cert_errors_and_connect_timeout() {
        for err in [
            TlsError::InvalidCertificate(rustls::CertificateError::Expired),
            TlsError::InvalidCertificate(rustls::CertificateError::NotValidForName),
            TlsError::InvalidCertificate(rustls::CertificateError::UnknownIssuer),
        ] {
            assert_eq!(
                attribute_backend_handshake_error(&err, None),
                FailureReason::Other,
                "ordinary backend cert error {err:?} must map to Other"
            );
        }

        let policy_err = crate::tls_policy::policy_cert_tls_error(
            Some(FailureReason::BackendCertKey),
            "blocked backend cert",
        );
        assert_eq!(
            attribute_backend_handshake_error(&policy_err, None),
            FailureReason::BackendCertKey
        );

        tokio::time::pause();
        let timeout_err = crate::connect::ConnectLimit::from_secs(1)
            .run("127.0.0.1:443", async {
                std::future::pending::<std::io::Result<()>>().await
            })
            .await
            .unwrap_err();
        assert_eq!(
            attribute_backend_handshake_error(&timeout_err, None),
            FailureReason::Timeout
        );
    }

    fn summarize_test_hello(
        offers_tls13: bool,
        groups: Option<&[NamedGroup]>,
        sig_schemes: &[SignatureScheme],
        cipher_suites: &[CipherSuite],
    ) -> ClientHelloSummary {
        let cs_u16: Vec<u16> = cipher_suites.iter().map(|c| u16::from(*c)).collect();
        let grp_u16: Vec<u16> = groups
            .unwrap_or(&[])
            .iter()
            .map(|g| u16::from(*g))
            .collect();
        let sig_u16: Vec<u16> = sig_schemes.iter().map(|s| u16::from(*s)).collect();
        let rec =
            build_client_hello_record("app.example.com", &cs_u16, &grp_u16, &sig_u16, offers_tls13);
        let mut acceptor = rustls::server::Acceptor::default();
        acceptor.read_tls(&mut rec.as_slice()).unwrap();
        let accepted = acceptor.accept().unwrap().unwrap();
        classify_client_hello(&accepted.client_hello())
    }

    #[test]
    fn record_backend_config_build_failure_uses_typed_error_variants() {
        let enforce_p256 = Arc::new(
            CompiledRuleSet::compile(&TlsCryptoRuleSet {
                min_tls_version: "TLS1_2".to_string(),
                blocked_key_algorithms: vec!["P-256".to_string()],
                ..Default::default()
            })
            .unwrap(),
        );

        // 1. Unusable CA bundle with enforce active -> UnusableTrustAnchors -> backend/other == 1, no violation.
        let bad_info = crate::router::BackendTlsInfo {
            ca_certs_der: Arc::new(vec![b"not-a-cert".to_vec()]),
            hostname: Arc::from("bad.local"),
            subject_alt_names: Arc::new(Vec::new()),
            stack: Default::default(),
        };
        let err_unusable = crate::tls::build_backend_tls_client_config_for_policy(
            &bad_info,
            None,
            Some(&enforce_p256),
        )
        .unwrap_err();
        assert!(
            matches!(
                err_unusable,
                crate::tls::BackendTlsConfigError::UnusableTrustAnchors(_)
            ),
            "expected UnusableTrustAnchors, got {err_unusable:?}"
        );
        let (m1, _r1) = crate::metrics::ProxyMetrics::isolated();
        record_backend_config_build_failure(
            &m1.tls_compliance,
            &err_unusable,
            Some("svc"),
            Some(8443),
            Some("bad.local"),
        );
        assert_eq!(
            m1.tls_handshake_failures_total
                .with_label_values(&["backend", "other"])
                .get(),
            1
        );
        assert_eq!(
            m1.tls_handshake_failures_total
                .with_label_values(&["backend", "trust_anchor_key"])
                .get(),
            0
        );
        assert_eq!(m1.tls_compliance.take_recorded_events().len(), 0);

        // 2. Synthetic default RootCertStore with only a P-256 CA -> AllTrustAnchorsBlockedByPolicy -> violation emitted.
        let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let mut p256_roots = rustls::RootCertStore::empty();
        p256_roots
            .add(rustls::pki_types::CertificateDer::from(
                ca_cert.der().to_vec(),
            ))
            .unwrap();
        let err_blocked = crate::tls::build_verified_roots_backend_tls_client_config(
            &p256_roots,
            None,
            Some(&enforce_p256),
            vec![],
        )
        .unwrap_err();
        assert!(
            matches!(
                err_blocked,
                crate::tls::BackendTlsConfigError::AllTrustAnchorsBlockedByPolicy {
                    blocked_alg: Some(CertKeyAlgorithm::P256),
                    ..
                }
            ),
            "expected AllTrustAnchorsBlockedByPolicy(P256), got {err_blocked:?}"
        );
        let (m2, _r2) = crate::metrics::ProxyMetrics::isolated();
        record_backend_config_build_failure(
            &m2.tls_compliance,
            &err_blocked,
            Some("svc"),
            Some(443),
            Some("ext.local"),
        );
        assert_eq!(
            m2.tls_handshake_failures_total
                .with_label_values(&["backend", "trust_anchor_key"])
                .get(),
            1
        );
        assert_eq!(
            m2.tls_policy_violations_total
                .with_label_values(&["backend", "rejected", "trust_anchor_key", "p256"])
                .get(),
            1
        );

        // 3. Empty default RootCertStore with enforce active -> UnusableTrustAnchors -> backend/other == 1, no violation.
        let empty_roots = rustls::RootCertStore::empty();
        let err_empty = crate::tls::build_verified_roots_backend_tls_client_config(
            &empty_roots,
            None,
            Some(&enforce_p256),
            vec![],
        )
        .unwrap_err();
        assert!(
            matches!(
                err_empty,
                crate::tls::BackendTlsConfigError::UnusableTrustAnchors(_)
            ),
            "expected UnusableTrustAnchors for empty default store, got {err_empty:?}"
        );
        let (m3, _r3) = crate::metrics::ProxyMetrics::isolated();
        record_backend_config_build_failure(
            &m3.tls_compliance,
            &err_empty,
            Some("svc"),
            Some(443),
            Some("ext.local"),
        );
        assert_eq!(
            m3.tls_handshake_failures_total
                .with_label_values(&["backend", "other"])
                .get(),
            1
        );
        assert_eq!(
            m3.tls_handshake_failures_total
                .with_label_values(&["backend", "trust_anchor_key"])
                .get(),
            0
        );
        assert_eq!(m3.tls_compliance.take_recorded_events().len(), 0);
    }
}
