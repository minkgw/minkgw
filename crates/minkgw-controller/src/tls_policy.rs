//! MIP-0002 controller-side TLS cryptographic policy validation, X.509 SPKI
//! inspection, durable `minkgw-tls-policy-lkg` Secret persistence, and
//! Prometheus metrics.

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::sync::{LazyLock, Mutex};

use k8s_openapi::ByteString;
use k8s_openapi::api::core::v1::Secret;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use kube::api::{Api, Patch, PatchParams, PostParams};
use minkgw_types::{DIGEST_DEFAULT, DIGEST_NONE, GatewayTlsCryptoPolicy, TlsCryptoRuleSet};
use prost::Message;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::status;

/// Key in the referenced `ConfigMap.data` holding the YAML policy document.
pub const TLS_POLICY_DATA_KEY: &str = "tlsPolicy.yaml";

/// Controller-namespace Secret persisting last-known-good `Active` class
/// policies across controller restarts and cold-standby failovers.
pub const LKG_SECRET_NAME: &str = "minkgw-tls-policy-lkg";

/// Phase-1 capability guard: until Phase 2 lands dataplane enforcement, the
/// controller rejects non-empty `enforce:` rules with `InvalidParameters` so
/// no class adopts an enforce rule set that running dataplanes cannot apply.
pub const CONTROLLER_SUPPORTS_ENFORCE: bool = false;

pub(crate) fn parse_controller_namespace(raw: Option<&str>) -> String {
    raw.map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("minkgw")
        .to_string()
}

/// Resolve the controller's own namespace (`MINKGW_NAMESPACE`, defaulting to `"minkgw"`).
pub fn controller_namespace() -> String {
    parse_controller_namespace(std::env::var("MINKGW_NAMESPACE").ok().as_deref())
}

// ---------------------------------------------------------------------------
// Strict YAML schema
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TlsPolicyYaml {
    #[serde(default)]
    pub enforce: Option<TlsCryptoRuleSetYaml>,
    #[serde(default)]
    pub audit: Option<TlsCryptoRuleSetYaml>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TlsCryptoRuleSetYaml {
    #[serde(default)]
    pub min_tls_version: Option<String>,
    #[serde(default)]
    pub blocked_key_algorithms: Option<Vec<String>>,
    #[serde(default)]
    pub min_rsa_bits: Option<u32>,
    #[serde(default)]
    pub kx_groups: Option<Vec<String>>,
    #[serde(default)]
    pub signature_algorithms: Option<Vec<String>>,
    #[serde(default)]
    pub cipher_suites: Option<Vec<String>>,
    #[serde(default)]
    pub scope: Option<TlsPolicyScopeYaml>,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TlsPolicyScopeYaml {
    #[serde(default = "default_true")]
    pub frontend: bool,
    #[serde(default = "default_true")]
    pub backend: bool,
}

impl Default for TlsPolicyScopeYaml {
    fn default() -> Self {
        Self {
            frontend: true,
            backend: true,
        }
    }
}

fn default_true() -> bool {
    true
}

// ---------------------------------------------------------------------------
// Canonical rule sets, policy, and deterministic digests
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalRuleSet {
    pub min_tls_version: String,
    pub blocked_key_algorithms: Vec<String>,
    pub min_rsa_bits: u32,
    pub kx_groups: Vec<String>,
    pub signature_algorithms: Vec<String>,
    pub cipher_suites: Vec<String>,
    pub exempt_frontend: bool,
    pub exempt_backend: bool,
}

impl From<&TlsCryptoRuleSet> for CanonicalRuleSet {
    fn from(proto: &TlsCryptoRuleSet) -> Self {
        Self {
            min_tls_version: proto.min_tls_version.clone(),
            blocked_key_algorithms: proto.blocked_key_algorithms.clone(),
            min_rsa_bits: proto.min_rsa_bits,
            kx_groups: proto.kx_groups.clone(),
            signature_algorithms: proto.signature_algorithms.clone(),
            cipher_suites: proto.cipher_suites.clone(),
            exempt_frontend: proto.exempt_frontend,
            exempt_backend: proto.exempt_backend,
        }
    }
}

impl CanonicalRuleSet {
    pub fn to_proto(&self) -> TlsCryptoRuleSet {
        TlsCryptoRuleSet {
            min_tls_version: self.min_tls_version.clone(),
            blocked_key_algorithms: self.blocked_key_algorithms.clone(),
            min_rsa_bits: self.min_rsa_bits,
            kx_groups: self.kx_groups.clone(),
            signature_algorithms: self.signature_algorithms.clone(),
            cipher_suites: self.cipher_suites.clone(),
            exempt_frontend: self.exempt_frontend,
            exempt_backend: self.exempt_backend,
        }
    }

    pub fn applies_to(&self, is_frontend: bool) -> bool {
        if is_frontend {
            !self.exempt_frontend
        } else {
            !self.exempt_backend
        }
    }
}

/// Deterministic 16-hex truncated SHA-256 digest of a canonical protobuf `TlsCryptoRuleSet`.
pub fn rule_set_digest(rs: &TlsCryptoRuleSet) -> String {
    let encoded = rs.encode_to_vec();
    let hash = Sha256::digest(&encoded);
    let mut out = String::with_capacity(16);
    for byte in &hash[..8] {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalTlsPolicy {
    pub enforce: Option<CanonicalRuleSet>,
    pub audit: Option<CanonicalRuleSet>,
    pub enforce_digest: String,
    pub audit_digest: String,
}

impl CanonicalTlsPolicy {
    pub fn from_rule_sets(
        enforce: Option<CanonicalRuleSet>,
        audit: Option<CanonicalRuleSet>,
    ) -> Option<Self> {
        if enforce.is_none() && audit.is_none() {
            return None;
        }
        let enforce_digest = enforce
            .as_ref()
            .map(|r| rule_set_digest(&r.to_proto()))
            .unwrap_or_else(|| DIGEST_DEFAULT.to_string());
        let audit_digest = audit
            .as_ref()
            .map(|r| rule_set_digest(&r.to_proto()))
            .unwrap_or_else(|| DIGEST_NONE.to_string());
        Some(Self {
            enforce,
            audit,
            enforce_digest,
            audit_digest,
        })
    }

    pub fn to_proto(&self, gateway_namespace: &str, gateway_name: &str) -> GatewayTlsCryptoPolicy {
        GatewayTlsCryptoPolicy {
            gateway_namespace: gateway_namespace.to_string(),
            gateway_name: gateway_name.to_string(),
            enforce: self.enforce.as_ref().map(CanonicalRuleSet::to_proto),
            audit: self.audit.as_ref().map(CanonicalRuleSet::to_proto),
            enforce_policy_digest: self.enforce_digest.clone(),
            audit_policy_digest: self.audit_digest.clone(),
        }
    }

    pub fn effective_enforce_rule_set(&self, is_frontend: bool) -> Option<&CanonicalRuleSet> {
        self.enforce.as_ref().filter(|r| r.applies_to(is_frontend))
    }

    /// Compute the effective `enforce ∩ audit` rule set on the requested side
    /// when `audit` applies to that side.
    pub fn effective_audit_rule_set(&self, is_frontend: bool) -> Option<CanonicalRuleSet> {
        let audit = self.audit.as_ref().filter(|r| r.applies_to(is_frontend))?;
        let Some(enforce) = self.enforce.as_ref().filter(|r| r.applies_to(is_frontend)) else {
            return Some(audit.clone());
        };

        let min_tls_version = if enforce.min_tls_version == minkgw_types::TLS1_3
            || audit.min_tls_version == minkgw_types::TLS1_3
        {
            minkgw_types::TLS1_3.to_string()
        } else {
            minkgw_types::TLS1_2.to_string()
        };

        let mut blocked = enforce.blocked_key_algorithms.clone();
        blocked.extend(audit.blocked_key_algorithms.iter().cloned());
        blocked.sort();
        blocked.dedup();

        let min_rsa_bits = enforce.min_rsa_bits.max(audit.min_rsa_bits);

        let kx_groups = match (enforce.kx_groups.is_empty(), audit.kx_groups.is_empty()) {
            (true, true) => Vec::new(),
            (false, true) => enforce.kx_groups.clone(),
            (true, false) => audit.kx_groups.clone(),
            (false, false) => enforce
                .kx_groups
                .iter()
                .filter(|g| audit.kx_groups.contains(g))
                .cloned()
                .collect(),
        };

        let signature_algorithms = match (
            enforce.signature_algorithms.is_empty(),
            audit.signature_algorithms.is_empty(),
        ) {
            (true, true) => Vec::new(),
            (false, true) => enforce.signature_algorithms.clone(),
            (true, false) => audit.signature_algorithms.clone(),
            (false, false) => enforce
                .signature_algorithms
                .iter()
                .filter(|s| audit.signature_algorithms.contains(s))
                .cloned()
                .collect(),
        };

        let cipher_suites = match (
            enforce.cipher_suites.is_empty(),
            audit.cipher_suites.is_empty(),
        ) {
            (true, true) => Vec::new(),
            (false, true) => enforce.cipher_suites.clone(),
            (true, false) => audit.cipher_suites.clone(),
            (false, false) => enforce
                .cipher_suites
                .iter()
                .filter(|c| audit.cipher_suites.contains(c))
                .cloned()
                .collect(),
        };

        Some(CanonicalRuleSet {
            min_tls_version,
            blocked_key_algorithms: blocked,
            min_rsa_bits,
            kx_groups,
            signature_algorithms,
            cipher_suites,
            exempt_frontend: audit.exempt_frontend,
            exempt_backend: audit.exempt_backend,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidatedTlsPolicy {
    Default,
    Active(Box<CanonicalTlsPolicy>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsPolicyError {
    ParseError(String),
    EmptyAlgorithms(String),
    UnsupportedEnforce(String),
}

impl TlsPolicyError {
    pub fn metric_reason(&self) -> &'static str {
        match self {
            Self::ParseError(_) | Self::UnsupportedEnforce(_) => "parse_error",
            Self::EmptyAlgorithms(_) => "empty_algorithms",
        }
    }

    pub fn message(&self) -> &str {
        match self {
            Self::ParseError(m) | Self::EmptyAlgorithms(m) | Self::UnsupportedEnforce(m) => m,
        }
    }
}

fn validate_yaml_rule_set(
    label: &str,
    yaml_rs: TlsCryptoRuleSetYaml,
) -> Result<CanonicalRuleSet, TlsPolicyError> {
    let scope = yaml_rs.scope.unwrap_or_default();
    if !scope.frontend && !scope.backend {
        return Err(TlsPolicyError::ParseError(format!(
            "{label}.scope cannot exempt both frontend and backend (omit the rule set instead)"
        )));
    }
    let proto = TlsCryptoRuleSet {
        min_tls_version: yaml_rs.min_tls_version.unwrap_or_default(),
        blocked_key_algorithms: yaml_rs.blocked_key_algorithms.unwrap_or_default(),
        min_rsa_bits: yaml_rs.min_rsa_bits.unwrap_or(0),
        kx_groups: yaml_rs.kx_groups.unwrap_or_default(),
        signature_algorithms: yaml_rs.signature_algorithms.unwrap_or_default(),
        cipher_suites: yaml_rs.cipher_suites.unwrap_or_default(),
        exempt_frontend: !scope.frontend,
        exempt_backend: !scope.backend,
    };
    let canonical =
        minkgw_types::validate_and_canonicalize_rule_set(&proto).map_err(|err| match err {
            minkgw_types::RuleSetValidationError::ParseError(m) => {
                TlsPolicyError::ParseError(format!("{label}: {m}"))
            }
            minkgw_types::RuleSetValidationError::EmptyAlgorithms(m) => {
                TlsPolicyError::EmptyAlgorithms(format!("{label}: {m}"))
            }
        })?;
    Ok(CanonicalRuleSet::from(&canonical))
}

pub fn validate_tls_policy_yaml(yaml: &str) -> Result<ValidatedTlsPolicy, TlsPolicyError> {
    validate_tls_policy_yaml_with_support(yaml, CONTROLLER_SUPPORTS_ENFORCE)
}

/// Parser options for `tlsPolicy.yaml`: YAML 1.2 Core scalars only (no
/// `yes`/`on` booleans, `1_000` underscores or `0X` radix prefixes), a plain
/// number or boolean is not accepted where the schema expects a string (quote
/// it), no `<<` merge keys, duplicate keys rejected, and the parser's default
/// size and alias-expansion budget. Errors are rendered without source snippets.
fn tls_policy_yaml_options() -> serde_saphyr::Options {
    let mut options = serde_saphyr::Options::default();
    options.no_schema = true;
    options.strict_booleans = true;
    options.merge_keys = serde_saphyr::MergeKeyPolicy::Error;
    options.duplicate_keys = serde_saphyr::DuplicateKeyPolicy::Error;
    options.allow_numeric_underscores = false;
    options.lowercase_radix_prefixes_only = true;
    options.with_snippet = false;
    options
}

pub fn validate_tls_policy_yaml_with_support(
    yaml: &str,
    supports_enforce: bool,
) -> Result<ValidatedTlsPolicy, TlsPolicyError> {
    // Deserialize straight into the schema types: every struct in it must be a
    // YAML mapping (a sequence is never read as a positional struct), and an
    // empty or null document means the default policy.
    let parsed: Option<TlsPolicyYaml> =
        serde_saphyr::from_str_with_options(yaml, tls_policy_yaml_options()).map_err(|e| {
            let message = e.render_with_options(serde_saphyr::render_options! {
                formatter: &serde_saphyr::UserMessageFormatter,
                snippets: serde_saphyr::SnippetMode::Off,
            });
            TlsPolicyError::ParseError(format!("invalid {TLS_POLICY_DATA_KEY}: {message}"))
        })?;
    let Some(parsed) = parsed else {
        return Ok(ValidatedTlsPolicy::Default);
    };

    if parsed.enforce.is_some() && !supports_enforce {
        return Err(TlsPolicyError::UnsupportedEnforce(
            "tlsPolicy.yaml `enforce` rules require Phase 2 dataplane enforcement support"
                .to_string(),
        ));
    }

    let enforce = parsed
        .enforce
        .map(|rs| validate_yaml_rule_set("enforce", rs))
        .transpose()?;
    let audit = parsed
        .audit
        .map(|rs| validate_yaml_rule_set("audit", rs))
        .transpose()?;

    match CanonicalTlsPolicy::from_rule_sets(enforce, audit) {
        Some(policy) => Ok(ValidatedTlsPolicy::Active(Box::new(policy))),
        None => Ok(ValidatedTlsPolicy::Default),
    }
}

// ---------------------------------------------------------------------------
// X.509 SPKI inspection (Secrets & CA ConfigMaps)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertKeyAlgorithm {
    P256,
    P384,
    P521,
    Rsa(u32),
    Ed25519,
    Other(String),
}

impl CertKeyAlgorithm {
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

pub fn inspect_der_certificate_spki(der: &[u8]) -> Result<CertKeyAlgorithm, String> {
    use x509_parser::public_key::PublicKey;

    let (_, cert) = x509_parser::parse_x509_certificate(der)
        .map_err(|e| format!("failed to parse X.509 certificate: {e}"))?;
    let spki = cert.public_key();
    let alg_oid = spki.algorithm.algorithm.to_id_string();
    match alg_oid.as_str() {
        // rsaEncryption / id-RSASSA-PSS
        "1.2.840.113549.1.1.1" | "1.2.840.113549.1.1.10" => match spki.parsed() {
            Ok(PublicKey::RSA(rsa)) => Ok(CertKeyAlgorithm::Rsa(rsa_modulus_bits(rsa.modulus))),
            Ok(_) => Err("SPKI OID is RSA but key failed to decode as RSA".to_string()),
            Err(e) => Err(format!("failed to decode RSA SPKI: {e}")),
        },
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

/// Return a human-readable violation label if `rs` blocks key algorithm `alg`.
pub fn rule_set_blocks_key(rs: &CanonicalRuleSet, alg: &CertKeyAlgorithm) -> Option<String> {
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
/// blocked key algorithm label if any cert violates `rs`.
pub fn first_blocked_cert_in_pem(pem: &str, rs: &CanonicalRuleSet) -> Option<String> {
    let algs = inspect_pem_certificates(pem).ok()?;
    for alg in &algs {
        if let Some(reason) = rule_set_blocks_key(rs, alg) {
            return Some(reason);
        }
    }
    None
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaBundleAudit {
    pub total_certs: usize,
    pub compliant_certs: usize,
    pub blocked_algorithms: Vec<String>,
}

pub fn audit_ca_bundle_pem(pem: &str, rs: &CanonicalRuleSet) -> Result<CaBundleAudit, String> {
    let algs = inspect_pem_certificates(pem)?;
    let mut compliant_certs = 0usize;
    let mut blocked_algorithms = Vec::new();
    for alg in &algs {
        if let Some(blocked) = rule_set_blocks_key(rs, alg) {
            if !blocked_algorithms.contains(&blocked) {
                blocked_algorithms.push(blocked);
            }
        } else {
            compliant_certs += 1;
        }
    }
    Ok(CaBundleAudit {
        total_certs: algs.len(),
        compliant_certs,
        blocked_algorithms,
    })
}

// ---------------------------------------------------------------------------
// Durable controller-namespace LKG Secret persistence
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LkgPolicyRecord {
    pub version: u32,
    pub gateway_class: String,
    pub cm_namespace: String,
    pub cm_name: String,
    pub cm_rv: String,
    pub policy: CanonicalTlsPolicy,
}

impl LkgPolicyRecord {
    pub const CURRENT_VERSION: u32 = 1;
}

pub fn lkg_entry_key(gateway_class_name: &str) -> String {
    gateway_class_name.to_string()
}

pub fn parse_lkg_record(raw: &str, expected_class: &str) -> Result<LkgPolicyRecord, String> {
    let rec: LkgPolicyRecord =
        serde_json::from_str(raw).map_err(|e| format!("corrupt LKG JSON record: {e}"))?;
    if rec.version != LkgPolicyRecord::CURRENT_VERSION {
        return Err(format!("unsupported LKG record version {}", rec.version));
    }
    if rec.gateway_class != expected_class {
        return Err(format!(
            "LKG record gateway_class '{}' does not match expected '{}'",
            rec.gateway_class, expected_class
        ));
    }
    if rec.policy.enforce.is_none() && rec.policy.audit.is_none() {
        return Err("LKG record contains neither enforce nor audit rules".to_string());
    }
    let enforce = rec
        .policy
        .enforce
        .as_ref()
        .map(|rs| {
            minkgw_types::validate_and_canonicalize_rule_set(&rs.to_proto())
                .map(|c| CanonicalRuleSet::from(&c))
                .map_err(|e| format!("corrupt LKG enforce rules: {e}"))
        })
        .transpose()?;
    let audit = rec
        .policy
        .audit
        .as_ref()
        .map(|rs| {
            minkgw_types::validate_and_canonicalize_rule_set(&rs.to_proto())
                .map(|c| CanonicalRuleSet::from(&c))
                .map_err(|e| format!("corrupt LKG audit rules: {e}"))
        })
        .transpose()?;

    let rebuilt = CanonicalTlsPolicy::from_rule_sets(enforce, audit)
        .ok_or_else(|| "LKG record has empty policy".to_string())?;
    if rebuilt != rec.policy {
        return Err("LKG record policy digests or canonical fields mismatch".to_string());
    }
    Ok(rec)
}

/// Atomically persist or update `<gateway-class-name>` in the controller-namespace
/// `minkgw-tls-policy-lkg` Secret using `Patch::Merge` so sibling class keys are
/// preserved untouched.
pub async fn persist_lkg_active(
    client: &kube::Client,
    namespace: &str,
    gateway_class_name: &str,
    json_bytes: Vec<u8>,
) -> Result<(), kube::Error> {
    let api: Api<Secret> = Api::namespaced(client.clone(), namespace);
    let key = lkg_entry_key(gateway_class_name);
    let b64_val = serde_json::to_value(ByteString(json_bytes.clone()))
        .unwrap_or_else(|_| serde_json::Value::String(String::new()));
    let patch_body = json!({
        "apiVersion": "v1",
        "kind": "Secret",
        "data": {
            key.clone(): b64_val,
        }
    });
    let patch_params = PatchParams::default();

    match status::with_write_timeout(
        "TLS policy LKG Secret patch",
        api.patch(LKG_SECRET_NAME, &patch_params, &Patch::Merge(&patch_body)),
    )
    .await
    {
        Ok(_) => Ok(()),
        Err(err) if status::api_code(&err) == Some(404) => {
            let secret = Secret {
                metadata: ObjectMeta {
                    name: Some(LKG_SECRET_NAME.to_string()),
                    namespace: Some(namespace.to_string()),
                    ..Default::default()
                },
                data: Some(BTreeMap::from([(key, ByteString(json_bytes))])),
                type_: Some("Opaque".to_string()),
                ..Default::default()
            };
            match status::with_write_timeout(
                "TLS policy LKG Secret create",
                api.create(&PostParams::default(), &secret),
            )
            .await
            {
                Ok(_) => Ok(()),
                Err(create_err) if status::api_code(&create_err) == Some(409) => {
                    status::with_write_timeout(
                        "TLS policy LKG Secret retry patch",
                        api.patch(LKG_SECRET_NAME, &patch_params, &Patch::Merge(&patch_body)),
                    )
                    .await
                    .map(|_| ())
                }
                Err(create_err) => Err(create_err),
            }
        }
        Err(err) => Err(err),
    }
}

/// Remove only `<gateway-class-name>` from `minkgw-tls-policy-lkg` via `Patch::Merge`
/// (`null` value), including `metadata.resourceVersion` when `expected_secret_rv` is
/// provided so Kubernetes enforces optimistic concurrency (`409 Conflict` on any
/// concurrent Secret update). Treats `404 Not Found` as already absent.
pub async fn delete_lkg_entry_at_rv(
    client: &kube::Client,
    namespace: &str,
    gateway_class_name: &str,
    expected_secret_rv: Option<&str>,
) -> Result<(), kube::Error> {
    let api: Api<Secret> = Api::namespaced(client.clone(), namespace);
    let key = lkg_entry_key(gateway_class_name);
    let patch_body = match expected_secret_rv.filter(|rv| !rv.is_empty()) {
        Some(rv) => json!({
            "metadata": {
                "resourceVersion": rv,
            },
            "data": {
                key: serde_json::Value::Null,
            }
        }),
        None => json!({
            "data": {
                key: serde_json::Value::Null,
            }
        }),
    };
    match status::with_write_timeout(
        "TLS policy LKG Secret delete entry",
        api.patch(
            LKG_SECRET_NAME,
            &PatchParams::default(),
            &Patch::Merge(&patch_body),
        ),
    )
    .await
    {
        Ok(_) => Ok(()),
        Err(err) if status::api_code(&err) == Some(404) => Ok(()),
        Err(err) => Err(err),
    }
}

/// Remove `<gateway-class-name>` from `minkgw-tls-policy-lkg` via `Patch::Merge`
/// (`null` value), treating `404 Not Found` as already absent.
pub async fn delete_lkg_entry(
    client: &kube::Client,
    namespace: &str,
    gateway_class_name: &str,
) -> Result<(), kube::Error> {
    delete_lkg_entry_at_rv(client, namespace, gateway_class_name, None).await
}

// ---------------------------------------------------------------------------
// Controller Prometheus metrics
// ---------------------------------------------------------------------------

pub type OwnerKey = (&'static str, String, String);
type NoncompliantCountsMap = HashMap<OwnerKey, BTreeMap<(String, &'static str), u64>>;

pub struct TlsPolicyMetrics {
    invalid_by_class: Mutex<BTreeMap<String, u8>>,
    errors_total: Mutex<BTreeMap<(String, String), u64>>,
    /// Owner `(kind, ns, name)` -> `(gateway_class, role) -> count`.
    noncompliant_by_owner: Mutex<NoncompliantCountsMap>,
    pending_pods_by_gw: Mutex<BTreeMap<(String, String), u64>>,
}

pub static TLS_POLICY_METRICS: LazyLock<TlsPolicyMetrics> = LazyLock::new(TlsPolicyMetrics::new);

impl TlsPolicyMetrics {
    pub fn new() -> Self {
        Self {
            invalid_by_class: Mutex::new(BTreeMap::new()),
            errors_total: Mutex::new(BTreeMap::new()),
            noncompliant_by_owner: Mutex::new(HashMap::new()),
            pending_pods_by_gw: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn set_invalid(&self, gateway_class: &str, invalid: bool) {
        let mut map = self
            .invalid_by_class
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.insert(gateway_class.to_string(), u8::from(invalid));
    }

    pub fn clear_invalid(&self, gateway_class: &str) {
        let mut map = self
            .invalid_by_class
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.remove(gateway_class);
    }

    pub fn inc_error(&self, gateway_class: &str, reason: &str) {
        let mut map = self.errors_total.lock().unwrap_or_else(|e| e.into_inner());
        let counter = map
            .entry((gateway_class.to_string(), reason.to_string()))
            .or_insert(0);
        *counter = counter.saturating_add(1);
    }

    pub fn error_count(&self, gateway_class: &str, reason: &str) -> u64 {
        let map = self.errors_total.lock().unwrap_or_else(|e| e.into_inner());
        *map.get(&(gateway_class.to_string(), reason.to_string()))
            .unwrap_or(&0)
    }

    pub fn set_owner_noncompliant(
        &self,
        owner_kind: &'static str,
        owner_ns: &str,
        owner_name: &str,
        counts: BTreeMap<(String, &'static str), u64>,
    ) {
        let mut map = self
            .noncompliant_by_owner
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let key = (owner_kind, owner_ns.to_string(), owner_name.to_string());
        if counts.is_empty() {
            map.remove(&key);
        } else {
            map.insert(key, counts);
        }
    }

    pub fn clear_owner_noncompliant(
        &self,
        owner_kind: &'static str,
        owner_ns: &str,
        owner_name: &str,
    ) {
        let mut map = self
            .noncompliant_by_owner
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.remove(&(owner_kind, owner_ns.to_string(), owner_name.to_string()));
    }

    pub fn noncompliant_count(&self, gateway_class: &str, role: &'static str) -> u64 {
        let map = self
            .noncompliant_by_owner
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.values()
            .filter_map(|inner| inner.get(&(gateway_class.to_string(), role)))
            .copied()
            .sum()
    }

    pub fn set_pending_pods(&self, gw_ns: &str, gw_name: &str, count: u64) {
        let mut map = self
            .pending_pods_by_gw
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.insert((gw_ns.to_string(), gw_name.to_string()), count);
    }

    pub fn remove_pending_pods(&self, gw_ns: &str, gw_name: &str) {
        let mut map = self
            .pending_pods_by_gw
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.remove(&(gw_ns.to_string(), gw_name.to_string()));
    }

    pub fn pending_pods(&self, gw_ns: &str, gw_name: &str) -> u64 {
        let map = self
            .pending_pods_by_gw
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *map.get(&(gw_ns.to_string(), gw_name.to_string()))
            .unwrap_or(&0)
    }

    pub fn render(&self) -> String {
        let mut out = String::new();

        out.push_str(
            "# HELP minkgw_controller_tls_policy_invalid 1 when GatewayClass parametersRef cannot be resolved or fails validation.\n\
             # TYPE minkgw_controller_tls_policy_invalid gauge\n",
        );
        {
            let map = self
                .invalid_by_class
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for (class, val) in map.iter() {
                let c = escape_label(class);
                let _ = writeln!(
                    &mut out,
                    "minkgw_controller_tls_policy_invalid{{gateway_class=\"{c}\"}} {val}"
                );
            }
        }

        out.push_str(
            "# HELP minkgw_controller_tls_policy_errors_total Total TLS policy resolution, validation, and LKG persistence errors.\n\
             # TYPE minkgw_controller_tls_policy_errors_total counter\n",
        );
        {
            let map = self.errors_total.lock().unwrap_or_else(|e| e.into_inner());
            for ((class, reason), val) in map.iter() {
                let c = escape_label(class);
                let r = escape_label(reason);
                let _ = writeln!(
                    &mut out,
                    "minkgw_controller_tls_policy_errors_total{{gateway_class=\"{c}\",reason=\"{r}\"}} {val}"
                );
            }
        }

        out.push_str(
            "# HELP minkgw_controller_noncompliant_certs Count of referenced Kubernetes Secrets and CA ConfigMaps violating active enforce or audit TLS policy.\n\
             # TYPE minkgw_controller_noncompliant_certs gauge\n",
        );
        {
            let map = self
                .noncompliant_by_owner
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let mut totals: BTreeMap<(String, &'static str), u64> = BTreeMap::new();
            for owner_counts in map.values() {
                for ((class, role), count) in owner_counts {
                    if *count > 0 {
                        let entry = totals.entry((class.clone(), *role)).or_insert(0);
                        *entry = entry.saturating_add(*count);
                    }
                }
            }
            for ((class, role), val) in totals {
                let c = escape_label(&class);
                let _ = writeln!(
                    &mut out,
                    "minkgw_controller_noncompliant_certs{{gateway_class=\"{c}\",role=\"{role}\"}} {val}"
                );
            }
        }

        out.push_str(
            "# HELP minkgw_controller_dataplane_policy_pending_pods Count of active EndpointSlice pods for a Gateway without matching applied TLS policy digests.\n\
             # TYPE minkgw_controller_dataplane_policy_pending_pods gauge\n",
        );
        {
            let map = self
                .pending_pods_by_gw
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for ((ns, name), val) in map.iter() {
                let n = escape_label(ns);
                let g = escape_label(name);
                let _ = writeln!(
                    &mut out,
                    "minkgw_controller_dataplane_policy_pending_pods{{gateway_namespace=\"{n}\",gateway_name=\"{g}\"}} {val}"
                );
            }
        }

        out
    }
}

impl Default for TlsPolicyMetrics {
    fn default() -> Self {
        Self::new()
    }
}

fn escape_label(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

// ---------------------------------------------------------------------------
// Kubernetes Warning Event helpers for TLS crypto policy audit/enforce findings
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyWarningEvent {
    pub object_api_version: &'static str,
    pub object_kind: &'static str,
    pub object_namespace: String,
    pub object_name: String,
    pub reason: &'static str,
    pub discriminator: String,
    pub message: String,
}

pub fn build_policy_warning_event(event: &PolicyWarningEvent) -> (String, serde_json::Value) {
    let mut hasher = Sha256::new();
    hasher.update(event.object_kind.as_bytes());
    hasher.update(b"\0");
    hasher.update(event.object_namespace.as_bytes());
    hasher.update(b"\0");
    hasher.update(event.object_name.as_bytes());
    hasher.update(b"\0");
    hasher.update(event.reason.as_bytes());
    hasher.update(b"\0");
    hasher.update(event.discriminator.as_bytes());
    let digest = hasher.finalize();
    let mut hex_prefix = String::with_capacity(16);
    for byte in &digest[..8] {
        let _ = write!(&mut hex_prefix, "{byte:02x}");
    }
    let event_name = format!("minkgw-tls-policy-{hex_prefix}");
    let payload = json!({
        "apiVersion": "v1",
        "kind": "Event",
        "metadata": {
            "name": event_name,
            "namespace": event.object_namespace,
        },
        "involvedObject": {
            "apiVersion": event.object_api_version,
            "kind": event.object_kind,
            "namespace": event.object_namespace,
            "name": event.object_name,
        },
        "type": "Warning",
        "reason": event.reason,
        "message": event.message,
        "reportingComponent": crate::reconcilers::CONTROLLER_NAME,
        "source": {
            "component": crate::reconcilers::CONTROLLER_NAME,
        },
    });
    (event_name, payload)
}

pub async fn emit_policy_warning_events(client: &kube::Client, events: &[PolicyWarningEvent]) {
    if events.is_empty() {
        return;
    }
    let pp = PatchParams::apply(crate::reconcilers::FIELD_MANAGER).force();
    for ev in events {
        if ev.object_namespace.is_empty() {
            continue;
        }
        let (event_name, payload) = build_policy_warning_event(ev);
        let event_api: Api<k8s_openapi::api::core::v1::Event> =
            Api::namespaced(client.clone(), &ev.object_namespace);
        if let Err(err) = status::with_write_timeout(
            "TLS policy Warning Event patch",
            event_api.patch(&event_name, &pp, &Patch::Apply(&payload)),
        )
        .await
        {
            log::debug!(
                "failed to emit TLS policy Warning Event {}/{} for {} {}/{}: {}",
                ev.object_namespace,
                event_name,
                ev.object_kind,
                ev.object_namespace,
                ev.object_name,
                err
            );
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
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
        content.push(0); // unused bits
        content.extend_from_slice(bytes);
        der_tlv(0x03, &content)
    }

    fn build_minimal_cert_pem(spki_der: Vec<u8>) -> String {
        let cn = der_seq(&[
            der_tlv(0x06, &[0x55, 0x04, 0x03]), // commonName 2.5.4.3
            der_tlv(0x0c, b"test"),
        ]);
        let name = der_seq(&[der_set(&[cn])]);
        let sig_alg = der_seq(&[der_tlv(0x06, &[0x2b, 0x65, 0x70])]); // Ed25519 1.3.101.112
        let validity = der_seq(&[
            der_tlv(0x17, b"260101000000Z"),
            der_tlv(0x17, b"360101000000Z"),
        ]);
        let tbs = der_seq(&[
            der_tlv(0xa0, &der_int_small(2)), // v3
            der_int_small(1),
            sig_alg.clone(),
            name.clone(),
            validity,
            name,
            spki_der,
        ]);
        let cert_der = der_seq(&[tbs, sig_alg, der_bit_string(&[0xaa; 32])]);
        let b64 = serde_json::to_value(ByteString(cert_der))
            .unwrap()
            .as_str()
            .unwrap()
            .to_string();
        format!("-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----\n")
    }

    fn spki_ec_curve(curve_oid_der: &[u8]) -> Vec<u8> {
        let alg = der_seq(&[
            der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]), // 1.2.840.10045.2.1
            der_tlv(0x06, curve_oid_der),
        ]);
        der_seq(&[alg, der_bit_string(&[0x04; 65])])
    }

    fn spki_rsa(bits: usize) -> Vec<u8> {
        let n_bytes = bits / 8;
        let mut modulus = Vec::with_capacity(n_bytes + 1);
        modulus.push(0x00); // keep high bit positive
        modulus.push(0x80); // sets exact top bit -> exact `bits` modulus length
        modulus.resize(n_bytes + 1, 0x11);
        let rsa_pub = der_seq(&[
            der_tlv(0x02, &modulus),
            der_tlv(0x02, &[0x01, 0x00, 0x01]), // 65537
        ]);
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

    pub(crate) fn test_cert_pem_p256() -> String {
        build_minimal_cert_pem(spki_ec_curve(&[
            0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
        ]))
    }

    pub(crate) fn test_cert_pem_p384() -> String {
        build_minimal_cert_pem(spki_ec_curve(&[0x2b, 0x81, 0x04, 0x00, 0x22]))
    }

    pub(crate) fn test_cert_pem_rsa(bits: usize) -> String {
        build_minimal_cert_pem(spki_rsa(bits))
    }

    pub(crate) fn test_cert_pem_ed25519() -> String {
        build_minimal_cert_pem(spki_ed25519())
    }

    fn parse_error(yaml: &str) -> String {
        match validate_tls_policy_yaml_with_support(yaml, true) {
            Err(TlsPolicyError::ParseError(m)) => m,
            other => panic!("expected a parse error for {yaml:?}, got {other:?}"),
        }
    }

    #[test]
    fn tls_policy_yaml_empty_documents_mean_the_default_policy() {
        for yaml in [
            "",
            "  \n",
            "# comment only\n",
            "~\n",
            "null\n",
            "---\n",
            "...\n",
        ] {
            assert_eq!(
                validate_tls_policy_yaml_with_support(yaml, true).unwrap(),
                ValidatedTlsPolicy::Default,
                "{yaml:?}"
            );
        }
    }

    #[test]
    fn tls_policy_yaml_accepts_flow_style_crlf_anchors_and_radix_integers() {
        for yaml in [
            "{\"audit\": {\"minRsaBits\": 2048, \"kxGroups\": [\"X25519\"]}}",
            "audit:\r\n  minRsaBits: 2048\r\n  kxGroups: [X25519]\r\n",
            "audit: &a {minRsaBits: 2048}\nenforce: *a\n",
            "audit:\n  scope: {frontend: True, backend: FALSE}\n",
            "audit: {minRsaBits: !!int 3072, scope: {frontend: !!bool false}}\n",
            "audit: ! {minRsaBits: 2048, kxGroups: ! [X25519]}\n",
        ] {
            assert!(
                matches!(
                    validate_tls_policy_yaml_with_support(yaml, true),
                    Ok(ValidatedTlsPolicy::Active(_))
                ),
                "{yaml:?}"
            );
        }
    }

    #[test]
    fn tls_policy_yaml_radix_integers_keep_their_value() {
        let decimal =
            validate_tls_policy_yaml_with_support("audit: {minRsaBits: 2048}\n", true).unwrap();
        assert!(matches!(decimal, ValidatedTlsPolicy::Active(_)));
        for yaml in [
            "audit: {minRsaBits: 0x800}\n",
            "audit: {minRsaBits: 0o4000}\n",
            "audit: {minRsaBits: !!int 2048}\n",
            "audit: {minRsaBits: +2048}\n",
        ] {
            assert_eq!(
                validate_tls_policy_yaml_with_support(yaml, true).unwrap(),
                decimal,
                "{yaml:?}"
            );
        }
    }

    #[test]
    fn tls_policy_yaml_rejects_ambiguous_or_non_core_yaml() {
        for (yaml, expected) in [
            // YAML 1.1 booleans are not booleans.
            ("audit:\n  scope: {frontend: yes}\n", "invalid boolean"),
            ("audit:\n  scope: {frontend: on}\n", "invalid boolean"),
            // A plain number or boolean is not read as a string: quote it.
            ("audit: {minTlsVersion: 1.3}\n", "value requires quoting"),
            (
                "audit: {blockedKeyAlgorithms: [RSA, 256]}\n",
                "value requires quoting",
            ),
            ("audit: {cipherSuites: [true]}\n", "value requires quoting"),
            ("audit: {minRsaBits: 2_048}\n", "Underscores not allowed"),
            (
                "audit: {minRsaBits: 0X800}\n",
                "Uppercase radix prefixes not allowed",
            ),
            ("audit: {minRsaBits: \"3072\"}\n", "invalid u32"),
            ("audit: {minRsaBits: .nan}\n", "invalid u32"),
            // A signed zero is not a u32, even though serde_yaml_ng read it as 0.
            ("audit: {minRsaBits: -0}\n", "invalid u32"),
            ("audit: {minRsaBits: -0x0}\n", "invalid u32"),
            ("audit: {minRsaBits: -0o0}\n", "invalid u32"),
            // Which value wins would be a guess.
            (
                "audit:\n  minRsaBits: 2048\n  minRsaBits: 4096\n",
                "duplicate mapping key",
            ),
            ("audit: {}\naudit: {}\n", "duplicate mapping key"),
            ("audit: {}\n---\nenforce: {}\n", "multiple found"),
            (
                "audit:\n  <<: {minRsaBits: 2048}\n",
                "merge key not allowed",
            ),
            ("audit: *nope\n", "unknown value"),
            (
                "enforce:\n  unknownField: true\n",
                "unknown field `unknownField`",
            ),
            ("audit:\n\tminRsaBits: 2048\n", "tabs"),
            ("audit: {minRsaBits: 2048\n", "unclosed bracket"),
        ] {
            let message = parse_error(yaml);
            assert!(message.contains(expected), "{yaml:?}: {message}");
        }
    }

    #[test]
    fn tls_policy_yaml_requires_a_mapping_for_every_struct() {
        // A sequence or scalar must never stand in for the policy, a rule set or
        // its scope: `[]` would otherwise select the default policy and drop
        // the class's last-known-good policy.
        for yaml in [
            "[]\n",
            "[audit]\n",
            "hello\n",
            "audit: []\n",
            "enforce: []\n",
            "audit: [{minRsaBits: 2048}]\n",
            "audit: hello\n",
            "audit: {scope: [false, true]}\n",
            "audit: {scope: []}\n",
            "audit: {scope: false}\n",
        ] {
            let message = parse_error(yaml);
            assert!(message.contains("expected mapping"), "{yaml:?}: {message}");
        }
    }

    #[test]
    fn tls_policy_yaml_non_specific_tag_makes_a_scalar_a_string() {
        // YAML 1.2 resolves a scalar tagged with the non-specific `!` as a
        // string. serde_yaml_ng ignored the tag, so `! 3072` used to be read as
        // an integer; the upgrade note says to drop the `!` or use `!!int`.
        assert!(parse_error("audit: {minRsaBits: ! 3072}\n").contains("invalid u32"));
        assert!(parse_error("audit: {scope: {frontend: ! false}}\n").contains("invalid boolean"));
        assert_eq!(
            validate_tls_policy_yaml_with_support("audit: {minTlsVersion: ! 1.3}\n", true).unwrap(),
            validate_tls_policy_yaml_with_support("audit: {minTlsVersion: \"1.3\"}\n", true)
                .unwrap(),
        );
    }

    #[test]
    fn tls_policy_yaml_errors_are_single_line_with_a_location() {
        let message = parse_error("audit:\n  minRsaBits: 2048\n  minRsaBits: 4096\n");
        assert!(!message.contains('\n'), "{message}");
        assert!(message.contains("line 3, column 3"), "{message}");
        assert!(message.starts_with("invalid tlsPolicy.yaml: "), "{message}");
        // No advice aimed at the library's caller.
        assert!(!message.contains("Options"), "{message}");
    }

    #[test]
    fn tls_policy_yaml_bounds_alias_expansion_and_nesting() {
        let bomb = "a: &a [x,x,x,x,x,x,x,x,x,x]\n\
                    b: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a,*a]\n\
                    c: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b,*b]\n\
                    d: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c,*c]\n\
                    e: &e [*d,*d,*d,*d,*d,*d,*d,*d,*d,*d]\n\
                    f: &f [*e,*e,*e,*e,*e,*e,*e,*e,*e,*e]\n\
                    g: &g [*f,*f,*f,*f,*f,*f,*f,*f,*f,*f]\n";
        // The parser budget applies whatever the schema: read the bomb without one.
        let err = serde_saphyr::from_str_with_options::<serde::de::IgnoredAny>(
            bomb,
            tls_policy_yaml_options(),
        )
        .expect_err("the alias bomb must exceed the parser budget");
        assert!(err.to_string().contains("budget breached"), "{err}");
        assert!(validate_tls_policy_yaml_with_support(bomb, true).is_err());

        let deep = format!("{}{}\n", "[".repeat(5000), "]".repeat(5000));
        let err = serde_saphyr::from_str_with_options::<serde::de::IgnoredAny>(
            &deep,
            tls_policy_yaml_options(),
        )
        .expect_err("5,000-deep nesting must exceed the recursion limit");
        assert!(err.to_string().contains("recursion limit"), "{err}");
    }

    #[test]
    fn strict_yaml_validation_and_phase1_enforce_guard() {
        assert_eq!(
            validate_tls_policy_yaml("").unwrap(),
            ValidatedTlsPolicy::Default
        );
        assert_eq!(
            validate_tls_policy_yaml("# just a comment\n").unwrap(),
            ValidatedTlsPolicy::Default
        );

        let audit_yaml = r#"
audit:
  minTlsVersion: "1.3"
  blockedKeyAlgorithms:
    - P-256
    - RSA
  minRsaBits: 3072
  kxGroups: ["X25519MLKEM768", "X25519"]
  scope:
    frontend: true
    backend: false
"#;
        let ValidatedTlsPolicy::Active(policy) = validate_tls_policy_yaml(audit_yaml).unwrap()
        else {
            panic!("expected Active");
        };
        assert!(policy.enforce.is_none());
        assert_eq!(policy.enforce_digest, "default");
        assert_eq!(policy.audit_digest.len(), 16);
        assert_ne!(policy.audit_digest, "none");
        let audit = policy.audit.as_ref().unwrap();
        assert!(!audit.exempt_frontend);
        assert!(audit.exempt_backend);
        assert_eq!(audit.blocked_key_algorithms, vec!["P-256", "RSA"]);
        assert_eq!(audit.kx_groups, vec!["X25519MLKEM768", "X25519"]);

        // Unknown fields rejected strictly
        let unknown_key = "enforce:\n  unknownField: true\n";
        assert!(matches!(
            validate_tls_policy_yaml_with_support(unknown_key, true),
            Err(TlsPolicyError::ParseError(_))
        ));

        // Phase-1 live controller guard blocks `enforce` until Phase 2 lands.
        let enforce_yaml = "enforce:\n  blockedKeyAlgorithms: [P-256]\n";
        assert!(matches!(
            validate_tls_policy_yaml_with_support(enforce_yaml, false),
            Err(TlsPolicyError::UnsupportedEnforce(_))
        ));
        assert!(matches!(
            validate_tls_policy_yaml_with_support(enforce_yaml, true),
            Ok(ValidatedTlsPolicy::Active(_))
        ));
    }

    #[test]
    fn effective_audit_intersects_enforce_and_audit() {
        let both_yaml = r#"
enforce:
  minTlsVersion: "1.3"
  blockedKeyAlgorithms: ["P-256"]
  minRsaBits: 2048
audit:
  minTlsVersion: "1.2"
  blockedKeyAlgorithms: ["RSA"]
  minRsaBits: 3072
"#;
        let ValidatedTlsPolicy::Active(policy) =
            validate_tls_policy_yaml_with_support(both_yaml, true).unwrap()
        else {
            panic!("expected Active");
        };
        let eff = policy.effective_audit_rule_set(true).unwrap();
        assert_eq!(eff.min_tls_version, "TLS1_3");
        assert_eq!(eff.blocked_key_algorithms, vec!["P-256", "RSA"]);
        assert_eq!(eff.min_rsa_bits, 3072);
    }

    #[test]
    fn x509_spki_inspection_and_ca_audit_handle_all_key_types() {
        let p256 = test_cert_pem_p256();
        let p384 = test_cert_pem_p384();
        let p521 = build_minimal_cert_pem(spki_ec_curve(&[0x2b, 0x81, 0x04, 0x00, 0x23]));
        let rsa2048 = test_cert_pem_rsa(2048);
        let rsa3072 = test_cert_pem_rsa(3072);
        let ed = test_cert_pem_ed25519();

        assert_eq!(
            inspect_pem_certificates(&p256).unwrap(),
            vec![CertKeyAlgorithm::P256]
        );
        assert_eq!(
            inspect_pem_certificates(&p384).unwrap(),
            vec![CertKeyAlgorithm::P384]
        );
        assert_eq!(
            inspect_pem_certificates(&p521).unwrap(),
            vec![CertKeyAlgorithm::P521]
        );
        assert_eq!(
            inspect_pem_certificates(&rsa2048).unwrap(),
            vec![CertKeyAlgorithm::Rsa(2048)]
        );
        assert_eq!(
            inspect_pem_certificates(&rsa3072).unwrap(),
            vec![CertKeyAlgorithm::Rsa(3072)]
        );
        assert_eq!(
            inspect_pem_certificates(&ed).unwrap(),
            vec![CertKeyAlgorithm::Ed25519]
        );

        let rs = CanonicalRuleSet {
            min_tls_version: "TLS1_2".into(),
            blocked_key_algorithms: vec!["P-256".into()],
            min_rsa_bits: 3072,
            kx_groups: vec![],
            signature_algorithms: vec![],
            cipher_suites: vec![],
            exempt_frontend: false,
            exempt_backend: false,
        };
        assert!(first_blocked_cert_in_pem(&p256, &rs).is_some());
        assert!(first_blocked_cert_in_pem(&rsa2048, &rs).is_some());
        assert!(first_blocked_cert_in_pem(&p384, &rs).is_none());
        assert!(first_blocked_cert_in_pem(&rsa3072, &rs).is_none());
        assert!(first_blocked_cert_in_pem(&ed, &rs).is_none());

        // Chain with P-384 leaf + P-256 intermediate must flag P-256
        let chain = format!("{p384}\n{p256}");
        assert_eq!(
            first_blocked_cert_in_pem(&chain, &rs).as_deref(),
            Some("P-256")
        );

        let ca_audit = audit_ca_bundle_pem(&chain, &rs).unwrap();
        assert_eq!(ca_audit.total_certs, 2);
        assert_eq!(ca_audit.compliant_certs, 1);
        assert_eq!(ca_audit.blocked_algorithms, vec!["P-256"]);
    }

    #[test]
    fn lkg_record_round_trips_and_rejects_corruption() {
        let ValidatedTlsPolicy::Active(policy) = validate_tls_policy_yaml_with_support(
            "enforce:\n  blockedKeyAlgorithms: [P-256]\n",
            true,
        )
        .unwrap() else {
            panic!("expected Active");
        };
        let rec = LkgPolicyRecord {
            version: LkgPolicyRecord::CURRENT_VERSION,
            gateway_class: "minkgw".into(),
            cm_namespace: "minkgw".into(),
            cm_name: "minkgw-tls-policy".into(),
            cm_rv: "42".into(),
            policy: (*policy).clone(),
        };
        let json = serde_json::to_string(&rec).unwrap();
        assert_eq!(parse_lkg_record(&json, "minkgw").unwrap(), rec);

        // Wrong class name rejected
        assert!(parse_lkg_record(&json, "other").is_err());

        // Corrupt JSON rejected
        assert!(parse_lkg_record("{not-json", "minkgw").is_err());

        // Tampered digest rejected
        let mut tampered = rec.clone();
        tampered.policy.enforce_digest = "0000000000000000".into();
        let tampered_json = serde_json::to_string(&tampered).unwrap();
        assert!(parse_lkg_record(&tampered_json, "minkgw").is_err());

        // Maximum-length 253-char DNS-1123 subdomain GatewayClass name uses raw key (fits K8s Secret key limit <= 253).
        let long_class = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        );
        assert_eq!(long_class.len(), 253);
        let key = lkg_entry_key(&long_class);
        assert_eq!(key, long_class);
        assert!(key.len() <= 253);
        let mut long_rec = rec;
        long_rec.gateway_class = long_class.clone();
        let long_json = serde_json::to_string(&long_rec).unwrap();
        assert_eq!(parse_lkg_record(&long_json, &long_class).unwrap(), long_rec);
    }

    #[test]
    fn metrics_render_prom_exposition_without_leaking_owner_counts() {
        let m = TlsPolicyMetrics::new();
        m.set_invalid("minkgw", true);
        m.inc_error("minkgw", "not_found");
        m.set_owner_noncompliant(
            "Gateway",
            "ns",
            "gw1",
            BTreeMap::from([(("minkgw".into(), "listener"), 2)]),
        );
        m.set_owner_noncompliant(
            "Gateway",
            "ns",
            "gw2",
            BTreeMap::from([(("minkgw".into(), "listener"), 1)]),
        );
        m.set_pending_pods("ns", "gw1", 2);

        let body = m.render();
        assert!(body.contains("minkgw_controller_tls_policy_invalid{gateway_class=\"minkgw\"} 1"));
        assert!(body.contains(
            "minkgw_controller_tls_policy_errors_total{gateway_class=\"minkgw\",reason=\"not_found\"} 1"
        ));
        assert!(body.contains(
            "minkgw_controller_noncompliant_certs{gateway_class=\"minkgw\",role=\"listener\"} 3"
        ));
        assert!(body.contains(
            "minkgw_controller_dataplane_policy_pending_pods{gateway_namespace=\"ns\",gateway_name=\"gw1\"} 2"
        ));

        m.clear_owner_noncompliant("Gateway", "ns", "gw1");
        assert_eq!(m.noncompliant_count("minkgw", "listener"), 1);
        m.clear_owner_noncompliant("Gateway", "ns", "gw2");
        assert_eq!(m.noncompliant_count("minkgw", "listener"), 0);
    }

    #[test]
    fn parse_controller_namespace_trims_and_defaults() {
        assert_eq!(parse_controller_namespace(Some(" minkgw \n")), "minkgw");
        assert_eq!(
            parse_controller_namespace(Some(" custom-ns\n ")),
            "custom-ns"
        );
        assert_eq!(parse_controller_namespace(None), "minkgw");
        assert_eq!(parse_controller_namespace(Some("")), "minkgw");
        assert_eq!(parse_controller_namespace(Some(" \n\t ")), "minkgw");
    }
}
