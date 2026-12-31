//! Frontend TLS material and the rustls configs built from it.
//!
//! Provides:
//! - Certificate loading and validation (`load_certified_key`, `load_certified_key_from_pem`)
//! - `PortServerConfigs` — the frontend TLS table: one `rustls::ServerConfig`
//!   per active HTTPS port, replaced as a whole by `apply_config`
//! - `SniCertResolver` — SNI certificate selection for one port
//! - Client certificate verifiers for `spec.tls.frontend`
//! - The self-signed bootstrap certificate for ports without one
//! - `limit_handshake`, the time limit of the handshakes on listener ports

use arc_swap::ArcSwap;
use log::{error, info, warn};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::{self, PemObject};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::{ResolvesServerCert, WantsServerCert};
use rustls::sign::CertifiedKey;
use rustls::{ConfigBuilder, ServerConfig, WantsVerifier};
use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, LazyLock};

use crate::config_receiver::{ClientValidationMode, PortClientValidation, PortTls, ServerCert};
use crate::tls_compliance::{TlsComplianceRecorder, TlsDirection, algorithm_label};
use crate::tls_policy::{
    CertKeyInfo, CompiledRuleSet, NoChainCheckVerifier, PolicyClientCertVerifier,
    PolicyServerCertVerifier, PolicySigningKey,
};

/// Time for a whole TLS handshake, however many bytes trickle in. A peer that
/// stalls would otherwise hold its socket, and in a TLSRoute Terminate session
/// one of the limited L4 connections, for as long as it likes.
pub const TLS_HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Run `handshake` with `peer` for at most [`TLS_HANDSHAKE_TIMEOUT`].
pub async fn limit_handshake<T, E: From<std::io::Error>>(
    peer: &str,
    handshake: impl Future<Output = Result<T, E>>,
) -> Result<T, E> {
    tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, handshake)
        .await
        .unwrap_or_else(|_| {
            Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                format!("TLS handshake with {peer} timed out after {TLS_HANDSHAKE_TIMEOUT:?}"),
            )
            .into())
        })
}

// ---------------------------------------------------------------------------
// SniCertResolver
// ---------------------------------------------------------------------------

/// Entry stored per hostname in [`SniCertResolver`].
/// `None` is an explicit tombstone denying the handshake; `Some(certs)` holds
/// one or more pre-classified certificates (MIP-0002 §8.2, currently selecting `[0]`).
pub type SniCertEntry = Option<Vec<(Option<CertKeyInfo>, Arc<CertifiedKey>)>>;

/// Result of a read-only [`SniCertResolver::lookup_entry`] inspection during
/// upfront `ClientHello` classification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SniLookupResult {
    /// Pre-classified SPKI info of the certificate that will be served.
    Cert(CertKeyInfo),
    /// Denied by an active frontend `enforce` policy (blocked cert or blocked
    /// bootstrap placeholder), with the bounded algorithm label when known.
    PolicyBlocked(Option<&'static str>),
    /// Denied by a policy-free schema 5.0.0 `ServerCert::Blocked` tombstone or
    /// unparseable certificate. Records `FailureReason::ServerCertKey` without
    /// incrementing `tls_policy_violations_total`.
    Malformed,
    /// No matching entry and no fallback certificate.
    None,
}

enum SniSlot {
    Certs(Vec<(Option<CertKeyInfo>, Arc<CertifiedKey>)>),
    PolicyBlocked(Option<&'static str>),
    Malformed,
}

/// SNI certificate selection for one HTTPS port.
///
/// The most specific listener that matches decides: the exact hostname, then a
/// wildcard (RFC 6125: `*.example.com` covers exactly one more label), then the
/// listener without a hostname, which is also where a client without SNI
/// starts. `None` there denies the handshake; no less specific listener is
/// consulted. Only a name no listener matches gets the fallback certificate
/// (which itself may be `None` when the internal bootstrap cert is blocked by
/// an active frontend `enforce` policy).
pub struct SniCertResolver {
    /// Exact hostname → cert(s) (e.g., "minkgw.example.com")
    exact: ServerNames,
    /// Parent domain → cert(s) (e.g., "example.com" for "*.example.com")
    wildcard: ServerNames,
    /// The listener without a hostname, if it has an entry.
    unnamed: Option<SniSlot>,
    /// Fallback certificate, or `None` when blocked by frontend `enforce` policy.
    fallback: Option<Arc<CertifiedKey>>,
    /// Pre-classified SPKI info of `fallback`, when present.
    fallback_info: Option<CertKeyInfo>,
    /// Set to `Some(alg)` when fallback was denied by an active `enforce` policy.
    fallback_policy_blocked: Option<Option<&'static str>>,
}

/// Name → its certificate slot. Sorted by length, then name: most ports have
/// few hostnames, where a binary search that seldom has to compare the names
/// themselves costs less than hashing the SNI.
struct ServerNames(Vec<(String, SniSlot)>);

impl ServerNames {
    fn new(mut names: Vec<(String, SniSlot)>) -> Self {
        names.sort_by(|(a, _), (b, _)| Self::order(a, b));
        Self(names)
    }

    fn order(a: &str, b: &str) -> std::cmp::Ordering {
        a.len().cmp(&b.len()).then_with(|| a.cmp(b))
    }

    fn get(&self, name: &str) -> Option<&SniSlot> {
        let i = self
            .0
            .binary_search_by(|(entry, _)| Self::order(entry, name))
            .ok()?;
        Some(&self.0[i].1)
    }
}

impl SniCertResolver {
    /// `listeners` maps hostnames, exact, `*.` wildcards or empty, to the
    /// certificate to present or to `None` to deny the handshake.
    pub fn new(
        fallback: Arc<CertifiedKey>,
        listeners: BTreeMap<String, Option<Arc<CertifiedKey>>>,
    ) -> Self {
        let entries = listeners
            .into_iter()
            .map(|(hostname, cert)| (hostname, cert.map(|ck| vec![(None, ck)])))
            .collect();
        Self::new_with_entries(Some(fallback), entries)
    }

    /// Build a resolver from pre-classified multi-cert-ready entries and an
    /// optional fallback certificate (`None` denies unmatched SNIs, e.g. when
    /// the bootstrap certificate is blocked by frontend `enforce` policy).
    pub fn new_with_entries(
        fallback: Option<Arc<CertifiedKey>>,
        listeners: BTreeMap<String, SniCertEntry>,
    ) -> Self {
        let fallback_info = fallback
            .as_ref()
            .and_then(|ck| CertKeyInfo::from_chain_der(&ck.cert).ok());
        let slots = listeners
            .into_iter()
            .map(|(hostname, entry)| {
                let slot = match entry {
                    Some(certs) => SniSlot::Certs(certs),
                    None => SniSlot::Malformed,
                };
                (hostname, slot)
            })
            .collect();
        Self::new_with_slots(fallback, fallback_info, None, slots)
    }

    fn new_with_slots(
        fallback: Option<Arc<CertifiedKey>>,
        fallback_info: Option<CertKeyInfo>,
        fallback_policy_blocked: Option<Option<&'static str>>,
        mut listeners: BTreeMap<String, SniSlot>,
    ) -> Self {
        let unnamed = listeners.remove("");
        let mut exact = Vec::new();
        let mut wildcard = Vec::new();
        for (hostname, slot) in listeners {
            match hostname.strip_prefix("*.") {
                Some(parent) => wildcard.push((parent.to_string(), slot)),
                None => exact.push((hostname, slot)),
            }
        }
        Self {
            exact: ServerNames::new(exact),
            wildcard: ServerNames::new(wildcard),
            unnamed,
            fallback,
            fallback_info,
            fallback_policy_blocked,
        }
    }

    /// Read-only lookup classifying the outcome for `server_name` without
    /// performing ASN.1 parsing on the handshake path.
    pub fn lookup_entry(&self, server_name: Option<&str>) -> SniLookupResult {
        match server_name
            .and_then(|name| self.named(name))
            .or(self.unnamed.as_ref())
        {
            Some(SniSlot::Certs(certs)) => certs
                .first()
                .and_then(|(info, _)| info.clone().map(SniLookupResult::Cert))
                .unwrap_or(SniLookupResult::None),
            Some(SniSlot::PolicyBlocked(alg)) => SniLookupResult::PolicyBlocked(*alg),
            Some(SniSlot::Malformed) => SniLookupResult::Malformed,
            None => {
                if let Some(alg) = self.fallback_policy_blocked {
                    SniLookupResult::PolicyBlocked(alg)
                } else if let Some(info) = &self.fallback_info {
                    SniLookupResult::Cert(info.clone())
                } else {
                    SniLookupResult::None
                }
            }
        }
    }

    fn select(&self, sni: Option<&str>) -> Option<Arc<CertifiedKey>> {
        match sni
            .and_then(|name| self.named(name))
            .or(self.unnamed.as_ref())
        {
            Some(SniSlot::Certs(certs)) => certs.first().map(|(_, ck)| Arc::clone(ck)),
            Some(SniSlot::PolicyBlocked(_) | SniSlot::Malformed) => None,
            None => self.fallback.clone(),
        }
    }

    /// The slot of the listener whose hostname matches `name`.
    fn named(&self, name: &str) -> Option<&SniSlot> {
        let name = name.strip_suffix('.').unwrap_or(name);
        self.exact.get(name).or_else(|| {
            // Labels are short: a plain loop beats the setup of `str::find`.
            let dot = name
                .bytes()
                .position(|b| b == b'.')
                .filter(|&dot| dot > 0)?;
            self.wildcard.get(&name[dot + 1..])
        })
    }
}

impl fmt::Debug for SniCertResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SniCertResolver")
    }
}

impl ResolvesServerCert for SniCertResolver {
    fn resolve(&self, client_hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.select(client_hello.server_name())
    }
}

/// A cert resolver that always returns the same certificate.
pub(crate) struct SingleCertResolver(pub(crate) Arc<CertifiedKey>);

impl fmt::Debug for SingleCertResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SingleCertResolver")
    }
}

impl ResolvesServerCert for SingleCertResolver {
    fn resolve(&self, _client_hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

/// A cert resolver that denies every handshake (`resolve() -> None`), causing
/// `rustls` to emit a fatal `access_denied` alert.
struct DenyAllCertResolver;

impl fmt::Debug for DenyAllCertResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DenyAllCertResolver")
    }
}

impl ResolvesServerCert for DenyAllCertResolver {
    fn resolve(&self, _client_hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        None
    }
}

fn first_blocked_alg_label(info: &CertKeyInfo, rs: &CompiledRuleSet) -> Option<&'static str> {
    if rs.blocks_key(&info.leaf).is_some() {
        return Some(algorithm_label(&info.leaf));
    }
    info.intermediates
        .iter()
        .find(|a| rs.blocks_key(a).is_some())
        .map(algorithm_label)
}

type ServerKeyClassifyResult =
    Result<(Option<CertKeyInfo>, Arc<CertifiedKey>), (Option<&'static str>, String)>;

/// Audit- and recorder-aware server certificate classification.
/// When `enforce` is `Some`, returns `Err((alg, msg))` if any certificate in
/// the chain cannot be classified or is blocked under `enforce`. When `enforce`
/// is `None`, skips SPKI denial so unclassifiable certs keep working while
/// still classifying `Option<CertKeyInfo>` for audit telemetry when active.
pub(crate) fn classify_and_wrap_server_key_with_audit(
    ck: CertifiedKey,
    enforce: Option<&CompiledRuleSet>,
    audit: Option<&Arc<CompiledRuleSet>>,
    recorder: Option<&Arc<TlsComplianceRecorder>>,
) -> ServerKeyClassifyResult {
    match enforce {
        Some(rs) => {
            let info = CertKeyInfo::from_chain_der(&ck.cert).map_err(|e| (None, e))?;
            if let Some(reason) = info.first_blocked_by(rs) {
                let alg = first_blocked_alg_label(&info, rs);
                return Err((alg, format!("blocked by TLS crypto policy: {reason}")));
            }
            let signing_key: Arc<dyn rustls::sign::SigningKey> = Arc::new(
                PolicySigningKey::new(Arc::clone(&ck.key), rs, None).with_audit(
                    TlsDirection::Frontend,
                    audit.cloned(),
                    recorder.cloned(),
                ),
            );
            Ok((
                Some(info),
                Arc::new(CertifiedKey::new(ck.cert, signing_key)),
            ))
        }
        None => match (audit, recorder) {
            (Some(audit_rs), Some(rec)) => {
                let info = CertKeyInfo::from_chain_der(&ck.cert).ok();
                let signing_key: Arc<dyn rustls::sign::SigningKey> =
                    Arc::new(PolicySigningKey::audit_only(
                        Arc::clone(&ck.key),
                        TlsDirection::Frontend,
                        Arc::clone(audit_rs),
                        Arc::clone(rec),
                        None,
                    ));
                Ok((info, Arc::new(CertifiedKey::new(ck.cert, signing_key))))
            }
            _ => Ok((None, Arc::new(ck))),
        },
    }
}

// ---------------------------------------------------------------------------
// Cert loading
// ---------------------------------------------------------------------------

/// The first private key (PKCS#1, PKCS#8 or SEC1) of a PEM document, with
/// "no key in the document" as `Ok(None)` rather than an error, so callers can
/// report it separately from a malformed document.
pub fn private_key_from_pem(pem: &[u8]) -> Result<Option<PrivateKeyDer<'static>>, pem::Error> {
    match PrivateKeyDer::from_pem_slice(pem) {
        Ok(key) => Ok(Some(key)),
        Err(pem::Error::NoItemsFound) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Load a server certificate chain and private key from PEM strings, with the
/// checks the controller applies to the same pair before it sends it.
pub fn load_certified_key_from_pem(cert_pem: &str, key_pem: &str) -> Result<CertifiedKey, String> {
    #[cfg(test)]
    PAIR_LOADS.with(|n| n.set(n.get() + 1));

    minkgw_types::load_server_pair(cert_pem, key_pem)
}

#[cfg(test)]
thread_local! {
    static PAIR_LOADS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Calls to [`load_certified_key_from_pem`] on this thread.
#[cfg(test)]
pub(crate) fn pair_loads() -> usize {
    PAIR_LOADS.with(std::cell::Cell::get)
}

/// Load a TLS certificate chain and private key from PEM files on disk.
///
/// Returns a `CertifiedKey` suitable for use with rustls, or a descriptive
/// error string on failure.
#[cfg(test)]
pub fn load_certified_key(cert_path: &str, key_path: &str) -> Result<CertifiedKey, String> {
    // Load certificate chain
    let cert_pem = std::fs::read(cert_path)
        .map_err(|e| format!("failed to open cert file '{}': {}", cert_path, e))?;
    let certs: Vec<_> = CertificateDer::pem_slice_iter(&cert_pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("failed to parse certs from '{}': {}", cert_path, e))?;
    if certs.is_empty() {
        return Err(format!("no certificates found in '{}'", cert_path));
    }
    if certs.len() == 1 {
        warn!(
            "cert file '{}' contains only a leaf certificate (no intermediates); \
             clients without the issuing CA in their trust store may reject connections",
            cert_path
        );
    }

    // Load private key
    let key_pem = std::fs::read(key_path)
        .map_err(|e| format!("failed to open key file '{}': {}", key_path, e))?;
    let key = private_key_from_pem(&key_pem)
        .map_err(|e| format!("failed to parse key from '{}': {}", key_path, e))?
        .ok_or_else(|| format!("no private key found in '{}'", key_path))?;

    // Convert to signing key
    let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key)
        .map_err(|e| format!("unsupported private key type in '{}': {}", key_path, e))?;

    Ok(CertifiedKey::new(certs, signing_key))
}

// ---------------------------------------------------------------------------
// TLS config builder
// ---------------------------------------------------------------------------

/// The crypto provider (aws-lc-rs) every dataplane rustls config is built
/// with. It is passed explicitly rather than read from the process default, so
/// the result does not depend on which provider happens to be installed.
pub fn crypto_provider() -> Arc<CryptoProvider> {
    static PROVIDER: LazyLock<Arc<CryptoProvider>> =
        LazyLock::new(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider()));
    Arc::clone(&PROVIDER)
}

/// `ServerConfig` builder for listeners: uses `enforce`'s provider and
/// protocol versions when active, or [`crypto_provider`] with TLS 1.2 and 1.3.
fn server_config_builder(
    enforce: Option<&CompiledRuleSet>,
    label: &str,
) -> Result<ConfigBuilder<ServerConfig, WantsVerifier>, String> {
    match enforce {
        Some(rs) => ServerConfig::builder_with_provider(Arc::clone(&rs.provider))
            .with_protocol_versions(rs.protocol_versions)
            .map_err(|e| format!("failed to configure TLS protocol versions for {label}: {e}")),
        None => ServerConfig::builder_with_provider(crypto_provider())
            .with_protocol_versions(&[&rustls::version::TLS12, &rustls::version::TLS13])
            .map_err(|e| format!("failed to enable TLS 1.2 and 1.3 for {label}: {e}")),
    }
}

/// Replace both TLS 1.2 session-ID storage and TLS 1.3 / RFC 5077 ticket keys
/// with fresh instances so no pre-flip session can resume across a policy or
/// certificate reload.
fn fresh_resumption_state(config: &mut ServerConfig) -> Result<(), String> {
    config.session_storage = rustls::server::ServerSessionMemoryCache::new(256);
    config.ticketer = rustls::crypto::aws_lc_rs::Ticketer::new()
        .map_err(|e| format!("failed to initialize TLS session ticketer: {e}"))?;
    Ok(())
}

/// Whether clients of a port may resume their TLS sessions.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Resumption {
    Allowed,
    /// For ports that refuse clients without a valid certificate. A resumed
    /// session keeps the certificate of the first handshake without checking it
    /// again, so it would also be accepted after it has expired.
    Refused,
}

/// Finish an HTTPS listener `ServerConfig`: certificates from `resolver`,
/// HTTP/2 and HTTP/1.1 offered over ALPN, and fresh resumption state or none.
fn finish_https_server_config(
    builder: ConfigBuilder<ServerConfig, WantsServerCert>,
    resolver: Arc<SniCertResolver>,
    resumption: Resumption,
) -> Result<ServerConfig, String> {
    let mut config = builder.with_cert_resolver(resolver);
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    match resumption {
        Resumption::Allowed => fresh_resumption_state(&mut config)?,
        // A new config has no ticketer.
        Resumption::Refused => {
            config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
            config.send_tls13_tickets = 0;
        }
    }
    Ok(config)
}

/// Build the `ServerConfig` of an HTTPS port that does not ask for client
/// certificates.
pub fn build_https_tls_config(resolver: Arc<SniCertResolver>) -> Result<ServerConfig, String> {
    build_https_tls_config_with_policy(resolver, None)
}

/// Build the `ServerConfig` of an HTTPS port that does not ask for client
/// certificates, applying `enforce` when present.
pub fn build_https_tls_config_with_policy(
    resolver: Arc<SniCertResolver>,
    enforce: Option<&CompiledRuleSet>,
) -> Result<ServerConfig, String> {
    let builder = server_config_builder(enforce, "the HTTPS listeners")?.with_no_client_auth();
    finish_https_server_config(builder, resolver, Resumption::Allowed)
}

/// Build a prebuilt `ServerConfig` for a `TLSRoute` `Terminate` listener (no
/// ALPN, fresh resumption state, optional frontend `enforce` policy).
pub fn build_tls_terminate_server_config(
    cert: Arc<CertifiedKey>,
    enforce: Option<&CompiledRuleSet>,
) -> Result<Arc<ServerConfig>, String> {
    build_tls_terminate_server_config_with_audit(cert, enforce, None, None)
}

/// Build a prebuilt `ServerConfig` for a `TLSRoute` `Terminate` listener with
/// optional frontend `enforce`, `audit`, and compliance `recorder`.
///
/// Expects an unwrapped `cert` (callers should run `CertKeyInfo::from_chain_der`
/// and check `first_blocked_by` before calling when `enforce` is `Some`).
pub fn build_tls_terminate_server_config_with_audit(
    cert: Arc<CertifiedKey>,
    enforce: Option<&CompiledRuleSet>,
    audit: Option<&Arc<CompiledRuleSet>>,
    recorder: Option<&Arc<TlsComplianceRecorder>>,
) -> Result<Arc<ServerConfig>, String> {
    let cert = match enforce {
        Some(rs) => {
            let signing_key: Arc<dyn rustls::sign::SigningKey> = Arc::new(
                PolicySigningKey::new(Arc::clone(&cert.key), rs, None).with_audit(
                    TlsDirection::Frontend,
                    audit.cloned(),
                    recorder.cloned(),
                ),
            );
            Arc::new(CertifiedKey::new(cert.cert.clone(), signing_key))
        }
        None => match (audit, recorder) {
            (Some(audit_rs), Some(rec)) => {
                let signing_key: Arc<dyn rustls::sign::SigningKey> =
                    Arc::new(PolicySigningKey::audit_only(
                        Arc::clone(&cert.key),
                        TlsDirection::Frontend,
                        Arc::clone(audit_rs),
                        Arc::clone(rec),
                        None,
                    ));
                Arc::new(CertifiedKey::new(cert.cert.clone(), signing_key))
            }
            _ => cert,
        },
    };
    let mut config = server_config_builder(enforce, "TLSRoute Terminate listener")?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(SingleCertResolver(cert)));
    config.alpn_protocols = Vec::new();
    fresh_resumption_state(&mut config)?;
    Ok(Arc::new(config))
}

/// Build a deny-all `ServerConfig` (`resolve() -> None`, emitting TLS fatal
/// `access_denied`) for a `TLSRoute` `Terminate` listener whose certificate is
/// blocked by `enforce` policy.
pub fn build_deny_all_server_config(
    enforce: Option<&CompiledRuleSet>,
) -> Result<Arc<ServerConfig>, String> {
    let mut config = server_config_builder(enforce, "blocked TLSRoute Terminate listener")?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(DenyAllCertResolver));
    config.alpn_protocols = Vec::new();
    fresh_resumption_state(&mut config)?;
    Ok(Arc::new(config))
}

// ---------------------------------------------------------------------------
// Frontend client certificate validation (Gateway spec.tls.frontend)
// ---------------------------------------------------------------------------

/// `ClientCertVerifier` for `AllowInsecureFallback`: the client is asked for a
/// certificate (so mTLS-capable clients present one) but the handshake
/// continues without one, or with one that does not chain to the configured
/// CAs. Invalid certificates are logged and treated as absent: the request
/// path gets a certificate only if [`PortHandshake::client_cert_validates`].
pub(crate) struct InsecureFallbackVerifier {
    pub(crate) inner: Arc<dyn rustls::server::danger::ClientCertVerifier>,
}

impl fmt::Debug for InsecureFallbackVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InsecureFallbackVerifier")
    }
}

impl rustls::server::danger::ClientCertVerifier for InsecureFallbackVerifier {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        false
    }

    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &rustls_pki_types::CertificateDer<'_>,
        intermediates: &[rustls_pki_types::CertificateDer<'_>],
        now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        match self
            .inner
            .verify_client_cert(end_entity, intermediates, now)
        {
            Ok(v) => Ok(v),
            Err(e) => {
                log::debug!(
                    "client certificate did not validate; accepting (AllowInsecureFallback): {e}"
                );
                Ok(rustls::server::danger::ClientCertVerified::assertion())
            }
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Fail-closed verifier used when a port's policy has no CA or its CA bundle
/// cannot be turned into a trust store: every client certificate (and its absence) is rejected, so a
/// broken CA never degrades into "no client authentication".
#[derive(Debug)]
struct RejectAllClientCerts {
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl RejectAllClientCerts {
    fn verifier(
        provider: Arc<rustls::crypto::CryptoProvider>,
    ) -> Arc<dyn rustls::server::danger::ClientCertVerifier> {
        let verifier: Arc<dyn rustls::server::danger::ClientCertVerifier> =
            Arc::new(Self { provider });
        #[cfg(any(test, feature = "test-support"))]
        reject_all_observer::created(&verifier);
        verifier
    }
}

/// Shows tests which `ServerConfig`s were built with [`RejectAllClientCerts`]:
/// other strict verifiers refuse clients with the same errors (MIP-0004 §4.2).
#[cfg(any(test, feature = "test-support"))]
pub mod reject_all_observer {
    use std::cell::RefCell;
    use std::sync::Arc;

    use rustls::ServerConfig;
    use rustls::server::danger::ClientCertVerifier;

    thread_local! {
        /// The verifier that this thread created last, until a config uses it.
        static VERIFIER: RefCell<Option<Arc<dyn ClientCertVerifier>>> = const { RefCell::new(None) };
        static CONFIGS: RefCell<Vec<(u16, Arc<ServerConfig>)>> = const { RefCell::new(Vec::new()) };
    }

    pub(super) fn created(verifier: &Arc<dyn ClientCertVerifier>) {
        VERIFIER.set(Some(Arc::clone(verifier)));
    }

    /// If `inner` was the last created reject-all verifier and `outer` wraps it
    /// strictly (`AllowValidOnly`), follow the wrapper so `built` recognizes it.
    pub(super) fn wrapped(
        inner: &Arc<dyn ClientCertVerifier>,
        outer: &Arc<dyn ClientCertVerifier>,
    ) {
        VERIFIER.with_borrow_mut(|slot| {
            if slot.as_ref().is_some_and(|last| Arc::ptr_eq(last, inner)) {
                *slot = Some(Arc::clone(outer));
            }
        });
    }

    /// `config` for `port` was built with `verifier`.
    pub(super) fn built(
        port: u16,
        verifier: &Arc<dyn ClientCertVerifier>,
        config: &Arc<ServerConfig>,
    ) {
        let last = VERIFIER.take();
        let rejects_all = last.is_some_and(|last| Arc::ptr_eq(&last, verifier));
        if rejects_all {
            CONFIGS.with_borrow_mut(|configs| configs.push((port, Arc::clone(config))));
        }
    }

    /// The configs that this thread has built for `port` with the verifier since
    /// the last call. Forgets those of every port.
    pub fn take_configs(port: u16) -> Vec<Arc<ServerConfig>> {
        let configs = CONFIGS.take().into_iter();
        let of_port = configs.filter(|(built_for, _)| *built_for == port);
        of_port.map(|(_, config)| config).collect()
    }
}

impl rustls::server::danger::ClientCertVerifier for RejectAllClientCerts {
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        _end_entity: &rustls_pki_types::CertificateDer<'_>,
        _intermediates: &[rustls_pki_types::CertificateDer<'_>],
        _now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::server::danger::ClientCertVerified, rustls::Error> {
        Err(rustls::Error::InvalidCertificate(
            rustls::CertificateError::UnknownIssuer,
        ))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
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
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Build the rustls client certificate verifier for one port's policy.
///
/// The CA bundles are parsed into a `RootCertStore`; certificates that fail to
/// parse are skipped. With no usable trust anchor at all, which is also what
/// the controller sends while every configured CA is missing, no client
/// certificate validates: `AllowValidOnly` then rejects every handshake, while
/// `AllowInsecureFallback` wraps the strict verifier so the handshake completes
/// either way.
pub fn build_client_cert_verifier(
    spec: &PortClientValidation,
) -> Arc<dyn rustls::server::danger::ClientCertVerifier> {
    build_client_cert_verifiers_with_policy_and_audit(spec, None, None, None).0
}

/// Build the rustls client certificate verifier for one port's policy,
/// optionally enforcing a frontend [`CompiledRuleSet`].
///
/// When `enforce` is active:
/// - Trust anchors blocked by `enforce` are excluded from the `RootCertStore`
///   used to construct `WebPkiClientVerifier`.
/// - When zero compliant anchors remain, `RejectAllClientCerts` receives the
///   policy-filtered `CryptoProvider` so disallowed algorithms are never
///   advertised.
/// - `PolicyClientCertVerifier` wraps **outside** `InsecureFallbackVerifier`
///   (and receives the unfiltered anchors under `AllowInsecureFallback` so
///   policy-only failures reject instead of downgrading to anonymous).
pub fn build_client_cert_verifier_with_policy(
    spec: &PortClientValidation,
    enforce: Option<&Arc<CompiledRuleSet>>,
) -> Arc<dyn rustls::server::danger::ClientCertVerifier> {
    build_client_cert_verifiers_with_policy_and_audit(spec, enforce, None, None).0
}

/// Audit- and recorder-aware variant of [`build_client_cert_verifier_with_policy`].
/// When `enforce` is `None` and both `audit` and `recorder` are `Some`, wraps
/// the verifier in [`PolicyClientCertVerifier::audit_only`], keeping
/// `supported_verify_schemes()` and `root_hint_subjects()` unfiltered.
pub fn build_client_cert_verifier_with_policy_and_audit(
    spec: &PortClientValidation,
    enforce: Option<&Arc<CompiledRuleSet>>,
    audit: Option<&Arc<CompiledRuleSet>>,
    recorder: Option<&Arc<TlsComplianceRecorder>>,
) -> Arc<dyn rustls::server::danger::ClientCertVerifier> {
    build_client_cert_verifiers_with_policy_and_audit(spec, enforce, audit, recorder).0
}

fn build_client_cert_verifiers_with_policy_and_audit(
    spec: &PortClientValidation,
    enforce: Option<&Arc<CompiledRuleSet>>,
    audit: Option<&Arc<CompiledRuleSet>>,
    recorder: Option<&Arc<TlsComplianceRecorder>>,
) -> (
    Arc<dyn rustls::server::danger::ClientCertVerifier>,
    Option<Arc<dyn rustls::server::danger::ClientCertVerifier>>,
) {
    let mut unfiltered_roots = rustls::RootCertStore::empty();
    for pem in &spec.ca_cert_pems {
        for cert in CertificateDer::pem_slice_iter(pem.as_bytes()) {
            match cert {
                Ok(der) => {
                    if let Err(e) = unfiltered_roots.add(der) {
                        error!(
                            "port {}: skipping CA certificate that is not a valid trust anchor: {e}",
                            spec.port
                        );
                    }
                }
                Err(e) => error!("port {}: skipping unparseable CA PEM: {e}", spec.port),
            }
        }
    }
    let (provider, effective_roots) = match enforce {
        Some(rs) => {
            let (compliant, excluded) = rs.filter_root_store(&unfiltered_roots);
            if excluded > 0 {
                warn!(
                    "port {}: excluded {excluded} client CA trust anchor(s) blocked by TLS crypto policy",
                    spec.port
                );
            }
            (Arc::clone(&rs.provider), compliant)
        }
        None => (crypto_provider(), unfiltered_roots.clone()),
    };
    let strict: Arc<dyn rustls::server::danger::ClientCertVerifier> = if effective_roots.is_empty()
    {
        if enforce.is_some() && !unfiltered_roots.is_empty() {
            error!(
                "port {}: all client CA certificates are blocked by TLS crypto policy; no client certificate will validate",
                spec.port
            );
        } else {
            error!(
                "port {}: client certificate validation has no usable CA certificate; no client certificate will validate",
                spec.port
            );
        }
        RejectAllClientCerts::verifier(Arc::clone(&provider))
    } else {
        match rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(effective_roots),
            Arc::clone(&provider),
        )
        .build()
        {
            Ok(v) => v,
            Err(e) => {
                error!(
                    "port {}: failed to build client certificate verifier ({e}); rejecting all client certificates",
                    spec.port
                );
                RejectAllClientCerts::verifier(Arc::clone(&provider))
            }
        }
    };
    let allow_insecure_fallback = matches!(spec.mode, ClientValidationMode::AllowInsecureFallback);
    let mode_verifier: Arc<dyn rustls::server::danger::ClientCertVerifier> =
        if allow_insecure_fallback {
            Arc::new(InsecureFallbackVerifier {
                inner: Arc::clone(&strict),
            })
        } else {
            Arc::clone(&strict)
        };
    match enforce {
        Some(rs) => {
            let outer: Arc<dyn rustls::server::danger::ClientCertVerifier> = Arc::new(
                PolicyClientCertVerifier::from_root_store(
                    mode_verifier,
                    &unfiltered_roots,
                    Arc::clone(rs),
                    allow_insecure_fallback,
                )
                .with_audit(audit.cloned(), recorder.cloned()),
            );
            #[cfg(any(test, feature = "test-support"))]
            if !allow_insecure_fallback {
                reject_all_observer::wrapped(&strict, &outer);
            }
            let fallback_strict: Option<Arc<dyn rustls::server::danger::ClientCertVerifier>> =
                allow_insecure_fallback.then(|| {
                    Arc::new(PolicyClientCertVerifier::from_root_store(
                        Arc::clone(&strict),
                        &unfiltered_roots,
                        Arc::clone(rs),
                        false,
                    )) as Arc<dyn rustls::server::danger::ClientCertVerifier>
                });
            (outer, fallback_strict)
        }
        None => match (audit, recorder) {
            (Some(audit_rs), Some(rec)) => {
                let outer: Arc<dyn rustls::server::danger::ClientCertVerifier> =
                    Arc::new(PolicyClientCertVerifier::audit_only(
                        mode_verifier,
                        &unfiltered_roots,
                        Arc::clone(audit_rs),
                        Arc::clone(rec),
                        allow_insecure_fallback,
                    ));
                #[cfg(any(test, feature = "test-support"))]
                if !allow_insecure_fallback {
                    reject_all_observer::wrapped(&strict, &outer);
                }
                (outer, allow_insecure_fallback.then_some(strict))
            }
            _ => (mode_verifier, allow_insecure_fallback.then_some(strict)),
        },
    }
}

/// What the handshakes on one HTTPS port use: its `ServerConfig`, and the
/// means to tell whether a client certificate that a handshake let through
/// is one that validates.
#[derive(Clone)]
pub struct PortHandshake {
    pub config: Arc<ServerConfig>,
    /// The policy's verifier under `AllowInsecureFallback`, whose handshake
    /// also completes with a certificate that this verifier refuses.
    fallback_strict: Option<Arc<dyn rustls::server::danger::ClientCertVerifier>>,
}

impl PortHandshake {
    /// Whether `chain`, which a handshake with this config accepted from the
    /// client, validates against the port's client CAs. Only then does it
    /// say who the client is.
    pub fn client_cert_validates(&self, chain: &[CertificateDer<'_>]) -> bool {
        let Some(strict) = &self.fallback_strict else {
            return true;
        };
        chain.split_first().is_some_and(|(leaf, intermediates)| {
            strict
                .verify_client_cert(leaf, intermediates, rustls_pki_types::UnixTime::now())
                .is_ok()
        })
    }
}

/// Build the `ServerConfig` of an HTTPS port that requests client certificates
/// and validates them with `verifier`.
pub fn build_client_auth_tls_config(
    resolver: Arc<SniCertResolver>,
    verifier: Arc<dyn rustls::server::danger::ClientCertVerifier>,
) -> Result<ServerConfig, String> {
    build_client_auth_tls_config_with_policy(resolver, verifier, None, Resumption::Refused)
}

/// Build the `ServerConfig` of an HTTPS port that requests client certificates
/// and validates them with `verifier`, applying `enforce` when present.
pub fn build_client_auth_tls_config_with_policy(
    resolver: Arc<SniCertResolver>,
    verifier: Arc<dyn rustls::server::danger::ClientCertVerifier>,
    enforce: Option<&CompiledRuleSet>,
    resumption: Resumption,
) -> Result<ServerConfig, String> {
    let builder =
        server_config_builder(enforce, "the HTTPS listeners")?.with_client_cert_verifier(verifier);
    finish_https_server_config(builder, resolver, resumption)
}

/// Snapshot entry for one active HTTPS port, bundling its `PortHandshake`,
/// compiled frontend rule sets, active enforce epoch, and read-only `SniCertResolver`.
#[derive(Clone)]
pub struct PortTlsEntry {
    pub handshake: PortHandshake,
    pub enforce: Option<Arc<CompiledRuleSet>>,
    pub audit: Option<Arc<CompiledRuleSet>>,
    pub enforce_epoch: Option<Arc<crate::tls_compliance::StalePolicyEpoch>>,
    pub resolver: Arc<SniCertResolver>,
}

/// Build the [`PortTlsEntry`] of one HTTPS port: its certificates, client
/// validation policy, and optional frontend `enforce`/`audit` policy together.
/// A hostname whose certificate is blocked, violates `enforce`, or does not
/// load gets an explicit tombstone (`PolicyBlocked` or `Malformed`); a port left
/// without any certificate presents `bootstrap` unless `enforce` blocks
/// `bootstrap`'s key algorithm (in which case unmatched SNIs are denied). Every
/// config starts with fresh `session_storage` and `ticketer`, or without any, so
/// no session outlives the policy it was established under. Also returns the earliest
/// expiry among the certificates that loaded.
fn build_port_config(
    port: u16,
    tls: &PortTls,
    bootstrap: &Arc<CertifiedKey>,
    bootstrap_info: Option<&CertKeyInfo>,
    recorder: Option<&Arc<TlsComplianceRecorder>>,
    enforce_epoch: Option<&Arc<crate::tls_compliance::StalePolicyEpoch>>,
) -> Result<(PortTlsEntry, Option<f64>), String> {
    let enforce = tls
        .tls_policy
        .as_deref()
        .and_then(|p| p.enforce_frontend.as_ref());
    let audit = tls
        .tls_policy
        .as_deref()
        .and_then(|p| p.audit_frontend.as_ref());
    let listeners: BTreeMap<String, SniSlot> = tls
        .certs
        .iter()
        .filter_map(|(hostname, cert)| {
            let slot = match cert {
                ServerCert::Missing => return None,
                ServerCert::Blocked => {
                    warn!(
                        "HTTPS port {port}: denying hostname '{hostname}': its certificate is blocked"
                    );
                    if enforce.is_some() {
                        SniSlot::PolicyBlocked(None)
                    } else {
                        SniSlot::Malformed
                    }
                }
                ServerCert::Pair(cert) => {
                    match load_certified_key_from_pem(&cert.cert_pem, &cert.key_pem) {
                        Ok(ck) => match classify_and_wrap_server_key_with_audit(
                            ck,
                            enforce.map(Arc::as_ref),
                            audit,
                            recorder,
                        ) {
                            Ok(pair) => SniSlot::Certs(vec![pair]),
                            Err((alg, e)) => {
                                warn!("HTTPS port {port}: denying hostname '{hostname}': {e}");
                                if enforce.is_some() {
                                    SniSlot::PolicyBlocked(alg)
                                } else {
                                    SniSlot::Malformed
                                }
                            }
                        },
                        Err(e) => {
                            error!(
                                "HTTPS port {port}: denying hostname '{hostname}': its certificate cannot be served: {e}"
                            );
                            SniSlot::Malformed
                        }
                    }
                }
            };
            Some((hostname.clone(), slot))
        })
        .collect();
    let expiry = earliest_expiry(listeners.values().flat_map(|slot| {
        match slot {
            SniSlot::Certs(certs) => certs
                .iter()
                .map(|(_, ck)| Arc::as_ref(ck))
                .collect::<Vec<_>>(),
            SniSlot::PolicyBlocked(_) | SniSlot::Malformed => Vec::new(),
        }
    }));
    let selected_fallback = tls
        .fallback
        .as_ref()
        .and_then(|hostname| match listeners.get(hostname)? {
            SniSlot::Certs(certs) => certs.first(),
            SniSlot::PolicyBlocked(_) | SniSlot::Malformed => None,
        })
        .or_else(|| {
            listeners.values().find_map(|slot| match slot {
                SniSlot::Certs(certs) => certs.first(),
                SniSlot::PolicyBlocked(_) | SniSlot::Malformed => None,
            })
        })
        .map(|(info, ck)| (info.clone(), Arc::clone(ck)));

    let (fallback, fallback_info, fallback_policy_blocked) = match selected_fallback {
        Some((info, ck)) => (Some(ck), info, None),
        None => match enforce {
            Some(rs) => match bootstrap_info {
                Some(info) => match info.first_blocked_by(rs) {
                    Some(reason) => {
                        let alg = first_blocked_alg_label(info, rs);
                        warn!(
                            "HTTPS port {port}: no certificate and bootstrap certificate is blocked by TLS crypto policy ({reason}); denying unmatched SNIs"
                        );
                        (None, None, Some(alg))
                    }
                    None => {
                        warn!(
                            "HTTPS port {port}: no certificate, using the self-signed bootstrap certificate"
                        );
                        let signing_key: Arc<dyn rustls::sign::SigningKey> = Arc::new(
                            PolicySigningKey::new(Arc::clone(&bootstrap.key), rs, None).with_audit(
                                TlsDirection::Frontend,
                                audit.cloned(),
                                recorder.cloned(),
                            ),
                        );
                        (
                            Some(Arc::new(CertifiedKey::new(
                                bootstrap.cert.clone(),
                                signing_key,
                            ))),
                            Some(info.clone()),
                            None,
                        )
                    }
                },
                None => {
                    warn!(
                        "HTTPS port {port}: no certificate and bootstrap certificate could not be classified under TLS crypto policy; denying unmatched SNIs"
                    );
                    (None, None, Some(None))
                }
            },
            None => {
                warn!(
                    "HTTPS port {port}: no certificate, using the self-signed bootstrap certificate"
                );
                let ck = match (audit, recorder) {
                    (Some(audit_rs), Some(rec)) => {
                        let signing_key: Arc<dyn rustls::sign::SigningKey> =
                            Arc::new(PolicySigningKey::audit_only(
                                Arc::clone(&bootstrap.key),
                                TlsDirection::Frontend,
                                Arc::clone(audit_rs),
                                Arc::clone(rec),
                                None,
                            ));
                        Arc::new(CertifiedKey::new(bootstrap.cert.clone(), signing_key))
                    }
                    _ => Arc::clone(bootstrap),
                };
                (Some(ck), bootstrap_info.cloned(), None)
            }
        },
    };
    let resolver = Arc::new(SniCertResolver::new_with_slots(
        fallback,
        fallback_info,
        fallback_policy_blocked,
        listeners,
    ));
    let handshake = match &tls.client_validation {
        Some(spec) => {
            let (verifier, fallback_strict) =
                build_client_cert_verifiers_with_policy_and_audit(spec, enforce, audit, recorder);
            #[cfg(any(test, feature = "test-support"))]
            let observed = Arc::clone(&verifier);
            // Under `AllowInsecureFallback` the certificate decides nothing in
            // the handshake, and `client_cert_validates` checks it every time.
            let resumption = match fallback_strict {
                Some(_) => Resumption::Allowed,
                None => Resumption::Refused,
            };
            let config = Arc::new(build_client_auth_tls_config_with_policy(
                Arc::clone(&resolver),
                verifier,
                enforce.map(Arc::as_ref),
                resumption,
            )?);
            #[cfg(any(test, feature = "test-support"))]
            reject_all_observer::built(port, &observed, &config);
            PortHandshake {
                config,
                fallback_strict,
            }
        }
        None => PortHandshake {
            config: Arc::new(build_https_tls_config_with_policy(
                Arc::clone(&resolver),
                enforce.map(Arc::as_ref),
            )?),
            fallback_strict: None,
        },
    };
    let entry = PortTlsEntry {
        handshake,
        enforce: enforce.cloned(),
        audit: audit.cloned(),
        enforce_epoch: enforce_epoch.cloned(),
        resolver,
    };
    Ok((entry, expiry))
}

/// The frontend TLS table: one `ServerConfig` for every active HTTPS port, and
/// no entry for any other port.
///
/// The listener manager hands every HTTPS port's sockets to one HTTPS service.
/// The network stack looks up the port the connection arrived on when it
/// processes the ClientHello, and must refuse the connection when the port has
/// no entry: its listener is gone, along with the policy that protected it.
pub struct PortServerConfigs {
    /// Presented by ports that have no certificate of their own.
    bootstrap: Arc<CertifiedKey>,
    /// Pre-classified SPKI info for `bootstrap` so frontend `enforce` can deny
    /// presenting it when blocked.
    bootstrap_info: Option<CertKeyInfo>,
    /// Optional compliance recorder wired into built verifiers/signing keys.
    recorder: Option<Arc<TlsComplianceRecorder>>,
    table: ArcSwap<PortTable>,
    /// Makes [`Self::install`] fail, which no input can.
    #[cfg(test)]
    pub(crate) fail_install: std::sync::atomic::AtomicBool,
}

/// Configs and the inputs they were built from, published together.
#[derive(Default)]
struct PortTable {
    inputs: BTreeMap<u16, PortTls>,
    entries: hashbrown::HashMap<u16, PortTlsEntry>,
    enforce_epoch: Option<Arc<crate::tls_compliance::StalePolicyEpoch>>,
    /// Earliest expiry among the loaded certificates, bootstrap excluded.
    cert_expiry: Option<f64>,
}

impl PortServerConfigs {
    /// An empty table; `bootstrap` is what ports without a certificate present.
    pub fn new(bootstrap: CertifiedKey) -> Self {
        let bootstrap_info = CertKeyInfo::from_chain_der(&bootstrap.cert).ok();
        Self {
            bootstrap: Arc::new(bootstrap),
            bootstrap_info,
            recorder: None,
            table: ArcSwap::default(),
            #[cfg(test)]
            fail_install: Default::default(),
        }
    }

    /// An empty table with a freshly generated bootstrap certificate.
    pub fn with_bootstrap_cert() -> Result<Self, String> {
        let (cert_pem, key_pem) = generate_self_signed_cert()
            .map_err(|e| format!("failed to generate bootstrap cert: {e}"))?;
        load_certified_key_from_pem(&cert_pem, &key_pem)
            .map(Self::new)
            .map_err(|e| format!("failed to parse self-signed bootstrap cert: {e}"))
    }

    /// Attach a [`TlsComplianceRecorder`] to be wired into newly built frontend
    /// signing keys and client certificate verifiers.
    pub fn with_compliance_recorder(mut self, recorder: Arc<TlsComplianceRecorder>) -> Self {
        self.recorder = Some(recorder);
        self
    }

    /// Return the attached compliance recorder, if any.
    pub fn compliance_recorder(&self) -> Option<&Arc<TlsComplianceRecorder>> {
        self.recorder.as_ref()
    }

    /// Make the table serve exactly the ports in `inputs`. Unchanged inputs
    /// keep the installed configs and their session caches; otherwise every
    /// port is rebuilt and the table replaced in one store. On error the
    /// installed table stays.
    pub fn install(&self, inputs: BTreeMap<u16, PortTls>) -> Result<(), String> {
        let epoch = self
            .recorder
            .as_ref()
            .map(|r| r.current_epoch(TlsDirection::Frontend));
        self.install_with_epoch(inputs, epoch)
    }

    /// Like [`Self::install`], stamping every installed [`PortTlsEntry`] with
    /// the caller's prepared frontend `enforce_epoch` so mid-handshake policy
    /// rotations still attribute live connections to the epoch they selected.
    pub fn install_with_epoch(
        &self,
        inputs: BTreeMap<u16, PortTls>,
        enforce_epoch: Option<Arc<crate::tls_compliance::StalePolicyEpoch>>,
    ) -> Result<(), String> {
        let current = self.table.load();
        let same_epoch = match (&current.enforce_epoch, &enforce_epoch) {
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            (None, None) => true,
            _ => false,
        };
        if current.inputs == inputs && same_epoch {
            return Ok(());
        }
        #[cfg(test)]
        if self.fail_install.load(std::sync::atomic::Ordering::SeqCst) {
            return Err("injected failure".to_string());
        }
        let mut entries = hashbrown::HashMap::with_capacity(inputs.len());
        let mut cert_expiry: Option<f64> = None;
        for (port, tls) in &inputs {
            let (entry, expiry) = build_port_config(
                *port,
                tls,
                &self.bootstrap,
                self.bootstrap_info.as_ref(),
                self.recorder.as_ref(),
                enforce_epoch.as_ref(),
            )?;
            entries.insert(*port, entry);
            cert_expiry = cert_expiry.into_iter().chain(expiry).reduce(f64::min);
        }
        info!(
            "frontend TLS: serving {} HTTPS port(s), {} with client certificate validation",
            inputs.len(),
            inputs
                .values()
                .filter(|tls| tls.client_validation.is_some())
                .count()
        );
        self.table.store(Arc::new(PortTable {
            inputs,
            entries,
            enforce_epoch,
            cert_expiry,
        }));
        Ok(())
    }

    /// The entry (handshake, policies, resolver) for connections that arrived on
    /// `port`; `None` when it is not an active HTTPS port.
    pub fn entry_for_port(&self, port: u16) -> Option<PortTlsEntry> {
        self.table.load().entries.get(&port).cloned()
    }

    /// The config for connections that arrived on `port`; `None` when it is
    /// not an active HTTPS port.
    pub fn config_for_port(&self, port: u16) -> Option<Arc<ServerConfig>> {
        self.handshake_for_port(port).map(|h| h.config)
    }

    /// Like [`Self::config_for_port`], with what tells a valid client
    /// certificate from one that the handshake only let through.
    pub fn handshake_for_port(&self, port: u16) -> Option<PortHandshake> {
        self.table
            .load()
            .entries
            .get(&port)
            .map(|e| e.handshake.clone())
    }

    /// When the first of the installed listener certificates expires, in Unix
    /// epoch seconds; `None` without any.
    pub(crate) fn cert_expiry(&self) -> Option<f64> {
        self.table.load().cert_expiry
    }
}

// ---------------------------------------------------------------------------
// Self-signed bootstrap cert
// ---------------------------------------------------------------------------

/// Generate a self-signed P-384 TLS certificate: the placeholder an HTTPS port
/// presents while its listeners have no certificate.
///
/// Uses ECDSA P-384 (rather than P-256) so strict policies blocking P-256 can
/// still use the bootstrap placeholder on ports without a certificate yet.
/// Returns (cert_pem, key_pem) as strings.
pub fn generate_self_signed_cert() -> Result<(String, String), Box<dyn std::error::Error>> {
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384)?;
    let cert =
        rcgen::CertificateParams::new(vec!["localhost".to_string()])?.self_signed(&key_pair)?;
    let cert_pem = cert.pem();
    let key_pem = key_pair.serialize_pem();
    Ok((cert_pem, key_pem))
}

/// The earliest expiry among the leaf certificates of `keys`, in Unix epoch
/// seconds. Leaves that do not parse are left out.
pub(crate) fn earliest_expiry<'a>(keys: impl Iterator<Item = &'a CertifiedKey>) -> Option<f64> {
    keys.filter_map(|key| {
        let (_, leaf) = x509_parser::parse_x509_certificate(key.cert.first()?).ok()?;
        Some(leaf.validity().not_after.timestamp() as f64)
    })
    .reduce(f64::min)
}

// ---------------------------------------------------------------------------
// Backend TLS verification & client config (BackendTLSPolicy)
// ---------------------------------------------------------------------------

/// Standard WebPKI validation (chain + hostname) followed by a check that
/// the end-entity certificate carries at least one required SubjectAltName.
#[derive(Debug)]
pub struct SanCheckingVerifier {
    delegate: Arc<rustls::client::WebPkiServerVerifier>,
    required_sans: Arc<Vec<(String, String)>>, // (type, value)
}

impl SanCheckingVerifier {
    pub fn new(
        delegate: Arc<rustls::client::WebPkiServerVerifier>,
        required_sans: Arc<Vec<(String, String)>>,
    ) -> Self {
        Self {
            delegate,
            required_sans,
        }
    }
}

impl rustls::client::danger::ServerCertVerifier for SanCheckingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls_pki_types::CertificateDer<'_>,
        intermediates: &[rustls_pki_types::CertificateDer<'_>],
        server_name: &rustls_pki_types::ServerName<'_>,
        ocsp: &[u8],
        now: rustls_pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        self.delegate
            .verify_server_cert(end_entity, intermediates, server_name, ocsp, now)?;
        if san_matches(end_entity.as_ref(), &self.required_sans) {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(format!(
                "backend certificate does not match required SubjectAltNames: {:?}",
                self.required_sans
            )))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.delegate.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls_pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.delegate.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.delegate.supported_verify_schemes()
    }
}

/// Returns true when at least one required `(type, value)` SAN appears in the
/// X.509 certificate (`"Hostname"` -> DNSName, `"URI"` -> URI).
pub fn san_matches(cert_der: &[u8], required: &[(String, String)]) -> bool {
    let Ok((_, parsed)) = x509_parser::parse_x509_certificate(cert_der) else {
        return false;
    };
    let cert_sans: Vec<(&str, String)> = parsed
        .subject_alternative_name()
        .ok()
        .flatten()
        .map(|ext| {
            ext.value
                .general_names
                .iter()
                .filter_map(|gn| match gn {
                    x509_parser::prelude::GeneralName::DNSName(dns) => {
                        Some(("Hostname", dns.to_string()))
                    }
                    x509_parser::prelude::GeneralName::URI(uri) => Some(("URI", uri.to_string())),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();
    required
        .iter()
        .any(|(t, v)| cert_sans.iter().any(|(ct, cv)| ct == t && cv == v))
}

/// A client cert resolver that always returns the same `CertifiedKey`.
struct StaticClientCertResolver(Arc<CertifiedKey>);

impl fmt::Debug for StaticClientCertResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StaticClientCertResolver")
    }
}

impl rustls::client::ResolvesClientCert for StaticClientCertResolver {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[rustls::SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }

    fn has_certs(&self) -> bool {
        true
    }
}

/// Prebuilt components for an outbound dial governed by both backend `enforce`
/// policy and a Gateway backend client identity, so each dial gets an isolated
/// `AtomicBool` `client_identity_withheld` flag without reparsing certs or roots.
#[derive(Clone)]
struct PerDialMtls {
    base_config: rustls::ClientConfig,
    cert_chain: Vec<CertificateDer<'static>>,
    base_signing_key: PolicySigningKey,
}

/// Cached backend TLS client configuration for a `(namespace, service, port)`
/// or upstream target key.
#[derive(Clone)]
pub struct CachedBackendTlsConfig {
    config: Arc<rustls::ClientConfig>,
    per_dial_mtls: Option<Arc<PerDialMtls>>,
}

impl fmt::Debug for CachedBackendTlsConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CachedBackendTlsConfig")
            .field("per_dial_mtls", &self.per_dial_mtls.is_some())
            .finish()
    }
}

impl CachedBackendTlsConfig {
    /// Return a `ClientConfig` ready for one outbound dial and, when backend
    /// `enforce` and a client identity are both active, a fresh per-dial
    /// `client_identity_withheld` flag to inspect immediately after the
    /// handshake before writing any application bytes.
    pub fn for_dial(&self) -> (Arc<rustls::ClientConfig>, Option<Arc<AtomicBool>>) {
        match &self.per_dial_mtls {
            None => (Arc::clone(&self.config), None),
            Some(mtls) => {
                let withheld = Arc::new(AtomicBool::new(false));
                let signing_key: Arc<dyn rustls::sign::SigningKey> = Arc::new(
                    mtls.base_signing_key
                        .with_client_identity_withheld(Arc::clone(&withheld)),
                );
                let ck = Arc::new(CertifiedKey::new(mtls.cert_chain.clone(), signing_key));
                let mut cfg = mtls.base_config.clone();
                cfg.client_auth_cert_resolver = Arc::new(StaticClientCertResolver(ck));
                (Arc::new(cfg), Some(withheld))
            }
        }
    }

    /// Return a copy pinned to `alpn_protocols` (e.g. `vec![b"h2".to_vec()]`).
    pub fn with_alpn(self, alpn_protocols: Vec<Vec<u8>>) -> Self {
        let mut cfg = Arc::unwrap_or_clone(self.config);
        cfg.alpn_protocols = alpn_protocols.clone();
        let per_dial_mtls = self.per_dial_mtls.map(|mtls| {
            let mut inner = Arc::unwrap_or_clone(mtls);
            inner.base_config.alpn_protocols = alpn_protocols;
            Arc::new(inner)
        });
        Self {
            config: Arc::new(cfg),
            per_dial_mtls,
        }
    }
}

/// Typed failure returned when constructing a backend TLS `ClientConfig`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendTlsConfigError {
    /// Configured CA bundle (or default root store) contained zero usable anchors.
    UnusableTrustAnchors(String),
    /// At least one usable trust anchor existed, and active `enforce` policy excluded all of them.
    AllTrustAnchorsBlockedByPolicy {
        blocked_alg: Option<minkgw_types::spki::CertKeyAlgorithm>,
        message: String,
    },
    /// The Gateway's backend mTLS client certificate was blocked by active `enforce` policy.
    ClientCertBlockedByPolicy {
        blocked_alg: Option<minkgw_types::spki::CertKeyAlgorithm>,
        message: String,
    },
    /// Any other configuration or key-loading failure.
    Other(String),
}

impl std::fmt::Display for BackendTlsConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnusableTrustAnchors(msg)
            | Self::AllTrustAnchorsBlockedByPolicy { message: msg, .. }
            | Self::ClientCertBlockedByPolicy { message: msg, .. }
            | Self::Other(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for BackendTlsConfigError {}

fn client_config_builder(
    provider: Arc<CryptoProvider>,
    enforce: Option<&Arc<CompiledRuleSet>>,
) -> Result<ConfigBuilder<rustls::ClientConfig, WantsVerifier>, BackendTlsConfigError> {
    match enforce {
        Some(rs) => rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(rs.protocol_versions)
            .map_err(|e| {
                BackendTlsConfigError::Other(format!(
                    "failed to configure TLS protocol versions: {e}"
                ))
            }),
        None => rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| {
                BackendTlsConfigError::Other(format!(
                    "failed to configure TLS protocol versions: {e}"
                ))
            }),
    }
}

fn finish_backend_client_config(
    with_verifier: ConfigBuilder<rustls::ClientConfig, rustls::client::WantsClientCert>,
    client_identity: Option<&crate::router::ClientIdentity>,
    enforce: Option<&Arc<CompiledRuleSet>>,
    audit: Option<&Arc<CompiledRuleSet>>,
    recorder: Option<&Arc<TlsComplianceRecorder>>,
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<CachedBackendTlsConfig, BackendTlsConfigError> {
    match (client_identity, enforce) {
        (Some(id), Some(rs)) => {
            let cert_chain: Vec<CertificateDer<'static>> = id
                .cert_chain_der
                .iter()
                .map(|d| CertificateDer::from(d.clone()))
                .collect();
            let key_info = CertKeyInfo::from_chain_der(&cert_chain).map_err(|e| {
                BackendTlsConfigError::Other(format!(
                    "Gateway backend client certificate could not be classified: {e}"
                ))
            })?;
            if let Some(reason) = key_info.first_blocked_by(rs) {
                return Err(BackendTlsConfigError::ClientCertBlockedByPolicy {
                    blocked_alg: key_info.first_blocked_alg(rs),
                    message: format!(
                        "Gateway backend client certificate blocked by TLS crypto policy: {reason}"
                    ),
                });
            }
            let private_key = PrivateKeyDer::try_from(id.key_der.clone()).map_err(|e| {
                BackendTlsConfigError::Other(format!(
                    "invalid Gateway backend client private key: {e}"
                ))
            })?;
            let raw_signing_key = rs
                .provider
                .key_provider
                .load_private_key(private_key)
                .map_err(|e| {
                    BackendTlsConfigError::Other(format!(
                        "unsupported Gateway backend client private key: {e}"
                    ))
                })?;
            let base_signing_key = PolicySigningKey::new(raw_signing_key, rs, None).with_audit(
                TlsDirection::Backend,
                audit.cloned(),
                recorder.cloned(),
            );
            let default_ck = Arc::new(CertifiedKey::new(
                cert_chain.clone(),
                Arc::new(
                    base_signing_key
                        .with_client_identity_withheld(Arc::new(AtomicBool::new(false))),
                ),
            ));
            let mut base_config = with_verifier
                .with_client_cert_resolver(Arc::new(StaticClientCertResolver(default_ck)));
            // Disable all session resumption (TLS 1.2 and TLS 1.3) when both
            // backend `enforce` and a client identity are active so a withheld
            // handshake against an optional-client-auth backend never seeds a
            // resumable anonymous ticket for the next dial.
            base_config.resumption = rustls::client::Resumption::disabled();
            base_config.alpn_protocols = alpn_protocols;
            let placeholder = Arc::new(base_config.clone());
            Ok(CachedBackendTlsConfig {
                config: placeholder,
                per_dial_mtls: Some(Arc::new(PerDialMtls {
                    base_config,
                    cert_chain,
                    base_signing_key,
                })),
            })
        }
        (Some(id), None) => {
            let cert_chain: Vec<CertificateDer<'static>> = id
                .cert_chain_der
                .iter()
                .map(|d| CertificateDer::from(d.clone()))
                .collect();
            let private_key = PrivateKeyDer::try_from(id.key_der.clone()).map_err(|e| {
                BackendTlsConfigError::Other(format!(
                    "invalid Gateway backend client private key: {e}"
                ))
            })?;
            let mut cfg = match (audit, recorder) {
                (Some(audit_rs), Some(rec)) => {
                    let raw_signing_key = crypto_provider()
                        .key_provider
                        .load_private_key(private_key)
                        .map_err(|e| {
                            BackendTlsConfigError::Other(format!(
                                "unsupported Gateway backend client private key: {e}"
                            ))
                        })?;
                    let signing_key: Arc<dyn rustls::sign::SigningKey> =
                        Arc::new(PolicySigningKey::audit_only(
                            raw_signing_key,
                            TlsDirection::Backend,
                            Arc::clone(audit_rs),
                            Arc::clone(rec),
                            None,
                        ));
                    let ck = Arc::new(CertifiedKey::new(cert_chain, signing_key));
                    with_verifier.with_client_cert_resolver(Arc::new(StaticClientCertResolver(ck)))
                }
                _ => with_verifier
                    .with_client_auth_cert(cert_chain, private_key)
                    .map_err(|e| {
                        BackendTlsConfigError::Other(format!(
                            "failed to attach Gateway backend client certificate: {e}"
                        ))
                    })?,
            };
            cfg.alpn_protocols = alpn_protocols;
            Ok(CachedBackendTlsConfig {
                config: Arc::new(cfg),
                per_dial_mtls: None,
            })
        }
        (None, Some(_)) => {
            let mut cfg = with_verifier.with_no_client_auth();
            cfg.resumption = rustls::client::Resumption::default()
                .tls12_resumption(rustls::client::Tls12Resumption::Disabled);
            cfg.alpn_protocols = alpn_protocols;
            Ok(CachedBackendTlsConfig {
                config: Arc::new(cfg),
                per_dial_mtls: None,
            })
        }
        (None, None) => {
            let mut cfg = with_verifier.with_no_client_auth();
            cfg.alpn_protocols = alpn_protocols;
            Ok(CachedBackendTlsConfig {
                config: Arc::new(cfg),
                per_dial_mtls: None,
            })
        }
    }
}

/// Build a `rustls::ClientConfig` for originating TLS to a backend governed by
/// a valid `BackendTLSPolicy` (`info`) and optional Gateway backend mTLS
/// `client_identity`. Fails closed (returns `Err`) if no usable CA certificate
/// is present or if verifier/client-auth construction fails.
pub fn build_backend_tls_client_config(
    info: &crate::router::BackendTlsInfo,
    client_identity: Option<&crate::router::ClientIdentity>,
) -> Result<Arc<rustls::ClientConfig>, String> {
    build_backend_tls_client_config_for_policy(info, client_identity, None)
        .map(|c| c.config)
        .map_err(|e| e.to_string())
}

/// Build a [`CachedBackendTlsConfig`] for originating TLS to a backend governed
/// by a valid `BackendTLSPolicy` (`info`), optional Gateway backend mTLS
/// `client_identity`, and optional backend `enforce` [`CompiledRuleSet`].
/// Under an active `enforce` rule set:
/// - Blocked trust anchors are excluded from `RootCertStore` (failing closed if
///   zero compliant anchors remain).
/// - `PolicyServerCertVerifier::verified` wraps `WebPkiServerVerifier` or
///   `SanCheckingVerifier`.
/// - `client_identity` is pre-classified via `CertKeyInfo::from_chain_der` and
///   wrapped in [`PolicySigningKey`], using a fresh per-dial `AtomicBool` in
///   [`CachedBackendTlsConfig::for_dial`].
/// - TLS 1.2 session resumption is disabled, and when a client identity is
///   configured TLS 1.3 resumption is also disabled so subsequent dials re-run
///   client-identity policy checks (without one, TLS 1.3 tickets stay within
///   the config built for the same policy).
pub fn build_backend_tls_client_config_for_policy(
    info: &crate::router::BackendTlsInfo,
    client_identity: Option<&crate::router::ClientIdentity>,
    enforce: Option<&Arc<CompiledRuleSet>>,
) -> Result<CachedBackendTlsConfig, BackendTlsConfigError> {
    build_backend_tls_client_config_for_policy_with_audit(
        info,
        client_identity,
        enforce,
        None,
        None,
    )
}

/// Audit- and recorder-aware variant of [`build_backend_tls_client_config_for_policy`].
pub fn build_backend_tls_client_config_for_policy_with_audit(
    info: &crate::router::BackendTlsInfo,
    client_identity: Option<&crate::router::ClientIdentity>,
    enforce: Option<&Arc<CompiledRuleSet>>,
    audit: Option<&Arc<CompiledRuleSet>>,
    recorder: Option<&Arc<TlsComplianceRecorder>>,
) -> Result<CachedBackendTlsConfig, BackendTlsConfigError> {
    let mut unfiltered_roots = rustls::RootCertStore::empty();
    for der in info.ca_certs_der.iter() {
        let cert = CertificateDer::from(der.clone());
        if let Err(e) = unfiltered_roots.add(cert) {
            error!(
                "BackendTLSPolicy ({}): skipping invalid CA trust anchor: {e}",
                info.hostname
            );
        }
    }
    if unfiltered_roots.is_empty() {
        return Err(BackendTlsConfigError::UnusableTrustAnchors(format!(
            "BackendTLSPolicy ({}) has no usable CA trust anchors",
            info.hostname
        )));
    }

    let (provider, effective_roots) = match enforce {
        Some(rs) => {
            let (compliant, excluded, blocked_alg) =
                rs.filter_root_store_with_blocked_alg(&unfiltered_roots);
            if excluded > 0 {
                warn!(
                    "BackendTLSPolicy ({}): excluded {excluded} CA trust anchor(s) blocked by TLS crypto policy",
                    info.hostname
                );
            }
            if compliant.is_empty() {
                return Err(BackendTlsConfigError::AllTrustAnchorsBlockedByPolicy {
                    blocked_alg,
                    message: format!(
                        "BackendTLSPolicy ({}) has no CA trust anchors permitted by TLS crypto policy",
                        info.hostname
                    ),
                });
            }
            (Arc::clone(&rs.provider), compliant)
        }
        None => (crypto_provider(), unfiltered_roots.clone()),
    };

    let base = client_config_builder(Arc::clone(&provider), enforce)?;

    let with_verifier = match enforce {
        None if info.subject_alt_names.is_empty() => match (audit, recorder) {
            (Some(audit_rs), Some(rec)) => {
                let delegate = rustls::client::WebPkiServerVerifier::builder_with_provider(
                    Arc::new(effective_roots),
                    provider,
                )
                .build()
                .map_err(|e| {
                    BackendTlsConfigError::Other(format!(
                        "failed to build WebPKI server verifier: {e}"
                    ))
                })?;
                let verifier = Arc::new(PolicyServerCertVerifier::audit_only_verified(
                    delegate,
                    &unfiltered_roots,
                    Arc::clone(audit_rs),
                    Arc::clone(rec),
                ));
                base.dangerous().with_custom_certificate_verifier(verifier)
            }
            _ => base.with_root_certificates(Arc::new(effective_roots)),
        },
        None => {
            let delegate = rustls::client::WebPkiServerVerifier::builder_with_provider(
                Arc::new(effective_roots),
                provider,
            )
            .build()
            .map_err(|e| {
                BackendTlsConfigError::Other(format!("failed to build WebPKI server verifier: {e}"))
            })?;
            let inner: Arc<dyn rustls::client::danger::ServerCertVerifier> = Arc::new(
                SanCheckingVerifier::new(delegate, Arc::clone(&info.subject_alt_names)),
            );
            let verifier = match (audit, recorder) {
                (Some(audit_rs), Some(rec)) => {
                    Arc::new(PolicyServerCertVerifier::audit_only_verified(
                        inner,
                        &unfiltered_roots,
                        Arc::clone(audit_rs),
                        Arc::clone(rec),
                    )) as Arc<dyn rustls::client::danger::ServerCertVerifier>
                }
                _ => inner,
            };
            base.dangerous().with_custom_certificate_verifier(verifier)
        }
        Some(rs) => {
            let delegate = rustls::client::WebPkiServerVerifier::builder_with_provider(
                Arc::new(effective_roots),
                provider,
            )
            .build()
            .map_err(|e| {
                BackendTlsConfigError::Other(format!("failed to build WebPKI server verifier: {e}"))
            })?;
            let inner: Arc<dyn rustls::client::danger::ServerCertVerifier> =
                if info.subject_alt_names.is_empty() {
                    delegate
                } else {
                    Arc::new(SanCheckingVerifier::new(
                        delegate,
                        Arc::clone(&info.subject_alt_names),
                    ))
                };
            let verifier = Arc::new(
                PolicyServerCertVerifier::verified(inner, &unfiltered_roots, Arc::clone(rs))
                    .with_audit(audit.cloned(), recorder.cloned()),
            );
            base.dangerous().with_custom_certificate_verifier(verifier)
        }
    };

    finish_backend_client_config(
        with_verifier,
        client_identity,
        enforce,
        audit,
        recorder,
        Vec::new(),
    )
}

/// Build a [`CachedBackendTlsConfig`] for `upstream_tls` backends with
/// `verify_cert == false` (no `BackendTLSPolicy`).
/// Uses [`PolicyServerCertVerifier::with_no_chain_check`] when `enforce` is
/// active so key exchange, signature algorithms, presented server SPKIs, and
/// Gateway client identity policy are enforced without double signature
/// verification, or [`NoChainCheckVerifier`] directly when no policy is active.
pub fn build_unverified_backend_tls_client_config(
    client_identity: Option<&crate::router::ClientIdentity>,
    enforce: Option<&Arc<CompiledRuleSet>>,
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<CachedBackendTlsConfig, BackendTlsConfigError> {
    build_unverified_backend_tls_client_config_with_audit(
        client_identity,
        enforce,
        None,
        None,
        alpn_protocols,
    )
}

/// Audit- and recorder-aware variant of [`build_unverified_backend_tls_client_config`].
pub fn build_unverified_backend_tls_client_config_with_audit(
    client_identity: Option<&crate::router::ClientIdentity>,
    enforce: Option<&Arc<CompiledRuleSet>>,
    audit: Option<&Arc<CompiledRuleSet>>,
    recorder: Option<&Arc<TlsComplianceRecorder>>,
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<CachedBackendTlsConfig, BackendTlsConfigError> {
    let provider = enforce
        .map(|rs| Arc::clone(&rs.provider))
        .unwrap_or_else(crypto_provider);
    let base = client_config_builder(Arc::clone(&provider), enforce)?;
    let verifier: Arc<dyn rustls::client::danger::ServerCertVerifier> = match enforce {
        Some(rs) => Arc::new(
            PolicyServerCertVerifier::with_no_chain_check(Arc::clone(rs))
                .with_audit(audit.cloned(), recorder.cloned()),
        ),
        None => match (audit, recorder) {
            (Some(audit_rs), Some(rec)) => {
                let inner: Arc<dyn rustls::client::danger::ServerCertVerifier> =
                    Arc::new(NoChainCheckVerifier::new(provider));
                Arc::new(PolicyServerCertVerifier::audit_only_no_chain_check(
                    inner,
                    Arc::clone(audit_rs),
                    Arc::clone(rec),
                ))
            }
            _ => Arc::new(NoChainCheckVerifier::new(provider)),
        },
    };
    let with_verifier = base.dangerous().with_custom_certificate_verifier(verifier);
    finish_backend_client_config(
        with_verifier,
        client_identity,
        enforce,
        audit,
        recorder,
        alpn_protocols,
    )
}

/// Build a [`CachedBackendTlsConfig`] for `upstream_tls` backends with
/// `verify_cert == true` and no `BackendTLSPolicy`, using `roots` (typically
/// the native / bundled WebPKI root store).
pub fn build_verified_roots_backend_tls_client_config(
    roots: &rustls::RootCertStore,
    client_identity: Option<&crate::router::ClientIdentity>,
    enforce: Option<&Arc<CompiledRuleSet>>,
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<CachedBackendTlsConfig, BackendTlsConfigError> {
    build_verified_roots_backend_tls_client_config_with_audit(
        roots,
        client_identity,
        enforce,
        None,
        None,
        alpn_protocols,
    )
}

/// Audit- and recorder-aware variant of [`build_verified_roots_backend_tls_client_config`].
pub fn build_verified_roots_backend_tls_client_config_with_audit(
    roots: &rustls::RootCertStore,
    client_identity: Option<&crate::router::ClientIdentity>,
    enforce: Option<&Arc<CompiledRuleSet>>,
    audit: Option<&Arc<CompiledRuleSet>>,
    recorder: Option<&Arc<TlsComplianceRecorder>>,
    alpn_protocols: Vec<Vec<u8>>,
) -> Result<CachedBackendTlsConfig, BackendTlsConfigError> {
    if roots.is_empty() {
        return Err(BackendTlsConfigError::UnusableTrustAnchors(
            "no usable default CA trust anchors are configured".to_string(),
        ));
    }
    let (provider, effective_roots) = match enforce {
        Some(rs) => {
            let (compliant, _excluded, blocked_alg) = rs.filter_root_store_with_blocked_alg(roots);
            if compliant.is_empty() {
                return Err(BackendTlsConfigError::AllTrustAnchorsBlockedByPolicy {
                    blocked_alg,
                    message: "no default CA trust anchors remain after applying TLS crypto policy"
                        .to_string(),
                });
            }
            (Arc::clone(&rs.provider), compliant)
        }
        None => (crypto_provider(), roots.clone()),
    };
    let base = client_config_builder(Arc::clone(&provider), enforce)?;
    let with_verifier = match enforce {
        Some(rs) => {
            let delegate = rustls::client::WebPkiServerVerifier::builder_with_provider(
                Arc::new(effective_roots),
                provider,
            )
            .build()
            .map_err(|e| {
                BackendTlsConfigError::Other(format!("failed to build WebPKI server verifier: {e}"))
            })?;
            let verifier = Arc::new(
                PolicyServerCertVerifier::verified(delegate, roots, Arc::clone(rs))
                    .with_audit(audit.cloned(), recorder.cloned()),
            );
            base.dangerous().with_custom_certificate_verifier(verifier)
        }
        None => match (audit, recorder) {
            (Some(audit_rs), Some(rec)) => {
                let delegate = rustls::client::WebPkiServerVerifier::builder_with_provider(
                    Arc::new(effective_roots),
                    provider,
                )
                .build()
                .map_err(|e| {
                    BackendTlsConfigError::Other(format!(
                        "failed to build WebPKI server verifier: {e}"
                    ))
                })?;
                let verifier = Arc::new(PolicyServerCertVerifier::audit_only_verified(
                    delegate,
                    roots,
                    Arc::clone(audit_rs),
                    Arc::clone(rec),
                ));
                base.dangerous().with_custom_certificate_verifier(verifier)
            }
            _ => base.with_root_certificates(Arc::new(effective_roots)),
        },
    };
    finish_backend_client_config(
        with_verifier,
        client_identity,
        enforce,
        audit,
        recorder,
        alpn_protocols,
    )
}

/// Build a policy-aware HTTP/1.1 [`CachedBackendTlsConfig`] for fire-and-forget
/// `RequestMirror` connections governed by a valid `BackendTLSPolicy` (`info`)
/// and optional Gateway backend mTLS `client_identity`.
pub fn build_mirror_tls_client_config_for_policy(
    info: &crate::router::BackendTlsInfo,
    client_identity: Option<&crate::router::ClientIdentity>,
    enforce: Option<&Arc<CompiledRuleSet>>,
) -> Result<CachedBackendTlsConfig, BackendTlsConfigError> {
    build_mirror_tls_client_config_for_policy_with_audit(info, client_identity, enforce, None, None)
}

/// Audit- and recorder-aware variant of [`build_mirror_tls_client_config_for_policy`].
pub fn build_mirror_tls_client_config_for_policy_with_audit(
    info: &crate::router::BackendTlsInfo,
    client_identity: Option<&crate::router::ClientIdentity>,
    enforce: Option<&Arc<CompiledRuleSet>>,
    audit: Option<&Arc<CompiledRuleSet>>,
    recorder: Option<&Arc<TlsComplianceRecorder>>,
) -> Result<CachedBackendTlsConfig, BackendTlsConfigError> {
    Ok(build_backend_tls_client_config_for_policy_with_audit(
        info,
        client_identity,
        enforce,
        audit,
        recorder,
    )?
    .with_alpn(vec![b"http/1.1".to_vec()]))
}

/// Build an HTTP/1.1 `rustls::ClientConfig` for fire-and-forget `RequestMirror`
/// connections governed by a valid `BackendTLSPolicy` (`info`) and optional
/// Gateway backend mTLS `client_identity`.
pub fn build_mirror_tls_client_config(
    info: &crate::router::BackendTlsInfo,
    client_identity: Option<&crate::router::ClientIdentity>,
) -> Result<Arc<rustls::ClientConfig>, String> {
    let (cfg, _withheld) = build_mirror_tls_client_config_for_policy(info, client_identity, None)
        .map_err(|e| e.to_string())?
        .for_dial();
    Ok(cfg)
}

/// Build a policy-aware HTTP/2 (`h2`) [`CachedBackendTlsConfig`] for gRPC
/// `ext_authz` connections governed by a valid `BackendTLSPolicy` (`info`) and
/// optional Gateway backend mTLS `client_identity`.
pub fn build_grpc_tls_client_config_for_policy(
    info: &crate::router::BackendTlsInfo,
    client_identity: Option<&crate::router::ClientIdentity>,
    enforce: Option<&Arc<CompiledRuleSet>>,
) -> Result<CachedBackendTlsConfig, BackendTlsConfigError> {
    build_grpc_tls_client_config_for_policy_with_audit(info, client_identity, enforce, None, None)
}

/// Audit- and recorder-aware variant of [`build_grpc_tls_client_config_for_policy`].
pub fn build_grpc_tls_client_config_for_policy_with_audit(
    info: &crate::router::BackendTlsInfo,
    client_identity: Option<&crate::router::ClientIdentity>,
    enforce: Option<&Arc<CompiledRuleSet>>,
    audit: Option<&Arc<CompiledRuleSet>>,
    recorder: Option<&Arc<TlsComplianceRecorder>>,
) -> Result<CachedBackendTlsConfig, BackendTlsConfigError> {
    Ok(build_backend_tls_client_config_for_policy_with_audit(
        info,
        client_identity,
        enforce,
        audit,
        recorder,
    )?
    .with_alpn(vec![b"h2".to_vec()]))
}

/// Build an HTTP/2 (`h2`) `rustls::ClientConfig` for gRPC `ext_authz` connections
/// governed by a valid `BackendTLSPolicy` (`info`) and optional Gateway backend
/// mTLS `client_identity`.
pub fn build_grpc_tls_client_config(
    info: &crate::router::BackendTlsInfo,
    client_identity: Option<&crate::router::ClientIdentity>,
) -> Result<Arc<rustls::ClientConfig>, String> {
    let (cfg, _withheld) = build_grpc_tls_client_config_for_policy(info, client_identity, None)
        .map_err(|e| e.to_string())?
        .for_dial();
    Ok(cfg)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----
MIIC/zCCAeegAwIBAgIUO6iOI0P6T4JEa3FQbF3xvHBRaaswDQYJKoZIhvcNAQEL
BQAwDzENMAsGA1UEAwwEdGVzdDAeFw0yNjAzMTgxNDUwMTlaFw0yNzAzMTgxNDUw
MTlaMA8xDTALBgNVBAMMBHRlc3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEK
AoIBAQC1ZLq3y+22Bhwkm9oK8LnsWVeGrKpoxILfB569DkJ7FITvTsRn18WZZh4P
Egl5crq/o87aYfM2Qx9Ow+iMt+HxOw9j/mpya7cLh2m8zXspv28xKYHbWEDYjjah
Jb1V4ucumfA6hEv+h99k+WzKnrgTg2m1rLv/gtOKu9VbR2Tjv5VA0yA8XLgdHpxr
tR26h14ezPa/9v4YczcD9sgtZCNFwZqYBY7prBR/GrtPBXxKpYq3Meo+vzxGqGlA
h6VxAIoY9BKZM1vdHCHjNnwU0kj3Lztquo88DTLHQyBmfGWrzQrs1vPzuAvD+Arf
XLCeld9H9UYUNYdWT3WfMyZJ07O1AgMBAAGjUzBRMB0GA1UdDgQWBBSPQb95r2Ly
25Qgqmb9qE3KZEODWjAfBgNVHSMEGDAWgBSPQb95r2Ly25Qgqmb9qE3KZEODWjAP
BgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQB8l2bP9UMApJdLrF1B
HXfrM941pdxYjtmNI/oJrQzT00umgOckh+oJC7cncJPYg0jdPg56MLI9MrcBcBaq
AsCstyeQ1rL6EuE/hQGqCR/PQl25ZX/rIRFnTGA30/q0zFeGBGOddTlFvK+uD5O3
EYsgsl7mnTSGpqEW83+tgklXbtwxnf+jOMbahymNvdMV7t1CHgkbx4nRRkEEkzms
fEN9hrnfkBWqXxcQsGe4v+TkTBA7Z28/DU+Op8+HJXJMKgbgKIVHFJhs4gxX2KyG
b7EKBEd98V2A0gT9iRJtX3yROCne72040GT/L58tqmK9AoFEdO63cyNQW7Q+SPX3
HkQ2
-----END CERTIFICATE-----
";

    const TEST_KEY_PEM: &str = "-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC1ZLq3y+22Bhwk
m9oK8LnsWVeGrKpoxILfB569DkJ7FITvTsRn18WZZh4PEgl5crq/o87aYfM2Qx9O
w+iMt+HxOw9j/mpya7cLh2m8zXspv28xKYHbWEDYjjahJb1V4ucumfA6hEv+h99k
+WzKnrgTg2m1rLv/gtOKu9VbR2Tjv5VA0yA8XLgdHpxrtR26h14ezPa/9v4YczcD
9sgtZCNFwZqYBY7prBR/GrtPBXxKpYq3Meo+vzxGqGlAh6VxAIoY9BKZM1vdHCHj
NnwU0kj3Lztquo88DTLHQyBmfGWrzQrs1vPzuAvD+ArfXLCeld9H9UYUNYdWT3Wf
MyZJ07O1AgMBAAECggEAAopkLaWRGfKPairCG1Me6PoVjDPLFiHW1q7aXdzH5zpR
5CWe6m0OyYqZynNWIbnJAotnQdSuSUjpY0Dw1BEu5TlruPH+1DlvohGdMWz0zGHk
S0BA8Ljm5idllQbz1jLAkCuHm2AHKwBKi4awQx6ctTn8a3/O2qNkipAU7ez+szUo
37rLbUKFMZzLAx6m032E/NvO35M8h7/mNxGuM5H1HlQVEoh2+2UxkWFyQA8cdZJW
iaK4HSjaXF07cL6L5QATmgjablwh1H+aX8/PCm9IQZdlb6LK/4JmGfx64GwVSPgV
rvbfiTO09lAsSuHR3Gd4OTvk3/f+oEGbY4aUe4M0BQKBgQDaP21QBmSMcaiYssp/
74a1GLlEFKnPslW9W9UaoqBF4TBlc6fJFd6yUOpuEc4iH2f+hNM06sAGV+ffTTiG
KfCGnxwGtkjMtHe/EaljBmDL1nZ0Bkxe9Lxeo/yg1PLs4owzqs+kxB154KvTkYRV
rm+7LNMQmV8J8rCdZzhzcx//6wKBgQDUxUyxy80lHeM3v3M9Ov8batCcGTtAevAT
cCDRBL/4mBTV5IbuTl2VFVZ2C4XbIdCFIVyfgbgzcCVgMuaWMBMQznnG46WEj/dH
UguUaYBHxHQwP2z45aSBEmemIktpIMyWg+uvnKJ1vUEYGmvPYKd5es/7DTfI80mn
C6TL9s/S3wKBgQCsL2hVv4VqjG1gc4Zx4w7bJ7Na9BZ5J5Cfgakih3V9TEm7cMDK
U/fLpS0fQ+rmXvLUCgT79c0j9AyazziuGL6L51HcNco/vo3O7+c8mhaaGwx/Q0zT
ibBn1mcEmJ1DqQTF6phBvPwoYMoPc/n9A09hU979dJNXrOIMfRg7dXOkmwKBgQDA
9PTqwPKYWJR5OCygOOKl0KbDCbbMcTFLz4JTTEV0gydSGt+rOnJwA1vXzfdklTPv
qCPBm/ia3Xdn2IF5bru7oCScFFNE9vLAQU2zGEJ301ezcbG3vzsCutg4uB0/h7lC
Pvz808YZlLp1y3A+L19yMchv2rreiJQg49ReDMTIbQKBgAVFIvfRHcJGFUBFgib5
stultj5NYwHr8G7RaufGxIjSFBBMCcM1q065B0rIJUAj6rva964eBw4TttbirWcw
pIUuKXreNfPmDYPLcXSYucPu5RcSjRaZkwzic97AN+hP2ouXLtwJAQWyT9qqOJVa
mlMFuOUI1YNH4Hyldg8G3cWE
-----END PRIVATE KEY-----
";

    fn write_temp_file(name: &str, content: &str) -> String {
        let dir = std::env::temp_dir();
        let path = dir.join(format!("tls-test-{}-{}", name, std::process::id()));
        std::fs::write(&path, content).expect("failed to write temp file");
        path.to_str().unwrap().to_string()
    }

    #[test]
    fn test_load_certified_key_valid() {
        let cert_path = write_temp_file("cert.pem", TEST_CERT_PEM);
        let key_path = write_temp_file("key.pem", TEST_KEY_PEM);
        let result = load_certified_key(&cert_path, &key_path);
        assert!(
            result.is_ok(),
            "should load valid cert+key: {:?}",
            result.err()
        );
        let ck = result.unwrap();
        assert!(!ck.cert.is_empty(), "cert chain should not be empty");
    }

    #[test]
    fn test_load_certified_key_invalid_cert() {
        let cert_path = write_temp_file("bad-cert.pem", "not a real certificate");
        let key_path = write_temp_file("key-for-bad.pem", TEST_KEY_PEM);
        let result = load_certified_key(&cert_path, &key_path);
        assert!(result.is_err(), "should fail with invalid cert");
    }

    #[test]
    fn test_load_certified_key_missing_file() {
        let result = load_certified_key(
            "/tmp/nonexistent-tls-cert-99999.pem",
            "/tmp/nonexistent-tls-key-99999.pem",
        );
        assert!(result.is_err(), "should fail with missing files");
    }

    #[test]
    fn test_build_https_tls_config_has_alpn() {
        // ServerConfig::builder requires a crypto provider to be installed
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let cert_path = write_temp_file("config-cert.pem", TEST_CERT_PEM);
        let key_path = write_temp_file("config-key.pem", TEST_KEY_PEM);
        let ck = load_certified_key(&cert_path, &key_path).unwrap();
        let resolver = Arc::new(SniCertResolver::new(Arc::new(ck), BTreeMap::new()));
        let config = build_https_tls_config(resolver).unwrap();
        assert_eq!(
            config.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()],
            "ALPN should be [h2, http/1.1]"
        );
    }

    #[test]
    fn test_load_certified_key_from_pem_valid() {
        let result = load_certified_key_from_pem(TEST_CERT_PEM, TEST_KEY_PEM);
        assert!(
            result.is_ok(),
            "should load valid cert+key from PEM strings: {:?}",
            result.err()
        );
        let ck = result.unwrap();
        assert!(!ck.cert.is_empty(), "cert chain should not be empty");
    }

    #[test]
    fn test_load_certified_key_from_pem_invalid_cert() {
        let result = load_certified_key_from_pem("not a real certificate", TEST_KEY_PEM);
        assert!(result.is_err(), "should fail with invalid cert PEM");
    }

    #[test]
    fn test_load_certified_key_from_pem_empty_cert() {
        let result = load_certified_key_from_pem("", TEST_KEY_PEM);
        assert!(result.is_err(), "should fail with empty cert PEM");
    }

    #[test]
    fn test_load_certified_key_from_pem_reports_a_missing_key_separately() {
        // A certificate where the key belongs: well-formed PEM, but no key in it.
        let missing = load_certified_key_from_pem(TEST_CERT_PEM, TEST_CERT_PEM)
            .expect_err("a key PEM without a key must be rejected");
        assert!(missing.contains("no items found"), "{missing}");

        let malformed = load_certified_key_from_pem(
            TEST_CERT_PEM,
            "-----BEGIN PRIVATE KEY-----\n!!!!\n-----END PRIVATE KEY-----\n",
        )
        .expect_err("a key PEM that does not decode must be rejected");
        assert!(
            malformed.starts_with("tls.key is not a valid PEM private key:")
                && !malformed.contains("no items found"),
            "{malformed}"
        );
    }

    #[test]
    fn test_private_key_from_pem_distinguishes_missing_from_malformed() {
        assert!(
            private_key_from_pem(TEST_KEY_PEM.as_bytes())
                .unwrap()
                .is_some()
        );
        // The key may follow other sections, as in a combined cert+key file.
        let combined = format!("{TEST_CERT_PEM}{TEST_KEY_PEM}");
        assert!(private_key_from_pem(combined.as_bytes()).unwrap().is_some());

        assert!(private_key_from_pem(b"").unwrap().is_none());
        assert!(
            private_key_from_pem(TEST_CERT_PEM.as_bytes())
                .unwrap()
                .is_none()
        );
        assert!(
            private_key_from_pem(b"-----BEGIN PRIVATE KEY-----\n!!!!\n-----END PRIVATE KEY-----\n")
                .is_err()
        );
        assert!(private_key_from_pem(b"-----BEGIN PRIVATE KEY-----\nAAAA\n").is_err());
    }

    #[test]
    fn test_generate_self_signed_cert_produces_valid_pem() {
        let (cert_pem, key_pem) =
            generate_self_signed_cert().expect("self-signed cert generation should not fail");
        // Must be loadable as a CertifiedKey
        let ck = load_certified_key_from_pem(&cert_pem, &key_pem)
            .expect("self-signed cert should produce valid CertifiedKey");
        assert!(
            !ck.cert.is_empty(),
            "self-signed cert chain should not be empty"
        );
    }

    #[test]
    fn test_earliest_expiry_skips_leaves_that_do_not_parse() {
        let valid = load_certified_key_from_pem(TEST_CERT_PEM, TEST_KEY_PEM).unwrap();
        let invalid = CertifiedKey::new(
            vec![CertificateDer::from(b"not a cert".to_vec())],
            Arc::clone(&valid.key),
        );
        // 2027-03-18T14:50:19Z
        assert_eq!(
            earliest_expiry([&invalid, &valid].into_iter()),
            Some(1_805_381_419.0)
        );
        assert_eq!(earliest_expiry([&invalid].into_iter()), None);
    }
}

#[cfg(test)]
pub(crate) mod port_config_tests {
    use super::*;
    use crate::config_receiver::ListenerCert;

    // -----------------------------------------------------------------------
    // Frontend client certificate validation
    // -----------------------------------------------------------------------

    /// A CA plus one leaf it signed: (ca_pem, leaf_cert_pem, leaf_key_pem).
    pub(crate) fn ca_signed_pair(cn: &str, client_auth: bool) -> (String, String, String) {
        use rcgen::{
            BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
            KeyPair,
        };
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, format!("{cn} CA"));
        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_pem = ca_cert.pem();
        let issuer = Issuer::new(ca_params, ca_key);

        let mut leaf = CertificateParams::new(vec![cn.to_string()]).unwrap();
        leaf.distinguished_name
            .push(DnType::CommonName, cn.to_string());
        leaf.extended_key_usages = vec![if client_auth {
            ExtendedKeyUsagePurpose::ClientAuth
        } else {
            ExtendedKeyUsagePurpose::ServerAuth
        }];
        let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let leaf_cert = leaf.signed_by(&leaf_key, &issuer).unwrap();
        (ca_pem, leaf_cert.pem(), leaf_key.serialize_pem())
    }

    fn spec(port: u16, ca_pems: Vec<String>, mode: ClientValidationMode) -> PortClientValidation {
        PortClientValidation {
            port,
            ca_cert_pems: ca_pems,
            mode,
        }
    }

    /// The faults of MIP-0004 section 4.2 in the pair `(cert, key)`, as
    /// `(name, certificate chain, key)`.
    pub(crate) fn malformed_pairs(cert: &str, key: &str) -> [(&'static str, String, String); 3] {
        let with_block = |base64: &str| {
            format!("{cert}\n-----BEGIN CERTIFICATE-----\n{base64}\n-----END CERTIFICATE-----\n")
        };
        let (_, _, other_key) = ca_signed_pair("other", false);
        [
            ("corrupt later PEM block", with_block("!!!!"), key.into()),
            // "not a certificate"
            (
                "invalid X.509 intermediate",
                with_block("bm90IGEgY2VydGlmaWNhdGU="),
                key.into(),
            ),
            ("mismatched key", cert.into(), other_key),
        ]
    }

    /// Run a full TLS handshake over an in-memory pipe. Returns the server
    /// side's view: `Ok(client_presented_certificate)` or the handshake error.
    pub(crate) fn handshake(
        server_config: Arc<ServerConfig>,
        server_ca_pem: &str,
        client_cert: Option<(&str, &str)>,
    ) -> Result<bool, String> {
        handshake_with_versions(
            server_config,
            server_ca_pem,
            client_cert,
            rustls::DEFAULT_VERSIONS,
        )
        .map(|(saw_cert, _)| saw_cert)
    }

    /// [`handshake`] with a client limited to `versions`; also returns the
    /// protocol version the server negotiated.
    fn handshake_with_versions(
        server_config: Arc<ServerConfig>,
        server_ca_pem: &str,
        client_cert: Option<(&str, &str)>,
        versions: &[&'static rustls::SupportedProtocolVersion],
    ) -> Result<(bool, rustls::ProtocolVersion), String> {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let mut roots = rustls::RootCertStore::empty();
        for c in CertificateDer::pem_slice_iter(server_ca_pem.as_bytes()) {
            roots.add(c.unwrap()).unwrap();
        }
        let builder = rustls::ClientConfig::builder_with_provider(crypto_provider())
            .with_protocol_versions(versions)
            .unwrap()
            .with_root_certificates(roots);
        let client_config = match client_cert {
            Some((cert_pem, key_pem)) => {
                let certs: Vec<_> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
                    .map(|c| c.unwrap())
                    .collect();
                let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap();
                builder.with_client_auth_cert(certs, key).unwrap()
            }
            None => builder.with_no_client_auth(),
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let acceptor = tokio_rustls::TlsAcceptor::from(server_config);
            let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
            let name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
            // The client must outlive the server's post-handshake writes
            // (session tickets), or the server sees a broken pipe instead of
            // the verifier's verdict.
            let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
            let server = tokio::spawn(async move {
                let result = async {
                    let mut s = acceptor
                        .accept(server_io)
                        .await
                        .map_err(|e| e.to_string())?;
                    let mut buf = [0u8; 1];
                    tokio::io::AsyncReadExt::read_exact(&mut s, &mut buf)
                        .await
                        .map_err(|e| e.to_string())?;
                    let conn = s.get_ref().1;
                    let version = conn
                        .protocol_version()
                        .ok_or_else(|| "no negotiated protocol version".to_string())?;
                    Ok::<_, String>((conn.peer_certificates().is_some(), version))
                }
                .await;
                let _ = done_tx.send(());
                result
            });
            let client = tokio::spawn(async move {
                let mut c = connector
                    .connect(name, client_io)
                    .await
                    .map_err(|e| e.to_string())?;
                tokio::io::AsyncWriteExt::write_all(&mut c, b"x")
                    .await
                    .map_err(|e| e.to_string())?;
                let _ = done_rx.await;
                Ok::<(), String>(())
            });
            let (server_res, client_res) = tokio::join!(server, client);
            match (server_res.unwrap(), client_res.unwrap()) {
                (Ok(server_view), _) => Ok(server_view),
                (Err(s), Err(c)) => Err(format!("server: {s}; client: {c}")),
                (Err(s), Ok(())) => Err(format!("server: {s}")),
            }
        })
    }

    struct Fixture {
        server_ca: String,
        server_cert: String,
        server_key: String,
        resolver: Arc<SniCertResolver>,
        client_ca: String,
        client_cert: String,
        client_key: String,
        other_ca: String,
        other_cert: String,
        other_key: String,
    }

    fn fixture() -> Fixture {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let (server_ca, server_cert, server_key) = ca_signed_pair("localhost", false);
        let resolver = Arc::new(SniCertResolver::new(
            Arc::new(load_certified_key_from_pem(&server_cert, &server_key).unwrap()),
            BTreeMap::new(),
        ));
        let (client_ca, client_cert, client_key) = ca_signed_pair("client", true);
        let (other_ca, other_cert, other_key) = ca_signed_pair("per-port-client", true);
        Fixture {
            server_ca,
            server_cert,
            server_key,
            resolver,
            client_ca,
            client_cert,
            client_key,
            other_ca,
            other_cert,
            other_key,
        }
    }

    #[test]
    fn https_server_configs_use_aws_lc_rs_and_negotiate_tls12_and_tls13() {
        let f = fixture();
        let aws_lc_rs_groups: Vec<_> = rustls::crypto::aws_lc_rs::default_provider()
            .kx_groups
            .iter()
            .map(|g| g.name())
            .collect();
        let default_cfg = Arc::new(build_https_tls_config(Arc::clone(&f.resolver)).unwrap());
        let client_auth_cfg = Arc::new(
            build_client_auth_tls_config(
                Arc::clone(&f.resolver),
                build_client_cert_verifier(&spec(
                    443,
                    vec![f.client_ca.clone()],
                    ClientValidationMode::AllowInsecureFallback,
                )),
            )
            .unwrap(),
        );
        for cfg in [default_cfg, client_auth_cfg] {
            let groups: Vec<_> = cfg
                .crypto_provider()
                .kx_groups
                .iter()
                .map(|g| g.name())
                .collect();
            assert_eq!(groups, aws_lc_rs_groups);
            // The builder must use the shared provider, not the process default
            // the fixture installs (which carries the same groups).
            assert!(Arc::ptr_eq(cfg.crypto_provider(), &crypto_provider()));
            assert_eq!(
                cfg.alpn_protocols,
                vec![b"h2".to_vec(), b"http/1.1".to_vec()]
            );
            for (version, expected) in [
                (&rustls::version::TLS12, rustls::ProtocolVersion::TLSv1_2),
                (&rustls::version::TLS13, rustls::ProtocolVersion::TLSv1_3),
            ] {
                let (_, negotiated) =
                    handshake_with_versions(Arc::clone(&cfg), &f.server_ca, None, &[version])
                        .unwrap();
                assert_eq!(negotiated, expected);
            }
        }
    }

    #[test]
    fn strict_client_validation_accepts_only_certificates_from_the_configured_ca() {
        let f = fixture();
        let cfg = Arc::new(
            build_client_auth_tls_config(
                Arc::clone(&f.resolver),
                build_client_cert_verifier(&spec(
                    443,
                    vec![f.client_ca.clone()],
                    ClientValidationMode::AllowValidOnly,
                )),
            )
            .unwrap(),
        );

        assert_eq!(
            handshake(
                cfg.clone(),
                &f.server_ca,
                Some((&f.client_cert, &f.client_key))
            ),
            Ok(true)
        );
        let other = handshake(
            cfg.clone(),
            &f.server_ca,
            Some((&f.other_cert, &f.other_key)),
        );
        assert!(
            other.is_err(),
            "certificate from another CA must be rejected: {other:?}"
        );
        let none = handshake(cfg, &f.server_ca, None);
        assert!(
            none.is_err(),
            "missing certificate must be rejected: {none:?}"
        );
    }

    #[test]
    fn insecure_fallback_accepts_valid_invalid_and_missing_client_certificates() {
        let f = fixture();
        let cfg = Arc::new(
            build_client_auth_tls_config(
                Arc::clone(&f.resolver),
                build_client_cert_verifier(&spec(
                    443,
                    vec![f.client_ca.clone()],
                    ClientValidationMode::AllowInsecureFallback,
                )),
            )
            .unwrap(),
        );

        // Valid: accepted and the certificate is visible to the server.
        assert_eq!(
            handshake(
                cfg.clone(),
                &f.server_ca,
                Some((&f.client_cert, &f.client_key))
            ),
            Ok(true)
        );
        // Wrong CA: still accepted (the certificate is still presented).
        assert_eq!(
            handshake(
                cfg.clone(),
                &f.server_ca,
                Some((&f.other_cert, &f.other_key))
            ),
            Ok(true)
        );
        // No certificate: accepted.
        assert_eq!(handshake(cfg, &f.server_ca, None), Ok(false));
    }

    #[test]
    fn default_config_without_client_validation_never_asks_for_a_certificate() {
        let f = fixture();
        let cfg = Arc::new(build_https_tls_config(Arc::clone(&f.resolver)).unwrap());
        // A client willing to present a certificate is never asked for one.
        assert_eq!(
            handshake(
                cfg.clone(),
                &f.server_ca,
                Some((&f.client_cert, &f.client_key))
            ),
            Ok(false)
        );
        assert_eq!(handshake(cfg, &f.server_ca, None), Ok(false));
    }

    #[test]
    fn unusable_ca_bundle_fails_closed() {
        let f = fixture();
        for cas in [vec![], vec!["not a pem".to_string()]] {
            let cfg = Arc::new(
                build_client_auth_tls_config(
                    Arc::clone(&f.resolver),
                    build_client_cert_verifier(&spec(
                        443,
                        cas,
                        ClientValidationMode::AllowValidOnly,
                    )),
                )
                .unwrap(),
            );
            assert!(
                handshake(
                    cfg.clone(),
                    &f.server_ca,
                    Some((&f.client_cert, &f.client_key))
                )
                .is_err()
            );
            assert!(handshake(cfg, &f.server_ca, None).is_err());
        }
    }

    /// Inputs of a port whose only listener has no hostname.
    fn port_tls(cert: Option<(&str, &str)>, policy: Option<PortClientValidation>) -> PortTls {
        named_port_tls(&[("", cert)], policy)
    }

    /// Inputs of a port with one listener per `(hostname, (cert, key))`.
    fn named_port_tls(
        listeners: &[(&str, Option<(&str, &str)>)],
        client_validation: Option<PortClientValidation>,
    ) -> PortTls {
        let certs: BTreeMap<String, ServerCert> = listeners
            .iter()
            .map(|(hostname, cert)| {
                let cert = cert.map_or(ServerCert::Missing, |(cert_pem, key_pem)| {
                    ServerCert::Pair(ListenerCert {
                        cert_pem: cert_pem.to_string(),
                        key_pem: key_pem.to_string(),
                    })
                });
                (hostname.to_string(), cert)
            })
            .collect();
        PortTls {
            fallback: listeners
                .iter()
                .find(|(_, cert)| cert.is_some())
                .map(|(hostname, _)| hostname.to_string()),
            certs,
            client_validation,
            tls_policy: None,
        }
    }

    /// An empty table and the CA that verifies its bootstrap certificate.
    fn empty_table() -> (PortServerConfigs, String) {
        let (ca, cert, key) = ca_signed_pair("localhost", false);
        let bootstrap = load_certified_key_from_pem(&cert, &key).unwrap();
        (PortServerConfigs::new(bootstrap), ca)
    }

    #[test]
    fn every_https_port_has_its_own_entry_and_client_policy() {
        let f = fixture();
        let (table, _) = empty_table();
        let cert = Some((f.server_cert.as_str(), f.server_key.as_str()));
        let strict = |port, ca: &String| {
            Some(spec(
                port,
                vec![ca.clone()],
                ClientValidationMode::AllowValidOnly,
            ))
        };
        table
            .install(BTreeMap::from([
                (443, port_tls(cert, strict(443, &f.client_ca))),
                (8443, port_tls(cert, strict(8443, &f.other_ca))),
                (9443, port_tls(cert, None)),
            ]))
            .unwrap();
        let config = |port| table.config_for_port(port).expect("active HTTPS port");
        assert!(table.config_for_port(80).is_none());

        let client = Some((f.client_cert.as_str(), f.client_key.as_str()));
        let other = Some((f.other_cert.as_str(), f.other_key.as_str()));
        assert_eq!(handshake(config(443), &f.server_ca, client), Ok(true));
        assert!(handshake(config(443), &f.server_ca, other).is_err());
        assert!(handshake(config(443), &f.server_ca, None).is_err());
        assert_eq!(handshake(config(8443), &f.server_ca, other), Ok(true));
        assert!(handshake(config(8443), &f.server_ca, client).is_err());
        // Never asked for a certificate.
        assert_eq!(handshake(config(9443), &f.server_ca, client), Ok(false));

        table.install(BTreeMap::new()).unwrap();
        for port in [443, 8443, 9443] {
            assert!(table.config_for_port(port).is_none(), "withdrawn {port}");
        }
    }

    #[test]
    fn port_without_a_certificate_keeps_its_policy_and_presents_the_bootstrap() {
        let f = fixture();
        let (table, bootstrap_ca) = empty_table();
        let client = Some((f.client_cert.as_str(), f.client_key.as_str()));
        for cert in [Some((f.server_cert.as_str(), f.server_key.as_str())), None] {
            let policy = spec(
                443,
                vec![f.client_ca.clone()],
                ClientValidationMode::AllowValidOnly,
            );
            table
                .install(BTreeMap::from([(443, port_tls(cert, Some(policy)))]))
                .unwrap();
        }
        let config = table.config_for_port(443).unwrap();
        assert_eq!(handshake(config.clone(), &bootstrap_ca, client), Ok(true));
        assert!(handshake(config.clone(), &bootstrap_ca, None).is_err());
        assert!(
            handshake(config, &f.server_ca, client).is_err(),
            "the removed certificate must be retired"
        );
    }

    /// The leaf `config` presents for `sni`, `None` when it denies the
    /// handshake.
    fn leaf(config: &ServerConfig, sni: Option<&str>) -> Option<Vec<u8>> {
        let client = rustls::ClientConfig::builder_with_provider(crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(rustls::RootCertStore::empty())
            .with_no_client_auth();
        // No SNI is sent for an IP address. The client would drop a trailing
        // dot, so a placeholder takes its place until the hello is written.
        let sent = sni.unwrap_or("127.0.0.1");
        let placeholder = sent.strip_suffix('.').map(|name| format!("{name}x"));
        let name = placeholder.clone().unwrap_or_else(|| sent.to_string());
        let name = rustls_pki_types::ServerName::try_from(name).unwrap();
        let mut client = rustls::ClientConnection::new(Arc::new(client), name).unwrap();
        let mut acceptor = rustls::server::Acceptor::default();
        let mut hello = Vec::new();
        client.write_tls(&mut hello).unwrap();
        if let Some(placeholder) = placeholder {
            let at = hello
                .windows(placeholder.len())
                .position(|w| w == placeholder.as_bytes())
                .unwrap();
            hello[at + placeholder.len() - 1] = b'.';
        }
        acceptor.read_tls(&mut hello.as_slice()).unwrap();
        let accepted = acceptor.accept().unwrap().unwrap();
        // rustls-pki-types drops the dot when it parses the name since 1.16.0.
        let host = |name: Option<&str>| name.map(|n| n.trim_end_matches('.').to_string());
        assert_eq!(host(accepted.client_hello().server_name()), host(sni));
        let key = config.cert_resolver.resolve(accepted.client_hello())?;
        Some(key.cert[0].to_vec())
    }

    fn der(pem: &str) -> Option<Vec<u8>> {
        Some(
            CertificateDer::from_pem_slice(pem.as_bytes())
                .unwrap()
                .to_vec(),
        )
    }

    /// The name precedence table of MIP-0004 section 4.2, "One malformed server
    /// certificate", for a marked listener and for each fault sent directly, in
    /// both listener orders.
    #[test]
    fn denied_hostnames_do_not_fall_back_to_another_certificate() {
        use crate::config_receiver::port_tls_from_listeners;
        use minkgw_types::{Listener, TlsCertRef};

        let (_, good_cert, good_key) = ca_signed_pair("localhost", false);
        let (_, bad_cert, bad_key) = ca_signed_pair("localhost", false);
        let listener = |hostname: &str| Listener {
            port: 443,
            protocol: "HTTPS".to_string(),
            hostname: hostname.to_string(),
            ..Default::default()
        };
        let with_pair = |hostname: &str, cert: &str, key: &str| Listener {
            tls_cert_ref: Some(TlsCertRef {
                cert_pem: cert.to_string(),
                key_pem: key.to_string(),
            }),
            ..listener(hostname)
        };
        let named = |hostname: &str, listener: &Listener| Listener {
            hostname: hostname.to_string(),
            ..listener.clone()
        };
        let marked = Listener {
            tls_cert_blocked: true,
            ..listener("")
        };
        let no_key = ("no key", bad_cert.clone(), String::new());
        let mut denied_as = vec![("marker", marked.clone())];
        for (fault, cert, key) in malformed_pairs(&bad_cert, &bad_key)
            .into_iter()
            .chain([no_key])
        {
            denied_as.push((fault, with_pair("", &cert, &key)));
        }

        let (a, b, apex) = (
            Some("a.example.com"),
            Some("b.example.com"),
            Some("example.com"),
        );
        type Names<'a> = &'a [Option<&'a str>];
        let cases: [(&str, &str, Names, Names); 5] = [
            ("a.example.com", "*.example.com", &[b], &[a]),
            ("*.example.com", "b.example.com", &[b], &[a]),
            ("", "b.example.com", &[b], &[a, None]),
            ("*.example.com", "", &[apex, None], &[a]),
            ("", "*.example.com", &[b], &[apex, None]),
        ];
        let (table, _) = empty_table();
        for (how, denying) in &denied_as {
            let deny = |hostname: &str| named(hostname, denying);
            for (denied, healthy, served, rejected) in cases {
                let healthy_listener = with_pair(healthy, &good_cert, &good_key);
                for listeners in [
                    [deny(denied), healthy_listener.clone()],
                    [healthy_listener.clone(), deny(denied)],
                ] {
                    table
                        .install(port_tls_from_listeners(&[443].into(), &listeners))
                        .unwrap();
                    let config = table.config_for_port(443).unwrap();
                    let what = format!("{how}: {denied:?} denied, {healthy:?} healthy");
                    for sni in served {
                        assert_eq!(leaf(&config, *sni), der(&good_cert), "{what}, {sni:?}");
                    }
                    for sni in rejected {
                        assert_eq!(leaf(&config, *sni), None, "{what}, {sni:?}");
                    }
                }
            }

            // Nor to the bootstrap certificate, when nothing else is left.
            table
                .install(port_tls_from_listeners(
                    &[443].into(),
                    &[deny("a.example.com"), deny("*.example.com")],
                ))
                .unwrap();
            let config = table.config_for_port(443).unwrap();
            assert_eq!(leaf(&config, a), None, "{how}");
            assert_eq!(leaf(&config, b), None, "{how}");
            assert!(leaf(&config, Some("other.test")).is_some(), "{how}");
        }

        // A denial holds against a duplicate of the same hostname, listed
        // before or after it, and leaves the other names alone.
        let duplicate = with_pair("a.test", &good_cert, &good_key);
        let sibling = with_pair("b.test", &good_cert, &good_key);
        for (how, denying) in &denied_as {
            let denied = named("a.test", denying);
            for listeners in [
                [denied.clone(), duplicate.clone(), sibling.clone()],
                [duplicate.clone(), denied.clone(), sibling.clone()],
            ] {
                table
                    .install(port_tls_from_listeners(&[443].into(), &listeners))
                    .unwrap();
                let config = table.config_for_port(443).unwrap();
                assert_eq!(leaf(&config, Some("a.test")), None, "{how}");
                assert_eq!(leaf(&config, Some("b.test")), der(&good_cert), "{how}");
            }
        }
    }

    /// `a.example.com.` names the same host as `a.example.com`.
    #[test]
    fn trailing_dot_in_sni_does_not_change_the_certificate() {
        use crate::config_receiver::port_tls_from_listeners;
        use minkgw_types::{Listener, TlsCertRef};

        let [exact, wildcard, unnamed] = [(); 3]
            .map(|()| ca_signed_pair("localhost", false))
            .map(|(_, cert, key)| (cert, key));
        let listener = |hostname: &str, pair: Option<&(String, String)>| Listener {
            port: 443,
            protocol: "HTTPS".to_string(),
            hostname: hostname.to_string(),
            tls_cert_ref: pair.map(|(cert_pem, key_pem)| TlsCertRef {
                cert_pem: cert_pem.clone(),
                key_pem: key_pem.clone(),
            }),
            tls_cert_blocked: pair.is_none(),
            ..Default::default()
        };
        let (table, _) = empty_table();
        table
            .install(port_tls_from_listeners(
                &[443].into(),
                &[
                    listener("denied.example.com", None),
                    listener("a.example.com", Some(&exact)),
                    listener("*.example.com", Some(&wildcard)),
                    listener("*.denied.test", None),
                    listener("", Some(&unnamed)),
                ],
            ))
            .unwrap();
        let config = table.config_for_port(443).unwrap();
        for (name, expected) in [
            ("denied.example.com", None),
            ("a.denied.test", None),
            ("a.example.com", der(&exact.0)),
            ("b.example.com", der(&wildcard.0)),
            ("other.test", der(&unnamed.0)),
        ] {
            assert_eq!(leaf(&config, Some(name)), expected, "{name}");
            assert_eq!(
                leaf(&config, Some(&format!("{name}."))),
                expected,
                "{name}."
            );
        }
    }

    /// Two listeners can share a hostname with different valid certificates
    /// while a ListenerSet that lost it to its Gateway has not reconciled. The
    /// Gateway's listener comes first in the config and keeps serving.
    #[test]
    fn first_of_two_valid_certificates_for_a_hostname_is_served() {
        use crate::config_receiver::port_tls_from_listeners;
        use minkgw_types::{Listener, TlsCertRef};

        let listeners = [(); 2].map(|()| {
            let (_, cert_pem, key_pem) = ca_signed_pair("localhost", false);
            Listener {
                port: 443,
                protocol: "HTTPS".to_string(),
                hostname: "a.test".to_string(),
                tls_cert_ref: Some(TlsCertRef { cert_pem, key_pem }),
                ..Default::default()
            }
        });
        let [first, second] = &listeners;
        let (table, _) = empty_table();
        for order in [[first, second], [second, first], [first, first]] {
            table
                .install(port_tls_from_listeners(
                    &[443].into(),
                    &order.map(Clone::clone),
                ))
                .unwrap();
            let config = table.config_for_port(443).unwrap();
            let expected = der(&order[0].tls_cert_ref.as_ref().unwrap().cert_pem);
            assert_eq!(leaf(&config, Some("a.test")), expected);
        }
    }

    #[test]
    fn port_certificates_are_selected_by_sni() {
        let pairs: Vec<_> = (0..3).map(|_| ca_signed_pair("localhost", false)).collect();
        let der = |i: usize| der(&pairs[i].1);
        let pem = |i: usize| Some((pairs[i].1.as_str(), pairs[i].2.as_str()));
        let (table, _) = empty_table();
        table
            .install(BTreeMap::from([
                (
                    443,
                    named_port_tls(
                        &[("*.example.com", pem(0)), ("a.example.com", pem(1))],
                        None,
                    ),
                ),
                (8443, named_port_tls(&[("a.example.com", pem(2))], None)),
            ]))
            .unwrap();
        let on = |port, sni| leaf(&table.config_for_port(port).unwrap(), Some(sni));
        assert_eq!(on(443, "a.example.com"), der(1), "exact before wildcard");
        assert_eq!(on(443, "b.example.com"), der(0));
        assert_eq!(
            on(443, "c.b.example.com"),
            der(0),
            "fallback: first listener"
        );
        assert_eq!(on(443, "other.test"), der(0), "fallback: first listener");
        assert_eq!(
            on(8443, "a.example.com"),
            der(2),
            "other ports are separate"
        );
        assert_eq!(on(8443, "b.example.com"), der(2));
    }

    #[test]
    fn unchanged_inputs_keep_the_configs_and_any_change_starts_fresh_session_caches() {
        let f = fixture();
        let rotated = ca_signed_pair("localhost", false);
        let cert = (f.server_cert.as_str(), f.server_key.as_str());
        let strict = |cas: &[&String]| {
            Some(spec(
                443,
                cas.iter().map(|ca| ca.to_string()).collect(),
                ClientValidationMode::AllowValidOnly,
            ))
        };
        let base = || BTreeMap::from([(443, port_tls(Some(cert), strict(&[&f.client_ca])))]);
        let changed = [
            ("client CA", port_tls(Some(cert), strict(&[&f.other_ca]))),
            ("empty CA list", port_tls(Some(cert), strict(&[]))),
            ("no policy", port_tls(Some(cert), None)),
            (
                "mode",
                port_tls(
                    Some(cert),
                    Some(spec(
                        443,
                        vec![f.client_ca.clone()],
                        ClientValidationMode::AllowInsecureFallback,
                    )),
                ),
            ),
            (
                "certificate",
                port_tls(Some((&rotated.1, &rotated.2)), strict(&[&f.client_ca])),
            ),
            ("no certificate", port_tls(None, strict(&[&f.client_ca]))),
            (
                "blocked certificate",
                PortTls {
                    certs: BTreeMap::from([(String::new(), ServerCert::Blocked)]),
                    ..port_tls(None, strict(&[&f.client_ca]))
                },
            ),
            (
                "hostname",
                named_port_tls(&[("localhost", Some(cert))], strict(&[&f.client_ca])),
            ),
        ];
        let (table, _) = empty_table();
        for (what, tls) in changed {
            table.install(base()).unwrap();
            let old = table.config_for_port(443).unwrap();
            table.install(base()).unwrap();
            assert!(Arc::ptr_eq(&old, &table.config_for_port(443).unwrap()));

            table.install(BTreeMap::from([(443, tls)])).unwrap();
            let new = table.config_for_port(443).unwrap();
            assert!(!Arc::ptr_eq(&old, &new), "{what}");
            assert!(
                !Arc::ptr_eq(&old.session_storage, &new.session_storage),
                "{what}"
            );
        }

        // So is another fallback among the same two named certificates.
        let named = |fallback: &str| PortTls {
            fallback: Some(fallback.to_string()),
            ..named_port_tls(
                &[
                    ("a.test", Some(cert)),
                    ("b.test", Some((&rotated.1, &rotated.2))),
                ],
                None,
            )
        };
        table
            .install(BTreeMap::from([(443, named("a.test"))]))
            .unwrap();
        let old = table.config_for_port(443).unwrap();
        assert!(handshake(Arc::clone(&old), &f.server_ca, None).is_ok());
        table
            .install(BTreeMap::from([(443, named("b.test"))]))
            .unwrap();
        let new = table.config_for_port(443).unwrap();
        assert!(!Arc::ptr_eq(&old.session_storage, &new.session_storage));
        assert!(handshake(new, &rotated.0, None).is_ok());

        // Moving the same listener to another port is a change too.
        table.install(base()).unwrap();
        let moved = port_tls(Some(cert), strict(&[&f.client_ca]));
        table.install(BTreeMap::from([(8443, moved)])).unwrap();
        assert!(table.config_for_port(443).is_none());
        assert!(table.config_for_port(8443).is_some());
    }

    #[test]
    fn failed_install_keeps_the_table_and_does_not_suppress_a_retry() {
        use std::sync::atomic::Ordering;
        let (table, _) = empty_table();
        let on = |port| BTreeMap::from([(port, port_tls(None, None))]);
        table.install(on(443)).unwrap();
        table.fail_install.store(true, Ordering::SeqCst);
        assert!(table.install(on(8443)).is_err());
        assert!(table.config_for_port(443).is_some());
        assert!(table.config_for_port(8443).is_none());
        table.fail_install.store(false, Ordering::SeqCst);
        table.install(on(8443)).unwrap();
        assert!(table.config_for_port(443).is_none());
        assert!(table.config_for_port(8443).is_some());
    }

    #[test]
    fn tls_config_offers_h2_and_http11() {
        let config = build_https_tls_config(fixture().resolver).unwrap();
        assert_eq!(
            config.alpn_protocols,
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        );
    }

    #[test]
    fn grpc_tls_client_config_sets_h2_alpn() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let pem_to_der = |pem: &str| -> Vec<Vec<u8>> {
            CertificateDer::pem_slice_iter(pem.as_bytes())
                .map(|r| r.unwrap().to_vec())
                .collect()
        };
        let (ca_pem, _) = generate_self_signed_cert().unwrap();
        let ca = pem_to_der(&ca_pem);
        let info = crate::router::BackendTlsInfo {
            ca_certs_der: Arc::new(ca),
            hostname: Arc::from("auth.example.com"),
            subject_alt_names: Arc::new(Vec::new()),
            stack: Default::default(),
        };
        let cfg = build_grpc_tls_client_config(&info, None).unwrap();
        assert_eq!(cfg.alpn_protocols, vec![b"h2".to_vec()]);

        let (cert_pem, key_pem) = generate_self_signed_cert().unwrap();
        let cert_der = pem_to_der(&cert_pem);
        let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap();
        let identity = crate::router::ClientIdentity::new(cert_der, key.secret_der().to_vec());
        let cfg_mtls = build_grpc_tls_client_config(&info, Some(&identity)).unwrap();
        assert_eq!(cfg_mtls.alpn_protocols, vec![b"h2".to_vec()]);
    }

    // -----------------------------------------------------------------------
    // MIP-0002 Phase 2 (PR 2b) frontend HTTPS & resumption tests
    // -----------------------------------------------------------------------

    fn typed_ca_and_leaf(
        cn: &str,
        ca_alg: &'static rcgen::SignatureAlgorithm,
        leaf_alg: &'static rcgen::SignatureAlgorithm,
        client_auth: bool,
        expired: bool,
    ) -> (String, String, String) {
        use rcgen::{
            BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
            KeyPair,
        };
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, format!("{cn} CA"));
        let ca_key = KeyPair::generate_for(ca_alg).unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_pem = ca_cert.pem();
        let issuer = Issuer::new(ca_params, ca_key);

        let mut leaf = CertificateParams::new(vec![cn.to_string()]).unwrap();
        leaf.distinguished_name
            .push(DnType::CommonName, cn.to_string());
        if expired {
            leaf.not_before = rcgen::date_time_ymd(2020, 1, 1);
            leaf.not_after = rcgen::date_time_ymd(2021, 1, 1);
        }
        leaf.extended_key_usages = vec![if client_auth {
            ExtendedKeyUsagePurpose::ClientAuth
        } else {
            ExtendedKeyUsagePurpose::ServerAuth
        }];
        let leaf_key = KeyPair::generate_for(leaf_alg).unwrap();
        let leaf_cert = leaf.signed_by(&leaf_key, &issuer).unwrap();
        (ca_pem, leaf_cert.pem(), leaf_key.serialize_pem())
    }

    fn p384_leaf_with_p256_intermediate(cn: &str) -> (String, String, String) {
        use rcgen::{
            BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
            KeyPair,
        };
        let mut root_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        root_params
            .distinguished_name
            .push(DnType::CommonName, "P-384 Root CA");
        let root_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let root_cert = root_params.self_signed(&root_key).unwrap();
        let root_issuer = Issuer::new(root_params, root_key);

        let mut inter_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        inter_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        inter_params
            .distinguished_name
            .push(DnType::CommonName, "P-256 Intermediate CA");
        let inter_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let inter_cert = inter_params.signed_by(&inter_key, &root_issuer).unwrap();
        let inter_issuer = Issuer::new(inter_params, inter_key);

        let mut leaf_params = CertificateParams::new(vec![cn.to_string()]).unwrap();
        leaf_params
            .distinguished_name
            .push(DnType::CommonName, cn.to_string());
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &inter_issuer).unwrap();
        (
            root_cert.pem(),
            format!("{}{}", leaf_cert.pem(), inter_cert.pem()),
            leaf_key.serialize_pem(),
        )
    }

    fn compiled_policy(
        enforce: Option<minkgw_types::TlsCryptoRuleSet>,
        audit: Option<minkgw_types::TlsCryptoRuleSet>,
        enforce_digest: &str,
        audit_digest: &str,
    ) -> Arc<crate::tls_policy::CompiledTlsPolicy> {
        Arc::new(
            crate::tls_policy::CompiledTlsPolicy::compile_from_proto(
                &minkgw_types::GatewayTlsCryptoPolicy {
                    gateway_namespace: "infra".to_string(),
                    gateway_name: "gw".to_string(),
                    enforce,
                    audit,
                    enforce_policy_digest: enforce_digest.to_string(),
                    audit_policy_digest: audit_digest.to_string(),
                },
            )
            .unwrap(),
        )
    }

    fn block_alg_rule(alg: &str) -> minkgw_types::TlsCryptoRuleSet {
        minkgw_types::TlsCryptoRuleSet {
            min_tls_version: "TLS1_2".to_string(),
            blocked_key_algorithms: vec![alg.to_string()],
            ..Default::default()
        }
    }

    fn handshake_expect_alert(
        server_config: Arc<ServerConfig>,
        server_ca_pem: &str,
        sni: &str,
    ) -> rustls::Error {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let mut roots = rustls::RootCertStore::empty();
        for c in CertificateDer::pem_slice_iter(server_ca_pem.as_bytes()) {
            roots.add(c.unwrap()).unwrap();
        }
        let client_config = Arc::new(
            rustls::ClientConfig::builder_with_provider(crypto_provider())
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let acceptor = tokio_rustls::TlsAcceptor::from(server_config);
            let connector = tokio_rustls::TlsConnector::from(client_config);
            let name = rustls_pki_types::ServerName::try_from(sni.to_string()).unwrap();
            let server = tokio::spawn(async move { acceptor.accept(server_io).await });
            let client_err = connector.connect(name, client_io).await.unwrap_err();
            let _ = server.await;
            client_err
                .into_inner()
                .and_then(|e| e.downcast::<rustls::Error>().ok())
                .map(|b| *b)
                .expect("expected rustls::Error from peer alert")
        })
    }

    #[test]
    fn bootstrap_cert_is_p384_and_denied_when_p384_is_blocked() {
        let (cert_pem, key_pem) = generate_self_signed_cert().unwrap();
        let ck = load_certified_key_from_pem(&cert_pem, &key_pem).unwrap();
        let info = CertKeyInfo::from_chain_der(&ck.cert).unwrap();
        assert_eq!(info.leaf, minkgw_types::spki::CertKeyAlgorithm::P384);

        let table = PortServerConfigs::with_bootstrap_cert().unwrap();
        let block_p256 = compiled_policy(Some(block_alg_rule("P-256")), None, "d1", "none");
        table
            .install(BTreeMap::from([(
                443,
                PortTls {
                    tls_policy: Some(block_p256),
                    ..Default::default()
                },
            )]))
            .unwrap();
        let cfg_p256_blocked = table.config_for_port(443).unwrap();
        assert!(
            leaf(&cfg_p256_blocked, Some("localhost")).is_some(),
            "P-384 bootstrap cert must remain usable when only P-256 is blocked"
        );

        let block_p384 = compiled_policy(Some(block_alg_rule("P-384")), None, "d2", "none");
        table
            .install(BTreeMap::from([(
                443,
                PortTls {
                    tls_policy: Some(block_p384),
                    ..Default::default()
                },
            )]))
            .unwrap();
        let cfg_p384_blocked = table.config_for_port(443).unwrap();
        assert!(
            leaf(&cfg_p384_blocked, Some("localhost")).is_none(),
            "P-384 bootstrap cert must be denied when enforce blocks P-384"
        );
        let err = handshake_expect_alert(cfg_p384_blocked, &cert_pem, "localhost");
        assert!(
            matches!(
                err,
                rustls::Error::AlertReceived(rustls::AlertDescription::AccessDenied)
            ),
            "expected AccessDenied alert, got {err:?}"
        );
    }

    #[test]
    fn frontend_enforce_blocks_p256_leaf_intermediate_and_server_cert_blocked_without_fallthrough()
    {
        let (p384_ca, wc_cert, wc_key) = typed_ca_and_leaf(
            "*.example.com",
            &rcgen::PKCS_ECDSA_P384_SHA384,
            &rcgen::PKCS_ECDSA_P384_SHA384,
            false,
            false,
        );
        let (_, unnamed_cert, unnamed_key) = typed_ca_and_leaf(
            "other.test",
            &rcgen::PKCS_ECDSA_P384_SHA384,
            &rcgen::PKCS_ECDSA_P384_SHA384,
            false,
            false,
        );
        let (_, p256_leaf_cert, p256_leaf_key) = typed_ca_and_leaf(
            "leaf.example.com",
            &rcgen::PKCS_ECDSA_P256_SHA256,
            &rcgen::PKCS_ECDSA_P256_SHA256,
            false,
            false,
        );
        let (_, p256_inter_chain, p256_inter_key) =
            p384_leaf_with_p256_intermediate("inter.example.com");

        let table = PortServerConfigs::with_bootstrap_cert().unwrap();
        let policy = compiled_policy(Some(block_alg_rule("P-256")), None, "p256blk", "none");
        let certs = BTreeMap::from([
            ("blocked.example.com".to_string(), ServerCert::Blocked),
            (
                "leaf.example.com".to_string(),
                ServerCert::Pair(ListenerCert {
                    cert_pem: p256_leaf_cert,
                    key_pem: p256_leaf_key,
                }),
            ),
            (
                "inter.example.com".to_string(),
                ServerCert::Pair(ListenerCert {
                    cert_pem: p256_inter_chain,
                    key_pem: p256_inter_key,
                }),
            ),
            (
                "*.example.com".to_string(),
                ServerCert::Pair(ListenerCert {
                    cert_pem: wc_cert.clone(),
                    key_pem: wc_key,
                }),
            ),
            (
                String::new(),
                ServerCert::Pair(ListenerCert {
                    cert_pem: unnamed_cert.clone(),
                    key_pem: unnamed_key,
                }),
            ),
        ]);
        table
            .install(BTreeMap::from([(
                443,
                PortTls {
                    certs,
                    fallback: Some(String::new()),
                    client_validation: None,
                    tls_policy: Some(policy),
                },
            )]))
            .unwrap();
        let cfg = table.config_for_port(443).unwrap();

        for denied in [
            "blocked.example.com",
            "leaf.example.com",
            "inter.example.com",
        ] {
            assert_eq!(leaf(&cfg, Some(denied)), None, "{denied} must be denied");
            let err = handshake_expect_alert(Arc::clone(&cfg), &p384_ca, denied);
            assert!(
                matches!(
                    err,
                    rustls::Error::AlertReceived(rustls::AlertDescription::AccessDenied)
                ),
                "{denied}: expected AccessDenied alert, got {err:?}"
            );
        }
        assert_eq!(leaf(&cfg, Some("ok.example.com")), der(&wc_cert));
        assert_eq!(leaf(&cfg, Some("other.test")), der(&unnamed_cert));
    }

    #[test]
    fn frontend_client_validation_allow_valid_only_zero_compliant_anchors_uses_policy_reject_all() {
        let (server_ca, server_cert, server_key) = typed_ca_and_leaf(
            "localhost",
            &rcgen::PKCS_ECDSA_P384_SHA384,
            &rcgen::PKCS_ECDSA_P384_SHA384,
            false,
            false,
        );
        let (p256_ca, p256_client_cert, p256_client_key) = typed_ca_and_leaf(
            "client",
            &rcgen::PKCS_ECDSA_P256_SHA256,
            &rcgen::PKCS_ECDSA_P256_SHA256,
            true,
            false,
        );
        let (_, p384_client_cert, p384_client_key) = typed_ca_and_leaf(
            "client",
            &rcgen::PKCS_ECDSA_P384_SHA384,
            &rcgen::PKCS_ECDSA_P384_SHA384,
            true,
            false,
        );

        let policy = compiled_policy(Some(block_alg_rule("P-256")), None, "d1", "none");
        let verifier = build_client_cert_verifier_with_policy(
            &spec(
                443,
                vec![p256_ca.clone()],
                ClientValidationMode::AllowValidOnly,
            ),
            policy.enforce_frontend.as_ref(),
        );
        assert!(
            !verifier
                .supported_verify_schemes()
                .contains(&rustls::SignatureScheme::ECDSA_NISTP256_SHA256),
            "RejectAllClientCerts must use the policy-filtered provider"
        );

        let _ = reject_all_observer::take_configs(443);
        let table = PortServerConfigs::with_bootstrap_cert().unwrap();
        table
            .install(BTreeMap::from([(
                443,
                PortTls {
                    tls_policy: Some(policy),
                    ..port_tls(
                        Some((&server_cert, &server_key)),
                        Some(spec(
                            443,
                            vec![p256_ca],
                            ClientValidationMode::AllowValidOnly,
                        )),
                    )
                },
            )]))
            .unwrap();
        let observed = reject_all_observer::take_configs(443);
        assert_eq!(
            observed.len(),
            1,
            "zero compliant anchors must record RejectAllClientCerts"
        );
        let cfg = table.config_for_port(443).unwrap();
        assert!(handshake(Arc::clone(&cfg), &server_ca, None).is_err());
        assert!(
            handshake(
                Arc::clone(&cfg),
                &server_ca,
                Some((&p256_client_cert, &p256_client_key))
            )
            .is_err()
        );
        assert!(handshake(cfg, &server_ca, Some((&p384_client_cert, &p384_client_key))).is_err());
    }

    #[test]
    fn frontend_client_validation_allow_insecure_fallback_under_enforce_via_build_port_config() {
        use rcgen::{
            BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
            KeyPair,
        };
        let (server_ca, server_cert, server_key) = typed_ca_and_leaf(
            "localhost",
            &rcgen::PKCS_ECDSA_P384_SHA384,
            &rcgen::PKCS_ECDSA_P384_SHA384,
            false,
            false,
        );
        let (p384_ca, p384_client_cert, p384_client_key) = typed_ca_and_leaf(
            "client-p384",
            &rcgen::PKCS_ECDSA_P384_SHA384,
            &rcgen::PKCS_ECDSA_P384_SHA384,
            true,
            false,
        );
        // Blocked P-256 CA + P-384 leaf signed by that blocked P-256 CA
        let mut p256_ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        p256_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        p256_ca_params
            .distinguished_name
            .push(DnType::CommonName, "Blocked P-256 CA");
        let p256_ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let p256_ca_pem = p256_ca_params.self_signed(&p256_ca_key).unwrap().pem();
        let p256_issuer = Issuer::new(p256_ca_params, p256_ca_key);
        let mut leaf_p384_params = CertificateParams::new(vec!["p384-under-p256".into()]).unwrap();
        leaf_p384_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let leaf_p384_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let leaf_p384_under_p256_pem = leaf_p384_params
            .signed_by(&leaf_p384_key, &p256_issuer)
            .unwrap()
            .pem();
        let leaf_p384_under_p256_key = leaf_p384_key.serialize_pem();

        // Untrusted expired P-256 leaf
        let (_, p256_expired_cert, p256_expired_key) = typed_ca_and_leaf(
            "expired-p256",
            &rcgen::PKCS_ECDSA_P256_SHA256,
            &rcgen::PKCS_ECDSA_P256_SHA256,
            true,
            true,
        );
        // Untrusted P-384 leaf from unknown CA (ordinary trust failure -> fallback allowed)
        let (_, unknown_p384_cert, unknown_p384_key) = typed_ca_and_leaf(
            "unknown-p384",
            &rcgen::PKCS_ECDSA_P384_SHA384,
            &rcgen::PKCS_ECDSA_P384_SHA384,
            true,
            false,
        );

        let policy = compiled_policy(Some(block_alg_rule("P-256")), None, "d-fb", "none");
        let fb_spec = spec(
            443,
            vec![p384_ca, p256_ca_pem],
            ClientValidationMode::AllowInsecureFallback,
        );
        // Outcome 3a: if a non-conforming client actually presents an untrusted expired
        // P-256 leaf, the verifier built for the port MUST reject it before reaching
        // InsecureFallbackVerifier.
        let built_verifier =
            build_client_cert_verifier_with_policy(&fb_spec, policy.enforce_frontend.as_ref());
        let p256_expired_der =
            CertificateDer::from_pem_slice(p256_expired_cert.as_bytes()).unwrap();
        assert!(
            built_verifier
                .verify_client_cert(&p256_expired_der, &[], rustls_pki_types::UnixTime::now())
                .is_err(),
            "presented expired untrusted P-256 client cert must be rejected before InsecureFallbackVerifier"
        );

        let table = PortServerConfigs::with_bootstrap_cert().unwrap();
        table
            .install(BTreeMap::from([(
                443,
                PortTls {
                    tls_policy: Some(policy),
                    ..port_tls(Some((&server_cert, &server_key)), Some(fb_spec))
                },
            )]))
            .unwrap();
        let cfg = table.config_for_port(443).unwrap();

        // Outcome 1: no client cert -> anonymous accepted
        assert_eq!(handshake(Arc::clone(&cfg), &server_ca, None), Ok(false));
        // Outcome 2: compliant client cert -> accepted with cert
        assert_eq!(
            handshake(
                Arc::clone(&cfg),
                &server_ca,
                Some((&p384_client_cert, &p384_client_key))
            ),
            Ok(true)
        );
        // Outcome 3b: a conforming P-256-only rustls client sees P-256 stripped from
        // CertificateRequest, sends no cert, and is accepted strictly as anonymous.
        assert_eq!(
            handshake(
                Arc::clone(&cfg),
                &server_ca,
                Some((&p256_expired_cert, &p256_expired_key))
            ),
            Ok(false),
            "conforming P-256 client must send no cert and be accepted only as anonymous"
        );
        // Outcome 4: P-384 leaf signed by blocked P-256 CA -> REJECTED (unfiltered_anchors check)
        assert!(
            handshake(
                Arc::clone(&cfg),
                &server_ca,
                Some((&leaf_p384_under_p256_pem, &leaf_p384_under_p256_key))
            )
            .is_err(),
            "P-384 leaf signed by blocked P-256 CA must reject instead of downgrading to anonymous"
        );
        // Outcome 5: ordinary trust failure on compliant P-384 key -> accepted via fallback
        assert_eq!(
            handshake(
                cfg,
                &server_ca,
                Some((&unknown_p384_cert, &unknown_p384_key))
            ),
            Ok(true)
        );
    }

    fn handshake_with_client(
        server_config: Arc<ServerConfig>,
        client_config: Arc<rustls::ClientConfig>,
    ) -> Result<Option<rustls::HandshakeKind>, String> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let acceptor = tokio_rustls::TlsAcceptor::from(server_config);
            let connector = tokio_rustls::TlsConnector::from(client_config);
            let name = rustls_pki_types::ServerName::try_from("localhost").unwrap();
            let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
            let server = tokio::spawn(async move {
                let res = async {
                    let mut s = acceptor
                        .accept(server_io)
                        .await
                        .map_err(|e| e.to_string())?;
                    let mut buf = [0u8; 1];
                    tokio::io::AsyncReadExt::read_exact(&mut s, &mut buf)
                        .await
                        .map_err(|e| e.to_string())?;
                    Ok::<_, String>(s.get_ref().1.handshake_kind())
                }
                .await;
                let _ = done_tx.send(());
                res
            });
            let client = tokio::spawn(async move {
                let mut c = connector
                    .connect(name, client_io)
                    .await
                    .map_err(|e| e.to_string())?;
                tokio::io::AsyncWriteExt::write_all(&mut c, b"r")
                    .await
                    .map_err(|e| e.to_string())?;
                // Drain post-handshake NewSessionTicket messages on TLS 1.3.
                let _ = done_rx.await;
                let mut discard = [0u8; 16];
                let _ = tokio::time::timeout(
                    std::time::Duration::from_millis(20),
                    tokio::io::AsyncReadExt::read(&mut c, &mut discard),
                )
                .await;
                Ok::<(), String>(())
            });
            let (sr, cr) = tokio::join!(server, client);
            match (sr.unwrap(), cr.unwrap()) {
                (Ok(kind), _) => Ok(kind),
                (Err(s), Err(c)) => Err(format!("server: {s}; client: {c}")),
                (Err(s), Ok(())) => Err(format!("server: {s}")),
            }
        })
    }

    /// A port that needs a valid client certificate refuses one that has expired,
    /// also from a client that already had a session.
    #[test]
    fn an_expired_client_certificate_cannot_resume_its_session() {
        use rcgen::{
            BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
        };
        use rustls::HandshakeKind::{Full, Resumed};
        use std::time::{Duration, SystemTime};

        #[derive(Debug)]
        struct InAnHour;
        impl rustls::time_provider::TimeProvider for InAnHour {
            fn current_time(&self) -> Option<rustls_pki_types::UnixTime> {
                let now = rustls_pki_types::UnixTime::now().as_secs() + 3600;
                Some(rustls_pki_types::UnixTime::since_unix_epoch(
                    Duration::from_secs(now),
                ))
            }
        }

        let (server_ca, cert, key) = ca_signed_pair("localhost", false);
        let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let client_ca = ca.self_signed(&ca_key).unwrap().pem();
        let mut leaf = CertificateParams::new(vec!["alice".to_string()]).unwrap();
        leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        leaf.not_after = (SystemTime::now() + Duration::from_secs(600)).into();
        let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let leaf = leaf.signed_by(&leaf_key, &Issuer::new(ca, ca_key)).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        for ca in CertificateDer::pem_slice_iter(server_ca.as_bytes()) {
            roots.add(ca.unwrap()).unwrap();
        }

        for (mode, resumes) in [
            (ClientValidationMode::AllowValidOnly, false),
            (ClientValidationMode::AllowInsecureFallback, true),
        ] {
            for version in [&rustls::version::TLS12, &rustls::version::TLS13] {
                let table = PortServerConfigs::with_bootstrap_cert().unwrap();
                let validation = spec(443, vec![client_ca.clone()], mode);
                let tls = port_tls(Some((&cert, &key)), Some(validation));
                table.install(BTreeMap::from([(443, tls)])).unwrap();
                let server = table.config_for_port(443).unwrap();
                let mut later = ServerConfig::clone(&server);
                later.time_provider = Arc::new(InAnHour);
                let client = rustls::ClientConfig::builder_with_provider(crypto_provider())
                    .with_protocol_versions(&[version])
                    .unwrap()
                    .with_root_certificates(roots.clone())
                    .with_client_auth_cert(
                        vec![leaf.der().clone()],
                        rustls_pki_types::PrivateKeyDer::try_from(leaf_key.serialize_der())
                            .unwrap(),
                    )
                    .unwrap();
                let client = Arc::new(client);
                let connect = |server| handshake_with_client(server, client.clone());

                assert_eq!(connect(server.clone()), Ok(Some(Full)));
                let again = if resumes { Resumed } else { Full };
                assert_eq!(connect(server), Ok(Some(again)), "{mode:?} {version:?}");
                let expired = connect(Arc::new(later));
                assert_eq!(
                    expired.is_ok(),
                    resumes,
                    "{mode:?} {version:?}: {expired:?}"
                );
            }
        }
    }

    #[test]
    fn pre_flip_tls12_session_id_and_tls13_ticket_rejected_after_enforce_upgrade_and_resumed_when_unchanged()
     {
        let (server_ca, server_cert, server_key) = typed_ca_and_leaf(
            "localhost",
            &rcgen::PKCS_ECDSA_P384_SHA384,
            &rcgen::PKCS_ECDSA_P384_SHA384,
            false,
            false,
        );
        let audit_only = compiled_policy(None, Some(block_alg_rule("P-256")), "default", "aud1");
        let enforce = compiled_policy(Some(block_alg_rule("P-256")), None, "enf1", "none");

        for (label, version, tls12_mode) in [
            (
                "TLS 1.2 session ID",
                &rustls::version::TLS12,
                rustls::client::Tls12Resumption::SessionIdOnly,
            ),
            (
                "TLS 1.3 ticket",
                &rustls::version::TLS13,
                rustls::client::Tls12Resumption::SessionIdOrTickets,
            ),
        ] {
            let mut roots = rustls::RootCertStore::empty();
            for c in CertificateDer::pem_slice_iter(server_ca.as_bytes()) {
                roots.add(c.unwrap()).unwrap();
            }
            let mut client_cfg = rustls::ClientConfig::builder_with_provider(crypto_provider())
                .with_protocol_versions(&[version])
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
            client_cfg.resumption =
                rustls::client::Resumption::in_memory_sessions(16).tls12_resumption(tls12_mode);
            let client_cfg = Arc::new(client_cfg);

            let table = PortServerConfigs::with_bootstrap_cert().unwrap();
            let make_input = |pol: Arc<crate::tls_policy::CompiledTlsPolicy>| {
                BTreeMap::from([(
                    443,
                    PortTls {
                        tls_policy: Some(pol),
                        ..port_tls(Some((&server_cert, &server_key)), None)
                    },
                )])
            };
            table.install(make_input(Arc::clone(&audit_only))).unwrap();
            let old_cfg = table.config_for_port(443).unwrap();

            // Full handshake #1
            assert_eq!(
                handshake_with_client(Arc::clone(&old_cfg), Arc::clone(&client_cfg)).unwrap(),
                Some(rustls::HandshakeKind::Full),
                "{label}: first handshake should be full"
            );
            // Unchanged policy digest keeps exact ServerConfig and resumes cleanly
            table.install(make_input(Arc::clone(&audit_only))).unwrap();
            assert!(Arc::ptr_eq(&old_cfg, &table.config_for_port(443).unwrap()));
            assert_eq!(
                handshake_with_client(Arc::clone(&old_cfg), Arc::clone(&client_cfg)).unwrap(),
                Some(rustls::HandshakeKind::Resumed),
                "{label}: unchanged policy must allow resumption"
            );

            // Upgrade audit -> enforce: fresh session_storage and ticketer, no resumption!
            table.install(make_input(Arc::clone(&enforce))).unwrap();
            let new_cfg = table.config_for_port(443).unwrap();
            assert!(
                !Arc::ptr_eq(&old_cfg, &new_cfg),
                "{label}: must rebuild ServerConfig"
            );
            assert!(
                !Arc::ptr_eq(&old_cfg.session_storage, &new_cfg.session_storage),
                "{label}: must use fresh session_storage"
            );
            assert!(
                !Arc::ptr_eq(&old_cfg.ticketer, &new_cfg.ticketer),
                "{label}: must use fresh ticketer"
            );
            assert_eq!(
                handshake_with_client(Arc::clone(&new_cfg), Arc::clone(&client_cfg)).unwrap(),
                Some(rustls::HandshakeKind::Full),
                "{label}: pre-flip session must NOT resume across audit -> enforce upgrade"
            );
            // Subsequent handshake under unchanged enforce policy resumes cleanly
            table.install(make_input(Arc::clone(&enforce))).unwrap();
            assert!(Arc::ptr_eq(&new_cfg, &table.config_for_port(443).unwrap()));
            assert_eq!(
                handshake_with_client(new_cfg, client_cfg).unwrap(),
                Some(rustls::HandshakeKind::Resumed),
                "{label}: post-flip unchanged enforce policy should resume"
            );
        }
    }

    /// Generate `(root_ca_pem, leaf_plus_inter_chain_pem, leaf_key_pem)` for a
    /// P-256 leaf bundled with an `id-RSASSA-PSS` RSA-3072 intermediate CA.
    /// (The leaf is signed by `root_ca_pem` because `rustls-webpki 0.103` rejects
    /// `id-RSASSA-PSS` issuer SPKI OIDs during client-side chain verification;
    /// `CertKeyInfo::from_chain_der` still classifies and enforces `min_rsa_bits`
    /// on the bundled intermediate.)
    pub(crate) fn p256_leaf_with_rsassa_pss_3072_intermediate(
        cn: &str,
    ) -> (String, String, String) {
        use std::process::Command;

        let dir = std::env::temp_dir().join(format!(
            "minkgw-pss-inter-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let run = |args: &[&str]| {
            let status = Command::new("openssl")
                .args(args)
                .status()
                .expect("openssl is installed");
            assert!(status.success(), "openssl failed for {args:?}");
        };

        let root_key = dir.join("root.key");
        let root_crt = dir.join("root.crt");
        let inter_key = dir.join("inter.key");
        let inter_csr = dir.join("inter.csr");
        let inter_crt = dir.join("inter.crt");
        let inter_ext = dir.join("inter.ext");
        let leaf_key = dir.join("leaf.key");
        let leaf_csr = dir.join("leaf.csr");
        let leaf_crt = dir.join("leaf.crt");
        let leaf_ext = dir.join("leaf.ext");

        std::fs::write(
            &inter_ext,
            "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n",
        )
        .unwrap();
        std::fs::write(
            &leaf_ext,
            format!(
                "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:{cn}\n"
            ),
        )
        .unwrap();

        run(&[
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-384",
            "-keyout",
            root_key.to_str().unwrap(),
            "-out",
            root_crt.to_str().unwrap(),
            "-days",
            "1",
            "-nodes",
            "-subj",
            "/CN=Test P-384 Root",
        ]);
        run(&[
            "genpkey",
            "-algorithm",
            "RSA-PSS",
            "-pkeyopt",
            "rsa_keygen_bits:3072",
            "-out",
            inter_key.to_str().unwrap(),
        ]);
        run(&[
            "req",
            "-new",
            "-key",
            inter_key.to_str().unwrap(),
            "-out",
            inter_csr.to_str().unwrap(),
            "-subj",
            "/CN=Test RSASSA-PSS 3072 Intermediate",
        ]);
        run(&[
            "x509",
            "-req",
            "-in",
            inter_csr.to_str().unwrap(),
            "-CA",
            root_crt.to_str().unwrap(),
            "-CAkey",
            root_key.to_str().unwrap(),
            "-CAcreateserial",
            "-out",
            inter_crt.to_str().unwrap(),
            "-days",
            "1",
            "-extfile",
            inter_ext.to_str().unwrap(),
        ]);
        run(&[
            "genpkey",
            "-algorithm",
            "EC",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-out",
            leaf_key.to_str().unwrap(),
        ]);
        run(&[
            "req",
            "-new",
            "-key",
            leaf_key.to_str().unwrap(),
            "-out",
            leaf_csr.to_str().unwrap(),
            "-subj",
            &format!("/CN={cn}"),
        ]);
        run(&[
            "x509",
            "-req",
            "-in",
            leaf_csr.to_str().unwrap(),
            "-CA",
            root_crt.to_str().unwrap(),
            "-CAkey",
            root_key.to_str().unwrap(),
            "-CAcreateserial",
            "-out",
            leaf_crt.to_str().unwrap(),
            "-days",
            "1",
            "-extfile",
            leaf_ext.to_str().unwrap(),
        ]);

        let root_pem = std::fs::read_to_string(&root_crt).unwrap();
        let inter_pem = std::fs::read_to_string(&inter_crt).unwrap();
        let leaf_pem = std::fs::read_to_string(&leaf_crt).unwrap();
        let leaf_key_pem = std::fs::read_to_string(&leaf_key).unwrap();
        let _ = std::fs::remove_dir_all(&dir);

        // Sanity: the intermediate SPKI really uses id-RSASSA-PSS (RSA-3072).
        let algs = minkgw_types::spki::inspect_pem_certificates(&inter_pem).unwrap();
        assert_eq!(algs, vec![minkgw_types::spki::CertKeyAlgorithm::Rsa(3072)]);

        (root_pem, format!("{leaf_pem}{inter_pem}"), leaf_key_pem)
    }

    /// Generate `(root_ca_pem, leaf_plus_unclassifiable_inter_pem, leaf_key_pem)`
    /// where the leaf is signed directly by `root_ca_pem` and the bundled extra
    /// intermediate is valid X.509 DER (accepted by `load_certified_key_from_pem`)
    /// with an `id-ecPublicKey` SPKI missing a named curve OID (rejected by
    /// `CertKeyInfo::from_chain_der`).
    pub(crate) fn p256_leaf_with_unclassifiable_intermediate(cn: &str) -> (String, String, String) {
        use rcgen::{
            BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
            KeyPair,
        };
        let mut root_params = CertificateParams::new(Vec::<String>::new()).unwrap();
        root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        root_params
            .distinguished_name
            .push(DnType::CommonName, "P-256 Root CA");
        let root_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let root_cert = root_params.self_signed(&root_key).unwrap();
        let root_issuer = Issuer::new(root_params, root_key);

        let mut leaf_params = CertificateParams::new(vec![cn.to_string()]).unwrap();
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let leaf_key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let leaf_cert = leaf_params.signed_by(&leaf_key, &root_issuer).unwrap();

        // Build a minimal, valid-DER X.509 v1 certificate whose SPKI uses
        // id-ecPublicKey (1.2.840.10045.2.1) with NULL instead of a named curve OID.
        fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            let len = content.len();
            if len < 0x80 {
                out.push(len as u8);
            } else if len <= 0xff {
                out.push(0x81);
                out.push(len as u8);
            } else {
                let [hi, lo] = (len as u16).to_be_bytes();
                out.push(0x82);
                out.push(hi);
                out.push(lo);
            }
            out.extend_from_slice(content);
            out
        }
        let alg_ecdsa_sha256 = der_tlv(
            0x30,
            &der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]),
        );
        let name = der_tlv(
            0x30,
            &der_tlv(
                0x31,
                &der_tlv(
                    0x30,
                    &[
                        der_tlv(0x06, &[0x55, 0x04, 0x03]),
                        der_tlv(0x0c, b"Unclassifiable Inter"),
                    ]
                    .concat(),
                ),
            ),
        );
        let validity = der_tlv(
            0x30,
            &[
                der_tlv(0x17, b"250101000000Z"),
                der_tlv(0x17, b"350101000000Z"),
            ]
            .concat(),
        );
        // id-ecPublicKey with omitted parameters -> classify_parsed_spki rejects.
        let bad_spki = der_tlv(
            0x30,
            &[
                der_tlv(
                    0x30,
                    &der_tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]),
                ),
                der_tlv(0x03, &[0x00, 0x04]),
            ]
            .concat(),
        );
        let tbs = der_tlv(
            0x30,
            &[
                der_tlv(0x02, &[0x01]),
                alg_ecdsa_sha256.clone(),
                name.clone(),
                validity,
                name,
                bad_spki,
            ]
            .concat(),
        );
        let inter_der = der_tlv(
            0x30,
            &[tbs, alg_ecdsa_sha256, der_tlv(0x03, &[0x00, 0x00])].concat(),
        );
        let b64 = {
            const TABLE: &[u8; 64] =
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let mut out = String::new();
            for chunk in inter_der.chunks(3) {
                let b0 = chunk[0] as u32;
                let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
                let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
                let n = (b0 << 16) | (b1 << 8) | b2;
                out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
                out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
                out.push(if chunk.len() > 1 {
                    TABLE[((n >> 6) & 0x3f) as usize] as char
                } else {
                    '='
                });
                out.push(if chunk.len() > 2 {
                    TABLE[(n & 0x3f) as usize] as char
                } else {
                    '='
                });
            }
            out
        };
        let wrapped_inter =
            format!("-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----\n");
        let chain = format!("{}{}", leaf_cert.pem(), wrapped_inter);
        // Must still be accepted by load_certified_key_from_pem while failing CertKeyInfo.
        let ck = load_certified_key_from_pem(&chain, &leaf_key.serialize_pem())
            .expect("load_certified_key_from_pem accepts valid-DER unclassifiable intermediate");
        let err = CertKeyInfo::from_chain_der(&ck.cert)
            .expect_err("CertKeyInfo must fail on EC SPKI missing named curve OID");
        assert!(err.contains("missing named curve OID"), "{err}");
        (root_cert.pem(), chain, leaf_key.serialize_pem())
    }

    #[test]
    fn https_rsassa_pss_3072_intermediate_enforced_by_min_rsa_bits() {
        let (root_ca, chain_pem, key_pem) =
            p256_leaf_with_rsassa_pss_3072_intermediate("localhost");
        let table = PortServerConfigs::with_bootstrap_cert().unwrap();

        let cases = [
            ("no policy", None, true),
            (
                "enforce min_rsa_bits 3072",
                Some(compiled_policy(
                    Some(minkgw_types::TlsCryptoRuleSet {
                        min_tls_version: "TLS1_2".to_string(),
                        min_rsa_bits: 3072,
                        ..Default::default()
                    }),
                    None,
                    "rsa3072",
                    "none",
                )),
                true,
            ),
            (
                "enforce min_rsa_bits 4096",
                Some(compiled_policy(
                    Some(minkgw_types::TlsCryptoRuleSet {
                        min_tls_version: "TLS1_2".to_string(),
                        min_rsa_bits: 4096,
                        ..Default::default()
                    }),
                    None,
                    "rsa4096",
                    "none",
                )),
                false,
            ),
        ];

        for (label, policy, expect_ok) in cases {
            table
                .install(BTreeMap::from([(
                    443,
                    PortTls {
                        tls_policy: policy,
                        ..port_tls(Some((&chain_pem, &key_pem)), None)
                    },
                )]))
                .unwrap();
            let cfg = table.config_for_port(443).unwrap();
            let res = handshake(cfg, &root_ca, None);
            assert_eq!(res.is_ok(), expect_ok, "{label}: {res:?}");
        }
    }

    #[test]
    fn https_unclassifiable_intermediate_served_without_policy_and_denied_under_enforce() {
        let (root_ca, chain_pem, key_pem) = p256_leaf_with_unclassifiable_intermediate("localhost");
        let table = PortServerConfigs::with_bootstrap_cert().unwrap();

        // No policy: serves cleanly even though CertKeyInfo fails on the intermediate.
        table
            .install(BTreeMap::from([(
                443,
                port_tls(Some((&chain_pem, &key_pem)), None),
            )]))
            .unwrap();
        let cfg_none = table.config_for_port(443).unwrap();
        assert_eq!(
            handshake(cfg_none, &root_ca, None),
            Ok(false),
            "no-policy HTTPS listener must serve unclassifiable intermediate"
        );

        // Even permissive enforce policy fails closed on unclassifiable intermediate.
        let permissive = compiled_policy(
            Some(minkgw_types::TlsCryptoRuleSet {
                min_tls_version: "TLS1_2".to_string(),
                ..Default::default()
            }),
            None,
            "perm",
            "none",
        );
        table
            .install(BTreeMap::from([(
                443,
                PortTls {
                    tls_policy: Some(permissive),
                    ..port_tls(Some((&chain_pem, &key_pem)), None)
                },
            )]))
            .unwrap();
        let cfg_enf = table.config_for_port(443).unwrap();
        assert!(
            handshake(cfg_enf, &root_ca, None).is_err(),
            "enforce HTTPS listener must deny unclassifiable intermediate"
        );
    }

    #[test]
    fn backend_tls_for_dial_returns_withheld_flag_only_under_enforced_mtls() {
        let (ca_pem, _) = generate_self_signed_cert().unwrap();
        let (client_cert_pem, client_key_pem) = generate_self_signed_cert().unwrap();
        let pem_to_der = |pem: &str| -> Vec<Vec<u8>> {
            CertificateDer::pem_slice_iter(pem.as_bytes())
                .map(|r| r.unwrap().to_vec())
                .collect()
        };
        let info = crate::router::BackendTlsInfo {
            ca_certs_der: Arc::new(pem_to_der(&ca_pem)),
            hostname: Arc::from("backend.example.com"),
            subject_alt_names: Arc::new(Vec::new()),
            stack: Default::default(),
        };
        let key = PrivateKeyDer::from_pem_slice(client_key_pem.as_bytes()).unwrap();
        let identity = crate::router::ClientIdentity::new(
            pem_to_der(&client_cert_pem),
            key.secret_der().to_vec(),
        );
        let enforce = Arc::new(
            CompiledRuleSet::compile(&minkgw_types::TlsCryptoRuleSet {
                min_tls_version: "TLS1_2".to_string(),
                blocked_key_algorithms: vec!["P-256".to_string()],
                ..Default::default()
            })
            .unwrap(),
        );

        let no_policy =
            build_backend_tls_client_config_for_policy(&info, Some(&identity), None).unwrap();
        assert!(no_policy.for_dial().1.is_none());

        let enforced_no_mtls =
            build_backend_tls_client_config_for_policy(&info, None, Some(&enforce)).unwrap();
        assert!(enforced_no_mtls.for_dial().1.is_none());

        let enforced_mtls =
            build_backend_tls_client_config_for_policy(&info, Some(&identity), Some(&enforce))
                .unwrap();
        let (_, flag1) = enforced_mtls.for_dial();
        let (_, flag2) = enforced_mtls.for_dial();
        let flag1 = flag1.expect("for_dial must return withheld flag under enforced mTLS");
        let flag2 = flag2.expect("for_dial must return fresh withheld flag per dial");
        assert!(
            !Arc::ptr_eq(&flag1, &flag2),
            "each for_dial call must allocate an isolated withheld flag"
        );
    }

    #[test]
    fn port_handshake_client_cert_validates_enforces_policy_under_allow_insecure_fallback() {
        use rcgen::{
            BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer,
            KeyPair,
        };

        let (_, server_cert, server_key) = typed_ca_and_leaf(
            "localhost",
            &rcgen::PKCS_ECDSA_P384_SHA384,
            &rcgen::PKCS_ECDSA_P384_SHA384,
            false,
            false,
        );

        let mint_ca = |cn: &str, alg: &'static rcgen::SignatureAlgorithm| {
            let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params.distinguished_name.push(DnType::CommonName, cn);
            let key = KeyPair::generate_for(alg).unwrap();
            let pem = params.self_signed(&key).unwrap().pem();
            (pem, Issuer::new(params, key))
        };
        let sign_client =
            |cn: &str, alg: &'static rcgen::SignatureAlgorithm, issuer: &Issuer<'_, KeyPair>| {
                let mut params = CertificateParams::new(vec![cn.to_string()]).unwrap();
                params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
                let key = KeyPair::generate_for(alg).unwrap();
                let pem = params.signed_by(&key, issuer).unwrap().pem();
                CertificateDer::pem_slice_iter(pem.as_bytes())
                    .map(|r| r.unwrap())
                    .collect::<Vec<_>>()
            };

        let (p384_ca_pem, p384_issuer) =
            mint_ca("Compliant P-384 CA", &rcgen::PKCS_ECDSA_P384_SHA384);
        let (p256_ca_pem, p256_issuer) =
            mint_ca("Blocked P-256 CA", &rcgen::PKCS_ECDSA_P256_SHA256);
        let (_, untrusted_p384_issuer) =
            mint_ca("Untrusted P-384 CA", &rcgen::PKCS_ECDSA_P384_SHA384);

        let compliant_p384_chain = sign_client("ok", &rcgen::PKCS_ECDSA_P384_SHA384, &p384_issuer);
        let untrusted_p384_chain = sign_client(
            "forged",
            &rcgen::PKCS_ECDSA_P384_SHA384,
            &untrusted_p384_issuer,
        );
        let p256_under_p384_chain =
            sign_client("p256-leaf", &rcgen::PKCS_ECDSA_P256_SHA256, &p384_issuer);
        let p384_under_p256_chain =
            sign_client("under-p256", &rcgen::PKCS_ECDSA_P384_SHA384, &p256_issuer);

        let policy = compiled_policy(Some(block_alg_rule("P-256")), None, "d-ph", "none");
        let table = PortServerConfigs::with_bootstrap_cert().unwrap();
        table
            .install(BTreeMap::from([
                (
                    443,
                    PortTls {
                        tls_policy: Some(Arc::clone(&policy)),
                        ..port_tls(
                            Some((&server_cert, &server_key)),
                            Some(spec(
                                443,
                                vec![p384_ca_pem.clone(), p256_ca_pem.clone()],
                                ClientValidationMode::AllowInsecureFallback,
                            )),
                        )
                    },
                ),
                (
                    8443,
                    PortTls {
                        tls_policy: Some(policy),
                        ..port_tls(
                            Some((&server_cert, &server_key)),
                            Some(spec(
                                8443,
                                vec![p384_ca_pem, p256_ca_pem],
                                ClientValidationMode::AllowValidOnly,
                            )),
                        )
                    },
                ),
            ]))
            .unwrap();

        let fallback = table.handshake_for_port(443).unwrap();
        assert!(fallback.client_cert_validates(&compliant_p384_chain));
        assert!(!fallback.client_cert_validates(&untrusted_p384_chain));
        assert!(!fallback.client_cert_validates(&p256_under_p384_chain));
        assert!(!fallback.client_cert_validates(&p384_under_p256_chain));
        assert!(!fallback.client_cert_validates(&[]));

        let strict = table.handshake_for_port(8443).unwrap();
        assert!(strict.client_cert_validates(&[]));
        assert!(strict.client_cert_validates(&compliant_p384_chain));
    }

    // -----------------------------------------------------------------------
    // MIP-0002 Phase 2 (PR 2c) backend TLS policy tests
    // -----------------------------------------------------------------------

    #[tokio::test]
    async fn backend_policy_unverified_and_verified_roots_block_p256_and_client_spki() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let pem_to_der = |pem: &str| -> Vec<Vec<u8>> {
            CertificateDer::pem_slice_iter(pem.as_bytes())
                .map(|r| r.unwrap().to_vec())
                .collect()
        };
        let (p256_ca_pem, p256_cert_pem, p256_key_pem) = typed_ca_and_leaf(
            "backend.test",
            &rcgen::PKCS_ECDSA_P256_SHA256,
            &rcgen::PKCS_ECDSA_P256_SHA256,
            false,
            false,
        );
        let (p384_ca_pem, p384_cert_pem, p384_key_pem) = typed_ca_and_leaf(
            "backend.test",
            &rcgen::PKCS_ECDSA_P384_SHA384,
            &rcgen::PKCS_ECDSA_P384_SHA384,
            false,
            false,
        );
        let p256_key_der = PrivateKeyDer::from_pem_slice(p256_key_pem.as_bytes())
            .unwrap()
            .secret_der()
            .to_vec();
        let p256_identity =
            crate::router::ClientIdentity::new(pem_to_der(&p256_cert_pem), p256_key_der);

        let policy = compiled_policy(Some(block_alg_rule("P-256")), None, "enf-p256", "none");
        let enforce = policy.enforce_backend.as_ref();

        let p384_info = |sans: Vec<(String, String)>| crate::router::BackendTlsInfo {
            ca_certs_der: Arc::new(pem_to_der(&p384_ca_pem)),
            hostname: Arc::from("backend.test"),
            subject_alt_names: Arc::new(sans),
            stack: Default::default(),
        };
        let p256_info = |sans: Vec<(String, String)>| crate::router::BackendTlsInfo {
            ca_certs_der: Arc::new(pem_to_der(&p256_ca_pem)),
            hostname: Arc::from("backend.test"),
            subject_alt_names: Arc::new(sans),
            stack: Default::default(),
        };

        // 1. P-256 client identity is rejected BEFORE dialing across all 3 modes.
        assert!(
            build_backend_tls_client_config_for_policy(
                &p384_info(vec![]),
                Some(&p256_identity),
                enforce
            )
            .is_err(),
            "BackendTLSPolicy (empty SANs) must reject P-256 client identity"
        );
        assert!(
            build_backend_tls_client_config_for_policy(
                &p384_info(vec![("Hostname".into(), "backend.test".into())]),
                Some(&p256_identity),
                enforce
            )
            .is_err(),
            "BackendTLSPolicy (non-empty SANs) must reject P-256 client identity"
        );
        assert!(
            build_unverified_backend_tls_client_config(Some(&p256_identity), enforce, vec![])
                .is_err(),
            "unverified backend must reject P-256 client identity"
        );
        let mut p384_roots = rustls::RootCertStore::empty();
        for c in CertificateDer::pem_slice_iter(p384_ca_pem.as_bytes()) {
            p384_roots.add(c.unwrap()).unwrap();
        }
        assert!(
            build_verified_roots_backend_tls_client_config(
                &p384_roots,
                Some(&p256_identity),
                enforce,
                vec![]
            )
            .is_err(),
            "verified-roots backend must reject P-256 client identity"
        );

        // 2. BackendTLSPolicy (empty & non-empty SANs) rejects P-256 CA.
        assert!(
            build_backend_tls_client_config_for_policy(&p256_info(vec![]), None, enforce).is_err()
        );
        assert!(
            build_backend_tls_client_config_for_policy(
                &p256_info(vec![("Hostname".into(), "backend.test".into())]),
                None,
                enforce
            )
            .is_err()
        );

        // 3. Unverified (`NoChainCheckVerifier` inside `PolicyServerCertVerifier`)
        // rejects a P-256 server cert and accepts a P-384 server cert.
        let (unverified_cfg, _) =
            build_unverified_backend_tls_client_config(None, enforce, vec![b"http/1.1".to_vec()])
                .unwrap()
                .for_dial();
        let p256_srv = Arc::new(
            build_https_tls_config(Arc::new(SniCertResolver::new(
                Arc::new(load_certified_key_from_pem(&p256_cert_pem, &p256_key_pem).unwrap()),
                BTreeMap::new(),
            )))
            .unwrap(),
        );
        let p384_srv = Arc::new(
            build_https_tls_config(Arc::new(SniCertResolver::new(
                Arc::new(load_certified_key_from_pem(&p384_cert_pem, &p384_key_pem).unwrap()),
                BTreeMap::new(),
            )))
            .unwrap(),
        );
        let handshake_server = |srv_cfg: Arc<ServerConfig>, cli_cfg: Arc<rustls::ClientConfig>| async move {
            let (s, c) = tokio::io::duplex(32 * 1024);
            let acc = tokio_rustls::TlsAcceptor::from(srv_cfg);
            let con = tokio_rustls::TlsConnector::from(cli_cfg);
            let srv_task = tokio::spawn(async move { acc.accept(s).await.is_ok() });
            let cli_ok = con
                .connect(
                    rustls_pki_types::ServerName::try_from("backend.test".to_string()).unwrap(),
                    c,
                )
                .await
                .is_ok();
            let _ = srv_task.await;
            cli_ok
        };
        assert!(
            !handshake_server(Arc::clone(&p256_srv), Arc::clone(&unverified_cfg)).await,
            "unverified backend under enforce must reject P-256 server cert"
        );
        assert!(
            handshake_server(Arc::clone(&p384_srv), unverified_cfg).await,
            "unverified backend under enforce must accept P-384 server cert"
        );

        // 4. Verified-roots rejects a P-256-only root store and accepts P-384.
        let mut p256_roots = rustls::RootCertStore::empty();
        for c in CertificateDer::pem_slice_iter(p256_ca_pem.as_bytes()) {
            p256_roots.add(c.unwrap()).unwrap();
        }
        assert!(
            build_verified_roots_backend_tls_client_config(&p256_roots, None, enforce, vec![])
                .is_err()
        );
        let (verified_roots_cfg, _) =
            build_verified_roots_backend_tls_client_config(&p384_roots, None, enforce, vec![])
                .unwrap()
                .for_dial();
        assert!(
            handshake_server(p384_srv, verified_roots_cfg).await,
            "verified-roots backend under enforce must accept compliant P-384 server"
        );
    }

    #[tokio::test]
    async fn backend_client_identity_withheld_fails_closed_tls12_and_tls13_dial1_and_dial2() {
        use std::sync::atomic::Ordering;

        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let pem_to_der = |pem: &str| -> Vec<Vec<u8>> {
            CertificateDer::pem_slice_iter(pem.as_bytes())
                .map(|r| r.unwrap().to_vec())
                .collect()
        };
        let (srv_ca, srv_cert, srv_key) = typed_ca_and_leaf(
            "backend.test",
            &rcgen::PKCS_ECDSA_P384_SHA384,
            &rcgen::PKCS_ECDSA_P384_SHA384,
            false,
            false,
        );
        let (cli_ca, cli_cert, cli_key) = typed_ca_and_leaf(
            "client.test",
            &rcgen::PKCS_ED25519,
            &rcgen::PKCS_ED25519,
            true,
            false,
        );
        let cli_key_der = PrivateKeyDer::from_pem_slice(cli_key.as_bytes())
            .unwrap()
            .secret_der()
            .to_vec();
        let identity = crate::router::ClientIdentity::new(pem_to_der(&cli_cert), cli_key_der);

        // Policy allows P-384 server verification while restricting signature
        // algorithms to ecdsa_secp384r1_sha384 so the Ed25519 client identity's
        // PolicySigningKey::choose_scheme returns None and sets withheld.
        let rule = minkgw_types::TlsCryptoRuleSet {
            min_tls_version: "TLS1_2".to_string(),
            signature_algorithms: vec!["ecdsa_secp384r1_sha384".to_string()],
            ..Default::default()
        };
        let policy = compiled_policy(Some(rule), None, "enf-p384-sig-only", "none");
        let enforce = policy.enforce_backend.as_ref();

        for (label, proto) in [
            ("TLS 1.2", &rustls::version::TLS12),
            ("TLS 1.3", &rustls::version::TLS13),
        ] {
            // Optional-client-auth server that accepts anonymous connections
            // AND caches sessions / issues TLS 1.3 tickets.
            let mut client_roots = rustls::RootCertStore::empty();
            for c in CertificateDer::pem_slice_iter(cli_ca.as_bytes()) {
                client_roots.add(c.unwrap()).unwrap();
            }
            let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
                Arc::new(client_roots),
                crypto_provider(),
            )
            .allow_unauthenticated()
            .build()
            .unwrap();
            let mut srv_cfg = ServerConfig::builder_with_provider(crypto_provider())
                .with_protocol_versions(&[proto])
                .unwrap()
                .with_client_cert_verifier(verifier)
                .with_single_cert(
                    pem_to_der(&srv_cert)
                        .into_iter()
                        .map(CertificateDer::from)
                        .collect(),
                    PrivateKeyDer::from_pem_slice(srv_key.as_bytes()).unwrap(),
                )
                .unwrap();
            srv_cfg.session_storage = rustls::server::ServerSessionMemoryCache::new(64);
            let srv_cfg = Arc::new(srv_cfg);

            // Use unverified mode so the P-384 server cert passes peer check and
            // we isolate the client_identity_withheld path on both dials.
            let cached = build_unverified_backend_tls_client_config(
                Some(&identity),
                enforce,
                vec![b"http/1.1".to_vec()],
            )
            .unwrap();

            for dial in [1, 2] {
                let (cfg, withheld) = cached.for_dial();
                let withheld = withheld.expect("enforce + client_identity must track withheld");
                let (s, c) = tokio::io::duplex(32 * 1024);
                let acc = tokio_rustls::TlsAcceptor::from(Arc::clone(&srv_cfg));
                let con = tokio_rustls::TlsConnector::from(cfg);
                let srv_task = tokio::spawn(async move { acc.accept(s).await });
                let cli_res = con
                    .connect(
                        rustls_pki_types::ServerName::try_from("backend.test".to_string()).unwrap(),
                        c,
                    )
                    .await;
                let _ = srv_task.await;
                assert!(
                    cli_res.is_ok(),
                    "{label} dial {dial}: optional-client-auth handshake completes before withheld check"
                );
                assert!(
                    withheld.load(Ordering::Acquire),
                    "{label} dial {dial}: client_identity_withheld must be true (resumption disabled)"
                );
            }
        }
        let _ = srv_ca;
    }

    #[tokio::test]
    async fn control_plane_grpc_tls_negotiates_tls13_x25519() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let pem_to_der = |pem: &str| -> Vec<CertificateDer<'static>> {
            CertificateDer::pem_slice_iter(pem.as_bytes())
                .map(|r| r.unwrap().into_owned())
                .collect()
        };
        let (ca_pem, cert_pem, key_pem) = typed_ca_and_leaf(
            "minkgw-controller",
            &rcgen::PKCS_ECDSA_P384_SHA384,
            &rcgen::PKCS_ECDSA_P384_SHA384,
            false,
            false,
        );
        let mut srv_cfg = ServerConfig::builder_with_provider(crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                pem_to_der(&cert_pem),
                PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap(),
            )
            .unwrap();
        srv_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let srv_cfg = Arc::new(srv_cfg);

        let mut roots = rustls::RootCertStore::empty();
        for c in pem_to_der(&ca_pem) {
            roots.add(c).unwrap();
        }
        let mut cli_cfg = rustls::ClientConfig::builder_with_provider(crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        cli_cfg.alpn_protocols = vec![b"h2".to_vec()];
        let cli_cfg = Arc::new(cli_cfg);

        let (s, c) = tokio::io::duplex(32 * 1024);
        let srv_task = tokio::spawn({
            let acc = tokio_rustls::TlsAcceptor::from(srv_cfg);
            async move { acc.accept(s).await.unwrap() }
        });
        let cli = tokio_rustls::TlsConnector::from(cli_cfg)
            .connect(
                rustls_pki_types::ServerName::try_from("minkgw-controller".to_string()).unwrap(),
                c,
            )
            .await
            .unwrap();
        let _srv = srv_task.await.unwrap();
        let conn = cli.get_ref().1;
        assert_eq!(
            conn.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        assert_eq!(conn.alpn_protocol(), Some(b"h2".as_slice()));
        let kx = conn.negotiated_key_exchange_group().unwrap().name();
        assert!(
            matches!(
                kx,
                rustls::NamedGroup::X25519 | rustls::NamedGroup::X25519MLKEM768
            ),
            "expected X25519-based key exchange, got {kx:?}"
        );
    }
}
