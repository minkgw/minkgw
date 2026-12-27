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
use std::sync::{Arc, LazyLock};

use crate::config_receiver::{ClientValidationMode, PortClientValidation, PortTls, ServerCert};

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

/// SNI certificate selection for one HTTPS port.
///
/// The most specific listener that matches decides: the exact hostname, then a
/// wildcard (RFC 6125: `*.example.com` covers exactly one more label), then the
/// listener without a hostname, which is also where a client without SNI
/// starts. `None` there denies the handshake; no less specific listener is
/// consulted. Only a name no listener matches gets the fallback certificate.
pub struct SniCertResolver {
    /// Exact hostname → cert (e.g., "minkgw.example.com")
    exact: ServerNames,
    /// Parent domain → cert (e.g., "example.com" for "*.example.com")
    wildcard: ServerNames,
    /// The listener without a hostname, if it has an entry.
    unnamed: Option<Option<Arc<CertifiedKey>>>,
    fallback: Arc<CertifiedKey>,
}

/// Name → its certificate, `None` to deny the name. Sorted by length, then
/// name: most ports have few hostnames, where a binary search that seldom has
/// to compare the names themselves costs less than hashing the SNI.
struct ServerNames(Vec<(String, Option<Arc<CertifiedKey>>)>);

impl ServerNames {
    fn new(mut names: Vec<(String, Option<Arc<CertifiedKey>>)>) -> Self {
        names.sort_by(|(a, _), (b, _)| Self::order(a, b));
        Self(names)
    }

    fn order(a: &str, b: &str) -> std::cmp::Ordering {
        a.len().cmp(&b.len()).then_with(|| a.cmp(b))
    }

    fn get(&self, name: &str) -> Option<&Option<Arc<CertifiedKey>>> {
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
        mut listeners: BTreeMap<String, Option<Arc<CertifiedKey>>>,
    ) -> Self {
        let unnamed = listeners.remove("");
        let mut exact = Vec::new();
        let mut wildcard = Vec::new();
        for (hostname, key) in listeners {
            match hostname.strip_prefix("*.") {
                Some(parent) => wildcard.push((parent.to_string(), key)),
                None => exact.push((hostname, key)),
            }
        }
        Self {
            exact: ServerNames::new(exact),
            wildcard: ServerNames::new(wildcard),
            unnamed,
            fallback,
        }
    }

    fn select(&self, sni: Option<&str>) -> Option<Arc<CertifiedKey>> {
        match sni
            .and_then(|name| self.named(name))
            .or(self.unnamed.as_ref())
        {
            Some(cert) => cert.clone(),
            None => Some(Arc::clone(&self.fallback)),
        }
    }

    /// The entry of the listener whose hostname matches `name`.
    fn named(&self, name: &str) -> Option<&Option<Arc<CertifiedKey>>> {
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

/// `ServerConfig` builder for the HTTPS listeners: [`crypto_provider`] with
/// TLS 1.2 and TLS 1.3.
fn https_server_config_builder() -> Result<ConfigBuilder<ServerConfig, WantsVerifier>, String> {
    ServerConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS12, &rustls::version::TLS13])
        .map_err(|e| format!("failed to enable TLS 1.2 and 1.3 for the HTTPS listeners: {e}"))
}

/// Finish an HTTPS listener `ServerConfig`: certificates from `resolver`,
/// HTTP/2 and HTTP/1.1 offered over ALPN.
fn finish_https_server_config(
    builder: ConfigBuilder<ServerConfig, WantsServerCert>,
    resolver: Arc<SniCertResolver>,
) -> ServerConfig {
    let mut config = builder.with_cert_resolver(resolver);
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    config
}

/// Build the `ServerConfig` of an HTTPS port that does not ask for client
/// certificates.
pub fn build_https_tls_config(resolver: Arc<SniCertResolver>) -> Result<ServerConfig, String> {
    let builder = https_server_config_builder()?.with_no_client_auth();
    Ok(finish_https_server_config(builder, resolver))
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

/// Build the verifier that accepts exactly the client certificates that are
/// valid under one port's policy.
///
/// The CA bundles are parsed into a `RootCertStore`; certificates that fail to
/// parse are skipped. With no usable trust anchor at all, which is also what
/// the controller sends while every configured CA is missing, no client
/// certificate validates: `AllowValidOnly` then rejects every handshake.
fn build_strict_client_cert_verifier(
    spec: &PortClientValidation,
) -> Arc<dyn rustls::server::danger::ClientCertVerifier> {
    let provider = crypto_provider();
    let mut roots = rustls::RootCertStore::empty();
    for pem in &spec.ca_cert_pems {
        for cert in CertificateDer::pem_slice_iter(pem.as_bytes()) {
            match cert {
                Ok(der) => {
                    if let Err(e) = roots.add(der) {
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
    if roots.is_empty() {
        error!(
            "port {}: client certificate validation has no usable CA certificate; no client certificate will validate",
            spec.port
        );
        RejectAllClientCerts::verifier(provider)
    } else {
        match rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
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
                RejectAllClientCerts::verifier(provider)
            }
        }
    }
}

/// Build the rustls client certificate verifier for the handshakes of one
/// port's policy: [`build_strict_client_cert_verifier`], which
/// `AllowInsecureFallback` wraps so that the handshake completes either way.
pub fn build_client_cert_verifier(
    spec: &PortClientValidation,
) -> Arc<dyn rustls::server::danger::ClientCertVerifier> {
    client_cert_verifier_for(spec.mode, build_strict_client_cert_verifier(spec))
}

fn client_cert_verifier_for(
    mode: ClientValidationMode,
    strict: Arc<dyn rustls::server::danger::ClientCertVerifier>,
) -> Arc<dyn rustls::server::danger::ClientCertVerifier> {
    match mode {
        ClientValidationMode::AllowValidOnly => strict,
        ClientValidationMode::AllowInsecureFallback => {
            Arc::new(InsecureFallbackVerifier { inner: strict })
        }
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
    let builder = https_server_config_builder()?.with_client_cert_verifier(verifier);
    Ok(finish_https_server_config(builder, resolver))
}

/// Build the `ServerConfig` of one HTTPS port: its certificates and its client
/// validation policy together. A hostname whose certificate is blocked or does
/// not load is denied; a port left without any certificate presents `bootstrap`
/// for the other names. Every config starts with resumption state of its own,
/// so no session outlives the policy it was established under. Also returns the
/// earliest expiry among the certificates that loaded.
fn build_port_config(
    port: u16,
    tls: &PortTls,
    bootstrap: &Arc<CertifiedKey>,
) -> Result<(PortHandshake, Option<f64>), String> {
    let listeners: BTreeMap<String, Option<Arc<CertifiedKey>>> = tls
        .certs
        .iter()
        .filter_map(|(hostname, cert)| {
            let key = match cert {
                ServerCert::Missing => return None,
                ServerCert::Blocked => {
                    warn!("HTTPS port {port}: denying hostname '{hostname}': its certificate is blocked");
                    None
                }
                ServerCert::Pair(cert) => {
                    load_certified_key_from_pem(&cert.cert_pem, &cert.key_pem)
                        .map(Arc::new)
                        .inspect_err(|e| {
                            error!("HTTPS port {port}: denying hostname '{hostname}': its certificate cannot be served: {e}");
                        })
                        .ok()
                }
            };
            Some((hostname.clone(), key))
        })
        .collect();
    let expiry = earliest_expiry(listeners.values().flatten().map(Arc::as_ref));
    let fallback = tls
        .fallback
        .as_ref()
        .and_then(|hostname| listeners.get(hostname)?.as_ref())
        .or_else(|| listeners.values().flatten().next())
        .unwrap_or_else(|| {
            warn!("HTTPS port {port}: no certificate, using the self-signed bootstrap certificate");
            bootstrap
        });
    let resolver = Arc::new(SniCertResolver::new(
        Arc::clone(fallback),
        listeners.clone(),
    ));
    let handshake = match &tls.client_validation {
        Some(spec) => {
            let strict = build_strict_client_cert_verifier(spec);
            let verifier = client_cert_verifier_for(spec.mode, Arc::clone(&strict));
            #[cfg(any(test, feature = "test-support"))]
            let observed = Arc::clone(&verifier);
            let config = Arc::new(build_client_auth_tls_config(resolver, verifier)?);
            #[cfg(any(test, feature = "test-support"))]
            reject_all_observer::built(port, &observed, &config);
            PortHandshake {
                config,
                fallback_strict: (spec.mode == ClientValidationMode::AllowInsecureFallback)
                    .then_some(strict),
            }
        }
        None => PortHandshake {
            config: Arc::new(build_https_tls_config(resolver)?),
            fallback_strict: None,
        },
    };
    Ok((handshake, expiry))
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
    table: ArcSwap<PortTable>,
    /// Makes [`Self::install`] fail, which no input can.
    #[cfg(test)]
    pub(crate) fail_install: std::sync::atomic::AtomicBool,
}

/// Configs and the inputs they were built from, published together.
#[derive(Default)]
struct PortTable {
    inputs: BTreeMap<u16, PortTls>,
    configs: hashbrown::HashMap<u16, PortHandshake>,
    /// Earliest expiry among the loaded certificates, bootstrap excluded.
    cert_expiry: Option<f64>,
}

impl PortServerConfigs {
    /// An empty table; `bootstrap` is what ports without a certificate present.
    pub fn new(bootstrap: CertifiedKey) -> Self {
        Self {
            bootstrap: Arc::new(bootstrap),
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

    /// Make the table serve exactly the ports in `inputs`. Unchanged inputs
    /// keep the installed configs and their session caches; otherwise every
    /// port is rebuilt and the table replaced in one store. On error the
    /// installed table stays.
    pub fn install(&self, inputs: BTreeMap<u16, PortTls>) -> Result<(), String> {
        if self.table.load().inputs == inputs {
            return Ok(());
        }
        #[cfg(test)]
        if self.fail_install.load(std::sync::atomic::Ordering::SeqCst) {
            return Err("injected failure".to_string());
        }
        let mut configs = hashbrown::HashMap::with_capacity(inputs.len());
        let mut cert_expiry: Option<f64> = None;
        for (port, tls) in &inputs {
            let (handshake, expiry) = build_port_config(*port, tls, &self.bootstrap)?;
            configs.insert(*port, handshake);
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
            configs,
            cert_expiry,
        }));
        Ok(())
    }

    /// The config for connections that arrived on `port`; `None` when it is
    /// not an active HTTPS port.
    pub fn config_for_port(&self, port: u16) -> Option<Arc<ServerConfig>> {
        self.handshake_for_port(port).map(|h| h.config)
    }

    /// Like [`Self::config_for_port`], with what tells a valid client
    /// certificate from one that the handshake only let through.
    pub fn handshake_for_port(&self, port: u16) -> Option<PortHandshake> {
        self.table.load().configs.get(&port).cloned()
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

/// Generate a self-signed TLS certificate: the placeholder an HTTPS port
/// presents while its listeners have no certificate.
///
/// Returns (cert_pem, key_pem) as strings.
pub fn generate_self_signed_cert() -> Result<(String, String), Box<dyn std::error::Error>> {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])?;
    let cert_pem = cert.cert.pem();
    let key_pem = cert.signing_key.serialize_pem();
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

/// Build a `rustls::ClientConfig` for originating TLS to a backend governed by
/// a valid `BackendTLSPolicy` (`info`) and optional Gateway backend mTLS
/// `client_identity`. Fails closed (returns `Err`) if no usable CA certificate
/// is present or if verifier/client-auth construction fails.
pub fn build_backend_tls_client_config(
    info: &crate::router::BackendTlsInfo,
    client_identity: Option<&crate::router::ClientIdentity>,
) -> Result<Arc<rustls::ClientConfig>, String> {
    let provider = crypto_provider();
    let mut roots = rustls::RootCertStore::empty();
    for der in info.ca_certs_der.iter() {
        let cert = rustls_pki_types::CertificateDer::from(der.clone());
        if let Err(e) = roots.add(cert) {
            error!(
                "BackendTLSPolicy ({}): skipping invalid CA trust anchor: {e}",
                info.hostname
            );
        }
    }
    if roots.is_empty() {
        return Err(format!(
            "BackendTLSPolicy ({}) has no usable CA trust anchors",
            info.hostname
        ));
    }

    let base = rustls::ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("failed to configure TLS protocol versions: {e}"))?;

    let with_verifier = if info.subject_alt_names.is_empty() {
        base.with_root_certificates(Arc::new(roots))
    } else {
        let delegate =
            rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()
                .map_err(|e| format!("failed to build WebPKI server verifier: {e}"))?;
        let verifier = Arc::new(SanCheckingVerifier::new(
            delegate,
            Arc::clone(&info.subject_alt_names),
        ));
        base.dangerous().with_custom_certificate_verifier(verifier)
    };

    let client_config = match client_identity {
        Some(id) => {
            let cert_chain: Vec<rustls_pki_types::CertificateDer<'static>> = id
                .cert_chain_der
                .iter()
                .map(|d| rustls_pki_types::CertificateDer::from(d.clone()))
                .collect();
            let private_key = rustls_pki_types::PrivateKeyDer::try_from(id.key_der.clone())
                .map_err(|e| format!("invalid Gateway backend client private key: {e}"))?;
            with_verifier
                .with_client_auth_cert(cert_chain, private_key)
                .map_err(|e| format!("failed to attach Gateway backend client certificate: {e}"))?
        }
        None => with_verifier.with_no_client_auth(),
    };

    Ok(Arc::new(client_config))
}

/// Build an HTTP/1.1 `rustls::ClientConfig` for fire-and-forget `RequestMirror`
/// connections governed by a valid `BackendTLSPolicy` (`info`) and optional
/// Gateway backend mTLS `client_identity`. Cached per snapshot on
/// [`crate::router::ProxySnapshot`] so mirrored requests never rebuild trust
/// roots or client credentials on the primary request path.
pub fn build_mirror_tls_client_config(
    info: &crate::router::BackendTlsInfo,
    client_identity: Option<&crate::router::ClientIdentity>,
) -> Result<Arc<rustls::ClientConfig>, String> {
    let mut cfg = Arc::unwrap_or_clone(build_backend_tls_client_config(info, client_identity)?);
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

/// Build an HTTP/2 (`h2`) `rustls::ClientConfig` for gRPC `ext_authz` connections
/// governed by a valid `BackendTLSPolicy` (`info`) and optional Gateway backend
/// mTLS `client_identity`.
pub fn build_grpc_tls_client_config(
    info: &crate::router::BackendTlsInfo,
    client_identity: Option<&crate::router::ClientIdentity>,
) -> Result<Arc<rustls::ClientConfig>, String> {
    let mut cfg = Arc::unwrap_or_clone(build_backend_tls_client_config(info, client_identity)?);
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Ok(Arc::new(cfg))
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
        let ca_key = KeyPair::generate().unwrap();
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
        let leaf_key = KeyPair::generate().unwrap();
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
        assert_eq!(accepted.client_hello().server_name(), sni);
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
}
