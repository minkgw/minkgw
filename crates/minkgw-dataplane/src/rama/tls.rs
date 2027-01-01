//! Rama's view of the core's TLS material: the per-port frontend
//! `ServerConfig` chooser, and the upstream trust, identity and SAN verifier a
//! BackendTLSPolicy asks for.

use std::hash::{Hash, Hasher};
use std::sync::{Arc, OnceLock};

use log::debug;
use rama::Service;
use rama::crypto::pki_types::CertificateDer;
use rama::error::BoxError;
use rama::extensions::ExtensionsRef;
use rama::net::stream::SocketInfo;
use rama::tcp::TcpStream;
use rama::tls::client::NegotiatedTlsParameters;
use rama::tls::rustls::server::{
    DynamicConfigProvider, RustlsServerConfigExt, TlsAcceptorService, TlsStream,
};
use rama::tls::server::TlsServerConfig;
use rustls::ServerConfig;

use minkgw_dataplane_core::ext_authz::url_encode_cert_der_as_pem;
use minkgw_dataplane_core::router::{BackendTlsInfo, ClientIdentity};
use minkgw_dataplane_core::tls::{PortHandshake, PortServerConfigs, limit_handshake};

use std::net::IpAddr;

use minkgw_dataplane_core::tls::SniLookupResult;
use minkgw_dataplane_core::tls_compliance::{
    ClientHelloSummary, ComplianceAction, ComplianceEvent, StalePolicyEpoch, StalePolicyGuard,
    TlsComplianceRecorder, TlsDirection, ViolationReason, algorithm_label,
    attribute_frontend_handshake_error, classify_client_hello, evaluate_client_hello_audit,
    frontend_policy_rejection_violation, kx_group_label, protocol_version_label,
};
use minkgw_dataplane_core::tls_policy::{CertKeyInfo, CompiledRuleSet};

/// Verified frontend leaf client certificate encoded as Envoy URL-escaped PEM.
#[derive(Clone, Debug)]
pub struct FrontendClientCert(pub Arc<str>);

impl rama::extensions::Extension for FrontendClientCert {}

/// Stale-policy RAII guard attached to frontend HTTPS connections so upgraded
/// WebSocket tasks can extend its lifetime until `copy_upgraded` exits.
#[derive(Clone)]
pub struct FrontendStalePolicyGuard(#[allow(dead_code)] pub Arc<StalePolicyGuard>);

impl std::fmt::Debug for FrontendStalePolicyGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FrontendStalePolicyGuard")
    }
}

impl rama::extensions::Extension for FrontendStalePolicyGuard {}

struct ClientHelloCapture {
    summary: ClientHelloSummary,
    enforce: Option<Arc<CompiledRuleSet>>,
    audit: Option<Arc<CompiledRuleSet>>,
    enforce_epoch: Option<Arc<StalePolicyEpoch>>,
    sni_lookup: SniLookupResult,
}

/// Terminates TLS with the `ServerConfig` the core holds for the port the
/// connection arrived on (certificates and client validation are per port) and
/// refuses connections to any other port. The handshake must finish within
/// `TLS_HANDSHAKE_TIMEOUT`. Stores the ClientHello so the
/// request path can read the SNI.
#[derive(Clone)]
pub struct PortTlsAcceptor<S> {
    tls: Arc<PortServerConfigs>,
    inner: S,
}

impl<S> PortTlsAcceptor<S> {
    pub fn new(tls: Arc<PortServerConfigs>, inner: S) -> Self {
        Self { tls, inner }
    }
}

struct HandshakeTelemetry {
    recorder: Arc<TlsComplianceRecorder>,
    capture: Arc<OnceLock<ClientHelloCapture>>,
    port: Option<u16>,
    peer_ip: Option<IpAddr>,
}

fn record_frontend_audit_on_accept(
    tel: &HandshakeTelemetry,
    protocol_version: Option<rustls::ProtocolVersion>,
    kx_group: Option<rustls::NamedGroup>,
    signing_callback_ran: bool,
) {
    let Some(captured) = tel.capture.get() else {
        return;
    };
    let Some(audit) = captured.audit.as_deref() else {
        return;
    };
    let tls_ver_label = protocol_version.map(protocol_version_label);
    let kx_label = kx_group.map(kx_group_label);
    let mut emitted_tls_version = false;

    let mut summary = captured.summary.clone();
    if let Some(ver) = protocol_version {
        summary.offers_tls13 = ver == rustls::ProtocolVersion::TLSv1_3;
    }
    let resolved_leaf_key = match &captured.sni_lookup {
        SniLookupResult::Cert(info) => Some(&info.leaf),
        _ => None,
    };

    for (reason, alg) in evaluate_client_hello_audit(&summary, audit, resolved_leaf_key) {
        if signing_callback_ran && reason == ViolationReason::SignatureScheme {
            // `PolicySigningKey::choose_scheme` owns signature_scheme auditing
            // on full handshakes; avoid double-counting here.
            continue;
        }
        if reason == ViolationReason::TlsVersion {
            emitted_tls_version = true;
        }
        let mut ev = ComplianceEvent::new(
            TlsDirection::Frontend,
            ComplianceAction::Audited,
            reason,
            alg,
        );
        ev.listener_port = tel.port;
        ev.sni = captured.summary.sni.clone();
        ev.peer_ip = tel.peer_ip;
        ev.tls_version = tls_ver_label;
        ev.kx_group = kx_label;
        tel.recorder.record_violation(&ev);
    }

    if !emitted_tls_version
        && protocol_version
            .is_some_and(|v| !audit.protocol_versions.iter().any(|pv| pv.version == v))
    {
        let ver_label = tls_ver_label.unwrap_or("TLSv1.2");
        let mut ev = ComplianceEvent::new(
            TlsDirection::Frontend,
            ComplianceAction::Audited,
            ViolationReason::TlsVersion,
            ver_label,
        );
        ev.listener_port = tel.port;
        ev.sni = captured.summary.sni.clone();
        ev.peer_ip = tel.peer_ip;
        ev.tls_version = tls_ver_label;
        ev.kx_group = kx_label;
        tel.recorder.record_violation(&ev);
    }

    if let SniLookupResult::Cert(info) = &captured.sni_lookup {
        record_served_cert_audit(
            info,
            audit,
            tel,
            &captured.summary.sni,
            tls_ver_label,
            kx_label,
        );
    }
}

fn record_served_cert_audit(
    info: &CertKeyInfo,
    audit: &CompiledRuleSet,
    tel: &HandshakeTelemetry,
    sni: &Option<String>,
    tls_ver_label: Option<&'static str>,
    kx_label: Option<&'static str>,
) {
    if audit.blocks_key(&info.leaf).is_some() {
        let mut ev = ComplianceEvent::new(
            TlsDirection::Frontend,
            ComplianceAction::Audited,
            ViolationReason::ServerCertKey,
            algorithm_label(&info.leaf),
        );
        ev.listener_port = tel.port;
        ev.sni = sni.clone();
        ev.peer_ip = tel.peer_ip;
        ev.tls_version = tls_ver_label;
        ev.kx_group = kx_label;
        tel.recorder.record_violation(&ev);
    }
    for inter in &info.intermediates {
        if audit.blocks_key(inter).is_some() {
            let mut ev = ComplianceEvent::new(
                TlsDirection::Frontend,
                ComplianceAction::Audited,
                ViolationReason::ServerCertKey,
                algorithm_label(inter),
            );
            ev.listener_port = tel.port;
            ev.sni = sni.clone();
            ev.peer_ip = tel.peer_ip;
            ev.tls_version = tls_ver_label;
            ev.kx_group = kx_label;
            tel.recorder.record_violation(&ev);
        }
    }
}

fn record_frontend_handshake_error(
    tel: &HandshakeTelemetry,
    err: &(dyn std::error::Error + 'static),
) {
    let captured = tel.capture.get();
    let sni_blocked = captured.is_some_and(|c| {
        matches!(
            c.sni_lookup,
            SniLookupResult::PolicyBlocked(_) | SniLookupResult::Malformed
        )
    });
    let reason = attribute_frontend_handshake_error(
        err,
        captured.map(|c| &c.summary),
        captured.and_then(|c| c.enforce.as_deref()),
        sni_blocked,
    );
    tel.recorder
        .record_handshake_failure(TlsDirection::Frontend, reason);

    let Some(captured) = captured else {
        return;
    };
    let sni = captured.summary.sni.clone();
    match &captured.sni_lookup {
        SniLookupResult::PolicyBlocked(alg) => {
            let mut ev = ComplianceEvent::new(
                TlsDirection::Frontend,
                ComplianceAction::Rejected,
                ViolationReason::ServerCertKey,
                alg.unwrap_or("other"),
            );
            ev.listener_port = tel.port;
            ev.sni = sni;
            ev.peer_ip = tel.peer_ip;
            tel.recorder.record_violation(&ev);
            return;
        }
        // Policy-free malformed / blocked schema 5.0.0 tombstone: count failure only.
        SniLookupResult::Malformed => return,
        SniLookupResult::Cert(_) | SniLookupResult::None => {}
    }

    if captured.enforce.is_some()
        && let Some((vreason, alg)) = frontend_policy_rejection_violation(
            err,
            reason,
            Some(&captured.summary),
            captured.enforce.as_deref(),
        )
    {
        let mut ev = ComplianceEvent::new(
            TlsDirection::Frontend,
            ComplianceAction::Rejected,
            vreason,
            alg,
        );
        ev.listener_port = tel.port;
        ev.sni = sni;
        ev.peer_ip = tel.peer_ip;
        tel.recorder.record_violation(&ev);
    }
}

/// A client's connection after its TLS handshake. Boxed, because every layer
/// that it passes through on the way to the HTTP server stores it in its future.
pub(super) type ClientStream = Box<TlsStream<TcpStream>>;

/// Passes the client's certificate on to the request path, if the handshake
/// got one that validates under the policy of `handshake`.
#[derive(Clone)]
struct PeerCertExtractor<S> {
    inner: S,
    /// What the handshake ran with; without it no certificate is passed on.
    handshake: Option<PortHandshake>,
    telemetry: Option<Arc<HandshakeTelemetry>>,
}

impl<S> PeerCertExtractor<S> {
    /// Adds what the handshake of `stream` showed to its extensions. The guard
    /// counts the connection for as long as it is held.
    fn inspect(
        &self,
        stream: TlsStream<TcpStream>,
    ) -> (ClientStream, Option<Arc<StalePolicyGuard>>) {
        let raw: rama::tls::rustls::dep::tokio_rustls::server::TlsStream<TcpStream> = stream.into();
        let (peer_certs, ver, kx, cs, handshake_kind) = {
            let conn = raw.get_ref().1;
            let certs = conn
                .peer_certificates()
                .filter(|certs| !certs.is_empty())
                .filter(|certs| {
                    let valid = self
                        .handshake
                        .as_ref()
                        .is_some_and(|h| h.client_cert_validates(certs));
                    if !valid {
                        debug!("rama: not passing on a client certificate that did not validate");
                    }
                    valid
                })
                .map(|certs| {
                    certs
                        .iter()
                        .map(|c| c.clone().into_owned())
                        .collect::<Vec<CertificateDer<'static>>>()
                });
            (
                certs,
                conn.protocol_version(),
                conn.negotiated_key_exchange_group().map(|g| g.name()),
                conn.negotiated_cipher_suite().map(|c| c.suite()),
                conn.handshake_kind(),
            )
        };
        let signing_callback_ran = matches!(
            handshake_kind,
            Some(rustls::HandshakeKind::Full | rustls::HandshakeKind::FullWithHelloRetryRequest)
        );
        let stream = TlsStream::new(raw);
        let stale_guard = self.telemetry.as_ref().map(|tel| {
            tel.recorder
                .record_handshake_success_opt(TlsDirection::Frontend, ver, kx, cs);
            record_frontend_audit_on_accept(tel, ver, kx, signing_callback_ran);
            let guard = Arc::new(
                tel.capture
                    .get()
                    .and_then(|c| c.enforce_epoch.as_ref())
                    .map(StalePolicyEpoch::acquire)
                    .unwrap_or_else(|| tel.recorder.track_connection(TlsDirection::Frontend)),
            );
            stream
                .extensions()
                .insert(FrontendStalePolicyGuard(Arc::clone(&guard)));
            guard
        });
        if let Some(certs) = peer_certs {
            let encoded = url_encode_cert_der_as_pem(certs[0].as_ref());
            stream
                .extensions()
                .insert(FrontendClientCert(Arc::from(encoded)));
            if let Some(mut params) = stream
                .extensions()
                .get_ref::<NegotiatedTlsParameters>()
                .cloned()
            {
                params.peer_certificate_chain = Some(certs);
                stream.extensions().insert(params);
            }
        }
        (Box::new(stream), stale_guard)
    }
}

impl<S> Service<ClientStream> for PeerCertExtractor<S>
where
    S: Service<ClientStream, Error: Into<BoxError>> + Clone,
{
    type Output = S::Output;
    type Error = BoxError;

    async fn serve(&self, stream: ClientStream) -> Result<Self::Output, Self::Error> {
        let (stream, _stale_guard) = self.inspect(*stream);
        self.inner.serve(stream).await.map_err(Into::into)
    }
}

/// Ends Rama's acceptor once the handshake is done, so that the time limit
/// covers the handshake and not the requests.
struct Handshaken;

impl Service<TlsStream<TcpStream>> for Handshaken {
    type Output = ClientStream;
    type Error = BoxError;

    async fn serve(&self, stream: TlsStream<TcpStream>) -> Result<Self::Output, Self::Error> {
        Ok(Box::new(stream))
    }
}

impl<S> Service<TcpStream> for PortTlsAcceptor<S>
where
    S: Service<ClientStream, Error: Into<BoxError>> + Clone,
{
    type Output = S::Output;
    type Error = BoxError;

    async fn serve(&self, stream: TcpStream) -> Result<Self::Output, Self::Error> {
        let sock = stream.extensions().get_ref::<SocketInfo>();
        let port = sock.and_then(|s| s.local_addr()).map(|a| a.port);
        let peer_ip = sock.map(|s| s.peer_addr().ip_addr);
        let selected = Arc::new(OnceLock::new());
        let telemetry = self.tls.compliance_recorder().map(|rec| {
            Arc::new(HandshakeTelemetry {
                recorder: Arc::clone(rec),
                capture: Arc::new(OnceLock::new()),
                port,
                peer_ip,
            })
        });
        let capture = telemetry.as_ref().map(|t| Arc::clone(&t.capture));
        let provider = PortConfig {
            tls: Arc::clone(&self.tls),
            port,
            selected: Arc::clone(&selected),
            capture,
        };
        let tls_config = TlsServerConfig::new().with_dynamic_config(Arc::new(provider));
        let acceptor = TlsAcceptorService::new(tls_config, Handshaken, true);
        // Boxed, so that the connection does not keep the memory of its handshake.
        let handshake = Box::pin(limit_handshake("client", acceptor.serve(stream)));
        let stream = match handshake.await {
            Ok(s) => s,
            Err(e) => {
                debug!("rama: TLS handshake failed: {e}");
                if let Some(tel) = telemetry.as_ref() {
                    record_frontend_handshake_error(tel, e.as_ref());
                }
                return Err(e);
            }
        };
        PeerCertExtractor {
            inner: self.inner.clone(),
            handshake: selected.get().cloned(),
            telemetry,
        }
        .serve(stream)
        .await
    }
}

/// Looks up the config for the local port when Rama has read the ClientHello,
/// not when the connection was accepted: the listener may have been withdrawn
/// in between, and an error here ends the connection before HTTP.
struct PortConfig {
    tls: Arc<PortServerConfigs>,
    port: Option<u16>,
    /// What the handshake of this connection runs with, once chosen.
    selected: Arc<OnceLock<PortHandshake>>,
    capture: Option<Arc<OnceLock<ClientHelloCapture>>>,
}

#[cfg(test)]
thread_local! {
    /// The config of each handshake that ran on this thread.
    pub(super) static SELECTED: std::cell::RefCell<Vec<Arc<ServerConfig>>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

impl DynamicConfigProvider for PortConfig {
    async fn get_config(
        &self,
        client_hello: rustls::server::ClientHello<'_>,
    ) -> Result<Arc<ServerConfig>, BoxError> {
        let entry = self.port.and_then(|port| self.tls.entry_for_port(port));
        if let (Some(entry), Some(capture)) = (&entry, &self.capture) {
            let summary = classify_client_hello(&client_hello);
            let sni_lookup = entry.resolver.lookup_entry(client_hello.server_name());
            let _ = capture.set(ClientHelloCapture {
                summary,
                enforce: entry.enforce.clone(),
                audit: entry.audit.clone(),
                enforce_epoch: entry.enforce_epoch.clone(),
                sni_lookup,
            });
        }
        let config = entry.as_ref().map(|e| Arc::clone(&e.handshake.config));
        if let Some(entry) = entry {
            // One handshake per connection: a second value would be another's.
            let _ = self.selected.set(entry.handshake);
        }
        #[cfg(test)]
        if let Some(config) = &config {
            SELECTED.with_borrow_mut(|selected| selected.push(Arc::clone(config)));
        }
        config.ok_or_else(|| {
            debug!(
                "rama: refusing TLS handshake: local port {:?} is not an active HTTPS port",
                self.port
            );
            BoxError::from("local port is not an active HTTPS port")
        })
    }
}

struct BackendTlsKey(u64);

/// Cached content hash for a [`BackendTlsInfo`] (`ca_certs_der`, `hostname`,
/// `subject_alt_names`) so pooled connections verified under one policy never
/// serve another without re-hashing on every request.
pub fn backend_tls_key(info: &BackendTlsInfo) -> u64 {
    info.stack
        .get_or_init(|| {
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            for der in info.ca_certs_der.iter() {
                der.hash(&mut hasher);
            }
            info.hostname.hash(&mut hasher);
            info.subject_alt_names.hash(&mut hasher);
            BackendTlsKey(hasher.finish())
        })
        .0
}

struct ClientIdentityKey(u64);

/// Cached content hash for a [`ClientIdentity`] so connections authenticated
/// with one client certificate never serve another, following certificate
/// content rather than allocation address.
pub fn client_identity_key(identity: &ClientIdentity) -> u64 {
    identity
        .stack
        .get_or_init(|| {
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            identity.cert_chain_der.hash(&mut hasher);
            identity.key_der.hash(&mut hasher);
            ClientIdentityKey(hasher.finish())
        })
        .0
}

#[cfg(test)]
mod tests {
    use super::*;
    use minkgw_dataplane_core::tls::{
        TLS_HANDSHAKE_TIMEOUT, crypto_provider, generate_self_signed_cert, san_matches,
    };
    use rustls::RootCertStore;
    use rustls::pki_types::PrivateKeyDer;
    use rustls::pki_types::pem::PemObject;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::super::frontend_tls_tests::{accepted_on_443, tls_table_443};

    fn self_signed_der() -> (Vec<Vec<u8>>, Vec<u8>) {
        let (cert_pem, key_pem) = generate_self_signed_cert().unwrap();
        let chain = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
            .map(|c| c.unwrap().to_vec())
            .collect();
        let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
            .unwrap()
            .secret_der()
            .to_vec();
        (chain, key)
    }

    #[test]
    fn san_check_matches_the_generated_localhost_name_only() {
        let (chain, _) = self_signed_der();
        assert!(san_matches(
            &chain[0],
            &[("Hostname".into(), "localhost".into())]
        ));
        assert!(!san_matches(
            &chain[0],
            &[("Hostname".into(), "other".into())]
        ));
        assert!(
            !san_matches(&chain[0], &[("URI".into(), "localhost".into())]),
            "type must match too"
        );
        assert!(!san_matches(
            b"not a cert",
            &[("Hostname".into(), "localhost".into())]
        ));
    }

    #[test]
    fn upstream_tls_keys_are_cached_and_keyed_by_policy_content() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let (chain, key) = self_signed_der();
        let a = BackendTlsInfo {
            ca_certs_der: Arc::new(chain.clone()),
            hostname: Arc::from("svc"),
            subject_alt_names: Arc::new(vec![("Hostname".into(), "svc".into())]),
            stack: Default::default(),
        };
        let b = BackendTlsInfo {
            ca_certs_der: Arc::new(chain.clone()),
            hostname: Arc::from("svc"),
            subject_alt_names: Arc::new(vec![]),
            stack: Default::default(),
        };
        let vc_host = BackendTlsInfo {
            ca_certs_der: Arc::new(chain.clone()),
            hostname: Arc::from("other.example.com"),
            subject_alt_names: Arc::new(vec![]),
            stack: Default::default(),
        };
        let ka = backend_tls_key(&a);
        assert_eq!(ka, backend_tls_key(&a));
        let kb = backend_tls_key(&b);
        assert_ne!(
            ka, kb,
            "different SAN requirements never share a pooled connection"
        );
        let kc = backend_tls_key(&vc_host);
        assert_ne!(
            kb, kc,
            "different SNI hostnames never share a pooled connection"
        );

        let id = ClientIdentity::new(chain, key);
        let kid = client_identity_key(&id);
        assert_eq!(kid, client_identity_key(&id));
    }

    /// `PortTlsAcceptor` in front of `inner`, serving a fresh connection on
    /// port 443, and the client's end of it.
    async fn accepting<S>(
        cert: &(String, String),
        inner: S,
    ) -> (
        tokio::net::TcpStream,
        tokio::task::JoinHandle<Result<S::Output, BoxError>>,
    )
    where
        S: Service<ClientStream, Error: Into<BoxError>> + Clone,
    {
        let table = tls_table_443((&cert.0, &cert.1), None);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, _) = listener.accept().await.unwrap();
        let acceptor = PortTlsAcceptor::new(table, inner);
        let served = tokio::spawn(async move { acceptor.serve(accepted_on_443(server)).await });
        (client, served)
    }

    fn never_reached() -> impl Service<ClientStream, Output = (), Error = BoxError> + Clone {
        rama::service::service_fn(|_: ClientStream| async {
            panic!("the handshake never completes")
        })
    }

    /// A client config that trusts the certificate in `trust`, if any.
    fn client_config(trust: Option<&str>) -> Arc<rustls::ClientConfig> {
        let mut roots = RootCertStore::empty();
        if let Some(pem) = trust {
            roots
                .add(CertificateDer::from_pem_slice(pem.as_bytes()).unwrap())
                .unwrap();
        }
        let config = rustls::ClientConfig::builder_with_provider(crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        Arc::new(config)
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_client_is_dropped_at_the_handshake_limit() {
        let (_client, served) =
            accepting(&generate_self_signed_cert().unwrap(), never_reached()).await;
        // Nothing else has a timer, so the paused clock moves only to this
        // limit or to the outer one.
        let start = tokio::time::Instant::now();
        let ended = tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT * 2, served)
            .await
            .expect("still open after the limit");
        assert!(ended.unwrap().is_err());
        let elapsed = start.elapsed();
        assert!(
            elapsed >= TLS_HANDSHAKE_TIMEOUT
                && elapsed <= TLS_HANDSHAKE_TIMEOUT + Duration::from_millis(2),
            "{elapsed:?}"
        );
    }

    /// Real time until the server has answered, so that the paused clock cannot
    /// overtake the sockets.
    #[tokio::test]
    async fn a_client_that_stops_after_its_client_hello_is_dropped_at_the_handshake_limit() {
        let (mut client, served) =
            accepting(&generate_self_signed_cert().unwrap(), never_reached()).await;
        let mut hello = Vec::new();
        rustls::ClientConnection::new(client_config(None), "localhost".try_into().unwrap())
            .unwrap()
            .write_tls(&mut hello)
            .unwrap();
        client.write_all(&hello).await.unwrap();
        client.read_u8().await.expect("the server answers");

        tokio::time::pause();
        tokio::time::advance(TLS_HANDSHAKE_TIMEOUT).await;
        let ended = tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, served)
            .await
            .expect("still open after the limit");
        assert!(ended.unwrap().is_err());
    }

    /// A request or a stream may take longer than the handshake may.
    #[tokio::test]
    async fn the_handshake_limit_ends_with_the_handshake() {
        let (reached, mut requests) = tokio::sync::mpsc::channel(1);
        let release = Arc::new(tokio::sync::Notify::new());
        let inner = rama::service::service_fn({
            let release = Arc::clone(&release);
            move |_stream: ClientStream| {
                let (reached, release) = (reached.clone(), Arc::clone(&release));
                async move {
                    reached.send(()).await.unwrap();
                    release.notified().await;
                    Ok::<_, BoxError>("served")
                }
            }
        });
        let pair = generate_self_signed_cert().unwrap();
        let (client, served) = accepting(&pair, inner).await;
        let _client = tokio_rustls::TlsConnector::from(client_config(Some(&pair.0)))
            .connect("localhost".try_into().unwrap(), client)
            .await
            .unwrap();
        requests.recv().await.unwrap();

        tokio::time::pause();
        tokio::time::advance(TLS_HANDSHAKE_TIMEOUT * 2).await;
        for _ in 0..64 {
            tokio::task::yield_now().await;
        }
        assert!(!served.is_finished(), "the limit cut off the connection");
        release.notify_one();
        assert_eq!(served.await.unwrap().unwrap(), "served");
    }
}
