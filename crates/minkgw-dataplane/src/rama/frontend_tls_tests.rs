//! Frontend TLS table end to end: the real listener manager, hand-off queue,
//! `PortTlsAcceptor` and `ProxyService`, driven by `apply_config`. Tests move
//! every HTTPS socket from the listener manager to the acceptor themselves, so
//! they can hold a connection across a config update.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio_rustls::client::TlsStream;

use minkgw_dataplane_core::config_receiver::{ProxyState, apply_config, port_tls_from_listeners};
use minkgw_dataplane_core::drain::Drain;
use minkgw_dataplane_core::ext_authz::url_encode_cert_der_as_pem;
use minkgw_dataplane_core::l4_proxy::{Handoffs, run_l4_proxy};
use minkgw_dataplane_core::outlier::{OutlierConfig, Outliers};
use minkgw_dataplane_core::tls::{
    PortServerConfigs, crypto_provider, generate_self_signed_cert, load_certified_key_from_pem,
};
use minkgw_types::{
    BackendEndpoint, BackendGroup, ClientValidation, CompiledConfig, Listener, PathRule,
    RouteConfig, TlsCertRef, TlsPassthroughRoute,
};
use rama::extensions::ExtensionsRef;
use rama::http::server::HttpServer;
use rama::net::stream::SocketInfo;
use rama::rt::Executor;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};

use super::client::Upstream;
use super::proxy::{ProxyService, ext_authz_test_metrics};
use super::serve::handoff_loop;
use super::tls::PortTlsAcceptor;

pub(super) const IN_TIME: Duration = Duration::from_secs(4);

/// A CA and one leaf it signed for `name`, all PEM.
pub(super) struct Issued {
    pub(super) ca: String,
    pub(super) cert: String,
    pub(super) key: String,
}

pub(super) fn issue(name: &str, usage: rcgen::ExtendedKeyUsagePurpose) -> Issued {
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, format!("{name} CA"));
    let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let ca = ca_params.self_signed(&ca_key).unwrap().pem();
    let issuer = rcgen::Issuer::new(ca_params, ca_key);
    let mut params = rcgen::CertificateParams::new(vec![name.to_string()]).unwrap();
    params.extended_key_usages = vec![usage];
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = params.signed_by(&key, &issuer).unwrap().pem();
    Issued {
        ca,
        cert,
        key: key.serialize_pem(),
    }
}

pub(super) fn server_cert(name: &str) -> Issued {
    issue(name, rcgen::ExtendedKeyUsagePurpose::ServerAuth)
}

pub(super) fn certs(pem: &str) -> Vec<CertificateDer<'static>> {
    CertificateDer::pem_slice_iter(pem.as_bytes())
        .map(|c| c.unwrap())
        .collect()
}

fn https(port: u16, hostname: &str, cert: Option<&Issued>, client_ca: Option<&Issued>) -> Listener {
    Listener {
        name: format!("https-{port}-{hostname}"),
        port: port.into(),
        protocol: "HTTPS".to_string(),
        hostname: hostname.to_string(),
        tls_cert_ref: cert.map(|c| TlsCertRef {
            cert_pem: c.cert.clone(),
            key_pem: c.key.clone(),
        }),
        client_validation: client_ca.map(|c| ClientValidation {
            ca_cert_pems: vec![c.ca.clone()],
            mode: "AllowValidOnly".to_string(),
        }),
        ..Default::default()
    }
}

/// The table for a single HTTPS listener on 443 presenting `cert` (chain and
/// key PEM), requiring client certificates from `client_ca` if given.
pub(super) fn tls_table_443(cert: (&str, &str), client_ca: Option<&str>) -> Arc<PortServerConfigs> {
    tls_table_443_in_mode(cert, client_ca, "AllowValidOnly")
}

/// Like [`tls_table_443`], with the client validation `mode` given.
fn tls_table_443_in_mode(
    cert: (&str, &str),
    client_ca: Option<&str>,
    mode: &str,
) -> Arc<PortServerConfigs> {
    let listener = Listener {
        port: 443,
        protocol: "HTTPS".to_string(),
        tls_cert_ref: Some(TlsCertRef {
            cert_pem: cert.0.to_string(),
            key_pem: cert.1.to_string(),
        }),
        client_validation: client_ca.map(|ca| ClientValidation {
            ca_cert_pems: vec![ca.to_string()],
            mode: mode.to_string(),
        }),
        ..Default::default()
    };
    let table = PortServerConfigs::with_bootstrap_cert().unwrap();
    table
        .install(port_tls_from_listeners(&[443].into(), &[listener]))
        .unwrap();
    Arc::new(table)
}

/// `stream` as if the listener manager had accepted it on port 443.
pub(super) fn accepted_on_443(stream: TcpStream) -> rama::tcp::TcpStream {
    let peer = stream.peer_addr().unwrap();
    let stream = rama::tcp::TcpStream::new(stream);
    let local = SocketAddr::from((Ipv4Addr::LOCALHOST, 443));
    stream
        .extensions()
        .insert(SocketInfo::new(Some(local.into()), peer.into()));
    stream
}

/// `listeners`, each routing every host to the Service at `backend`.
fn config(listeners: Vec<Listener>, backend: SocketAddr) -> CompiledConfig {
    CompiledConfig {
        routes: listeners
            .iter()
            .map(|l| RouteConfig {
                host: "*".to_string(),
                listener_hostname: l.hostname.clone(),
                listener_port: l.port,
                paths: vec![PathRule {
                    path: "/".to_string(),
                    match_type: "Prefix".to_string(),
                }],
                service_namespace: "default".to_string(),
                service_name: "app".to_string(),
                port: 80,
                ..Default::default()
            })
            .collect(),
        listeners,
        backends: vec![BackendGroup {
            service_namespace: "default".to_string(),
            service_name: "app".to_string(),
            port: 80,
            endpoints: vec![BackendEndpoint {
                address: backend.ip().to_string(),
                port: backend.port().into(),
            }],
            backend_tls: None,
            service_exists: true,
        }],
        ..Default::default()
    }
}

/// Answers every request with `200` and a body of `name`; counts requests.
pub(super) async fn backend(name: &'static str) -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&hits);
    let server = HttpServer::auto(Executor::default()).service(rama::service::service_fn(
        move |_req: rama::http::Request| {
            let counter = Arc::clone(&counter);
            async move {
                counter.fetch_add(1, Ordering::SeqCst);
                Ok::<_, std::convert::Infallible>(rama::http::Response::new(
                    rama::http::Body::from(name),
                ))
            }
        },
    ));
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let server = server.clone();
            tokio::spawn(async move {
                let _ = rama::Service::serve(&server, rama::tcp::TcpStream::new(stream)).await;
            });
        }
    });
    (addr, hits)
}

/// A port nothing listens on, below the range outgoing connections use.
pub(super) async fn free_port() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(21_000);
    loop {
        let port = NEXT.fetch_add(1, Ordering::Relaxed);
        if TcpListener::bind((Ipv4Addr::UNSPECIFIED, port))
            .await
            .is_ok()
        {
            return port;
        }
    }
}

/// A client that trusts `trust` and presents `identity`, if any.
pub(super) fn client(trust: &[&str], identity: Option<&Issued>) -> Arc<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    for cert in trust.iter().flat_map(|pem| certs(pem)) {
        roots.add(cert).unwrap();
    }
    let builder = rustls::ClientConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots);
    Arc::new(match identity {
        Some(id) => builder
            .with_client_auth_cert(
                certs(&id.cert),
                PrivateKeyDer::from_pem_slice(id.key.as_bytes()).unwrap(),
            )
            .unwrap(),
        None => builder.with_no_client_auth(),
    })
}

pub(super) async fn handshake(
    tcp: TcpStream,
    client: &Arc<rustls::ClientConfig>,
    sni: &str,
) -> std::io::Result<TlsStream<TcpStream>> {
    let name = ServerName::try_from(sni.to_string()).unwrap();
    tokio_rustls::TlsConnector::from(Arc::clone(client))
        .connect(name, tcp)
        .await
}

/// One request for `host`; the response, or how the connection failed.
pub(super) async fn request(
    stream: &mut (impl AsyncReadExt + AsyncWriteExt + Unpin),
    host: &str,
) -> std::io::Result<String> {
    let request = format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    stream.write_all(request.as_bytes()).await?;
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await?;
    Ok(String::from_utf8_lossy(&response).into_owned())
}

/// `run_l4_proxy` on a thread of its own, ended and joined on drop.
struct ListenerManager {
    shutdown: Option<oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl ListenerManager {
    fn start(state: &ProxyState, handoffs: Handoffs) -> Self {
        let (l4, lbs) = (state.l4_config.clone(), state.lbs.clone());
        let (shutdown, stopped) = oneshot::channel();
        let thread = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    tokio::select! {
                        () = run_l4_proxy(l4, lbs, handoffs, Drain::default()) => {}
                        _ = stopped => {}
                    }
                });
        });
        Self {
            shutdown: Some(shutdown),
            thread: Some(thread),
        }
    }
}

impl Drop for ListenerManager {
    fn drop(&mut self) {
        // Closing the channel is the signal.
        drop(self.shutdown.take());
        let ended = self.thread.take().map(std::thread::JoinHandle::join);
        if !std::thread::panicking() {
            assert!(matches!(ended, Some(Ok(()))), "listener manager panicked");
        }
    }
}

/// The TLS error in `error` or one of its causes.
pub(super) fn tls_error(error: &(dyn std::error::Error + 'static)) -> Option<rustls::Error> {
    if let Some(tls) = error.downcast_ref::<rustls::Error>() {
        return Some(tls.clone());
    }
    // The source of an I/O error skips the error it wraps.
    let wrapped = error.downcast_ref::<std::io::Error>();
    match wrapped.and_then(std::io::Error::get_ref) {
        Some(inner) => tls_error(inner),
        None => error.source().and_then(tls_error),
    }
}

/// Passes on why `inner` refused a TLS connection.
#[derive(Clone)]
struct ReportRefusals<S> {
    inner: S,
    refusals: mpsc::UnboundedSender<rustls::Error>,
}

impl<S> rama::Service<rama::tcp::TcpStream> for ReportRefusals<S>
where
    S: rama::Service<rama::tcp::TcpStream, Error = rama::error::BoxError>,
{
    type Output = S::Output;
    type Error = S::Error;

    async fn serve(&self, stream: rama::tcp::TcpStream) -> Result<S::Output, S::Error> {
        self.inner.serve(stream).await.inspect_err(|e| {
            if let Some(refusal) = tls_error(e.as_ref()) {
                let _ = self.refusals.send(refusal);
            }
        })
    }
}

/// The data plane under test.
pub(super) struct Proxy {
    /// PEM of what ports without a certificate present.
    pub(super) bootstrap_cert: String,
    pub(super) state: Arc<ProxyState>,
    /// HTTPS sockets the listener manager handed off, held here.
    handed_off: mpsc::Receiver<std::net::TcpStream>,
    /// The queue the TLS acceptor reads.
    acceptor: mpsc::Sender<std::net::TcpStream>,
    /// Why the TLS acceptor refused connections.
    refusals: mpsc::UnboundedReceiver<rustls::Error>,
    _shutdown: rama::graceful::Shutdown,
    /// For the listener manager, until it starts.
    handoffs: Option<Handoffs>,
    listener_manager: Option<ListenerManager>,
}

impl Proxy {
    pub(super) async fn start() -> Self {
        let mut proxy = Self::without_listeners();
        proxy.start_listeners();
        proxy
    }

    /// Start the listener manager, which is possible only once.
    pub(super) fn start_listeners(&mut self) {
        let handoffs = self.handoffs.take().expect("not started before");
        self.listener_manager = Some(ListenerManager::start(&self.state, handoffs));
    }

    /// Everything but the listener manager, so no port can be bound yet.
    pub(super) fn without_listeners() -> Self {
        let (bootstrap_cert, key) = generate_self_signed_cert().unwrap();
        let tls = Arc::new(PortServerConfigs::new(
            load_certified_key_from_pem(&bootstrap_cert, &key).unwrap(),
        ));
        let state = Arc::new(ProxyState {
            snapshot: Default::default(),
            lbs: Default::default(),
            l4_config: Default::default(),
            frontend_tls: Arc::clone(&tls),
        });

        let (http, http_queue) = mpsc::channel(16);
        let (https, handed_off) = mpsc::channel(16);

        let proxy = Arc::new(ProxyService::new(
            state.snapshot.clone(),
            ext_authz_test_metrics(),
            Arc::new(Outliers::new(OutlierConfig::default())),
            Upstream::new(Executor::default()),
        ));
        let http_service = super::gateway_http(Executor::default(), proxy);
        let (refused, refusals) = mpsc::unbounded_channel();
        let service = ReportRefusals {
            inner: PortTlsAcceptor::new(tls, http_service.clone()),
            refusals: refused,
        };
        let (acceptor, queue) = mpsc::channel(16);
        let shutdown = rama::graceful::Shutdown::new(std::future::pending::<()>());
        tokio::spawn(handoff_loop(
            http_queue,
            http_service,
            Executor::default(),
            shutdown.guard(),
        ));
        tokio::spawn(handoff_loop(
            queue,
            service,
            Executor::default(),
            shutdown.guard(),
        ));
        Self {
            bootstrap_cert,
            state,
            handed_off,
            acceptor,
            refusals,
            _shutdown: shutdown,
            handoffs: Some(Handoffs { http, https }),
            listener_manager: None,
        }
    }

    /// Install `config` up to the point where the receiver would report it.
    fn install(&self, config: CompiledConfig) {
        apply_config(config, &self.state).unwrap();
    }

    /// Connect to `port` once the listener manager has bound it.
    pub(super) async fn connect(&self, port: u16) -> TcpStream {
        tokio::time::timeout(IN_TIME, async {
            loop {
                if let Ok(tcp) = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await {
                    return tcp;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("listener bound in time")
    }

    /// The next socket the listener manager hands off.
    async fn next_handoff(&mut self) -> std::net::TcpStream {
        tokio::time::timeout(IN_TIME, self.handed_off.recv())
            .await
            .expect("socket handed off in time")
            .expect("listener manager running")
    }

    /// Finish the TLS handshake on `tcp`, passing its socket straight through
    /// the hand-off queue. A server that never answers fails the test.
    pub(super) async fn handshake(
        &mut self,
        tcp: TcpStream,
        client: &Arc<rustls::ClientConfig>,
        sni: &str,
    ) -> std::io::Result<TlsStream<TcpStream>> {
        let (tls, ()) = tokio::time::timeout(IN_TIME, async {
            tokio::join!(handshake(tcp, client, sni), self.pass_next())
        })
        .await
        .expect("handshake decided in time");
        tls
    }

    /// Why the TLS acceptor refused the next connection that it refuses.
    pub(super) async fn next_refusal(&mut self) -> rustls::Error {
        tokio::time::timeout(IN_TIME, self.refusals.recv())
            .await
            .expect("a refusal in time")
            .expect("TLS acceptor running")
    }

    /// Pass the next accepted HTTPS socket on to the TLS acceptor.
    pub(super) async fn pass_next(&mut self) {
        let socket = self.next_handoff().await;
        self.acceptor.send(socket).await.unwrap();
    }

    /// A request without TLS on a new connection to `port`.
    async fn get_plain(&self, port: u16, host: &str) -> std::io::Result<String> {
        let mut tcp = self.connect(port).await;
        tokio::time::timeout(IN_TIME, request(&mut tcp, host))
            .await
            .expect("request decided in time")
    }

    /// A request on a new connection to `port`.
    async fn get(
        &mut self,
        port: u16,
        client: &Arc<rustls::ClientConfig>,
        sni: &str,
    ) -> std::io::Result<String> {
        let tcp = self.connect(port).await;
        let mut tls = self.handshake(tcp, client, sni).await?;
        tokio::time::timeout(IN_TIME, request(&mut tls, sni))
            .await
            .expect("request decided in time")
    }
}

pub(super) fn assert_ok(response: std::io::Result<String>, what: &str) {
    let response = response.unwrap_or_else(|e| panic!("{what}: {e}"));
    assert!(response.starts_with("HTTP/1.1 200"), "{what}: {response}");
}

/// Where a connection waits while its listener is withdrawn.
#[derive(Clone, Copy, PartialEq)]
enum HeldAt {
    /// Accepted; the listener manager waits for the ClientHello.
    BeforeClientHello,
    /// In the queue between the listener manager and the TLS acceptor.
    AfterHandoff,
}

/// MIP-0004 "HTTPS withdrawal during handoff" (#76): P requires client
/// certificates and Q does not. A connection to P without a certificate is
/// held while P is withdrawn.
async fn withdrawn_https_port_rejects_a_held_connection(held_at: HeldAt) {
    let (backend, hits) = backend("app").await;
    let server = server_cert("localhost");
    let client_ca = issue("client", rcgen::ExtendedKeyUsagePurpose::ClientAuth);
    let anonymous = client(&[&server.ca], None);
    let authenticated = client(&[&server.ca], Some(&client_ca));
    let (p, q) = (free_port().await, free_port().await);
    let with_p = || {
        config(
            vec![
                https(p, "", Some(&server), Some(&client_ca)),
                https(q, "", Some(&server), None),
            ],
            backend,
        )
    };

    let mut proxy = Proxy::start().await;
    proxy.install(with_p());
    let held = proxy.connect(p).await;
    // Connections are accepted in order, so by the time this one is decided
    // the listener manager has loaded the old config for `held` as well.
    assert!(
        proxy.get(p, &anonymous, "localhost").await.is_err(),
        "P must require a client certificate before the withdrawal"
    );

    let withdrawn = config(vec![https(q, "", Some(&server), None)], backend);
    let held = match held_at {
        HeldAt::BeforeClientHello => {
            proxy.install(withdrawn);
            proxy.handshake(held, &anonymous, "localhost").await
        }
        HeldAt::AfterHandoff => {
            let hello = handshake(held, &anonymous, "localhost");
            let resume = async {
                let socket = proxy.next_handoff().await;
                proxy.install(withdrawn);
                proxy.acceptor.send(socket).await.unwrap();
            };
            let (held, ()) = tokio::time::timeout(IN_TIME, async { tokio::join!(hello, resume) })
                .await
                .expect("held handshake decided in time");
            held
        }
    };
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    assert_ok(
        proxy.get(q, &anonymous, "localhost").await,
        "Q while P is withdrawn",
    );

    proxy.install(with_p());
    assert!(proxy.get(p, &anonymous, "localhost").await.is_err());
    assert_ok(
        proxy.get(p, &authenticated, "localhost").await,
        "authenticated client after P is restored",
    );
    let expected = hits.load(Ordering::SeqCst);
    assert_eq!(
        expected, 2,
        "only Q and the authenticated client got through"
    );

    let accepted = held.is_ok();
    if let Ok(mut tls) = held {
        let _ = tokio::time::timeout(IN_TIME, request(&mut tls, "localhost")).await;
    }
    assert_eq!(
        (accepted, hits.load(Ordering::SeqCst) - expected),
        (false, 0),
        "(handshake accepted without a certificate, requests that reached the backend after restore)"
    );
}

#[tokio::test]
async fn withdrawn_https_port_rejects_a_connection_waiting_for_its_client_hello() {
    withdrawn_https_port_rejects_a_held_connection(HeldAt::BeforeClientHello).await;
}

#[tokio::test]
async fn withdrawn_https_port_rejects_a_connection_waiting_for_the_tls_acceptor() {
    withdrawn_https_port_rejects_a_held_connection(HeldAt::AfterHandoff).await;
}

/// The slices the controller sends when P loses its server certificate and then
/// its only client CA: P stays protected throughout and ends up refused.
#[tokio::test]
async fn deleting_the_certificate_and_then_the_client_ca_never_admits_anonymous_clients() {
    let (backend, hits) = backend("app").await;
    let server = server_cert("localhost");
    let client_ca = issue("client", rcgen::ExtendedKeyUsagePurpose::ClientAuth);
    let (p, q) = (free_port().await, free_port().await);
    let mut proxy = Proxy::start().await;
    let trust = [server.ca.as_str(), proxy.bootstrap_cert.as_str()];
    let anonymous = client(&trust, None);
    let authenticated = client(&trust, Some(&client_ca));
    let on_q = || https(q, "", Some(&server), None);

    for cert in [Some(&server), None] {
        proxy.install(config(
            vec![https(p, "", cert, Some(&client_ca)), on_q()],
            backend,
        ));
        assert!(proxy.get(p, &anonymous, "localhost").await.is_err());
        assert_ok(
            proxy.get(p, &authenticated, "localhost").await,
            "authenticated",
        );
    }
    let held = proxy.connect(p).await;
    assert!(proxy.get(p, &anonymous, "localhost").await.is_err());

    proxy.install(config(vec![on_q()], backend));
    assert!(refused_by_server(
        proxy.handshake(held, &anonymous, "localhost").await
    ));
    assert_eq!(
        hits.load(Ordering::SeqCst),
        2,
        "authenticated requests only"
    );
    assert_ok(proxy.get(q, &anonymous, "localhost").await, "Q");
}

/// The faults of MIP-0004 section 4.2 in `pair`, as `(name, faulty pair)`.
fn malformed(pair: &Issued) -> [(&'static str, Issued); 3] {
    let faulty = |cert: String, key: &str| Issued {
        ca: pair.ca.clone(),
        cert,
        key: key.to_string(),
    };
    let with_block = |base64: &str| {
        format!(
            "{}\n-----BEGIN CERTIFICATE-----\n{base64}\n-----END CERTIFICATE-----\n",
            pair.cert
        )
    };
    [
        (
            "corrupt later PEM block",
            faulty(with_block("!!!!"), &pair.key),
        ),
        // "not a certificate"
        (
            "invalid X.509 intermediate",
            faulty(with_block("bm90IGEgY2VydGlmaWNhdGU="), &pair.key),
        ),
        (
            "mismatched key",
            faulty(pair.cert.clone(), &server_cert("other.test").key),
        ),
    ]
}

/// MIP-0004 "HTTPS rotation trace", data plane side: `a.example.com` loses its
/// certificate, marked by the controller or malformed on the wire, while
/// `*.example.com` on the same port rotates its own. A is denied even to a
/// client that trusts every certificate on the pod, B and plain HTTP are not
/// disturbed, and A recovers. Each fault is both the first config of a cold pod
/// and one that follows a healthy config.
#[tokio::test]
async fn hostname_with_an_unusable_certificate_is_denied_until_repaired() {
    let (backend, hits) = backend("app").await;
    let a = server_cert("a.example.com");
    let (b, rotated) = (server_cert("*.example.com"), server_cert("*.example.com"));
    let (port, http_port) = (free_port().await, free_port().await);
    let listener_a = |cert: Option<&Issued>| https(port, "a.example.com", cert, None);
    let slice = |a: Listener, b: &Issued, a_first: bool| {
        let mut listeners = vec![a, https(port, "*.example.com", Some(b), None)];
        if !a_first {
            listeners.reverse();
        }
        listeners.push(Listener {
            name: "http".to_string(),
            port: http_port.into(),
            protocol: "HTTP".to_string(),
            ..Default::default()
        });
        config(listeners, backend)
    };
    let mut faults = vec![(
        "marker",
        Listener {
            tls_cert_blocked: true,
            ..listener_a(None)
        },
    )];
    for (fault, pair) in malformed(&a) {
        faults.push((fault, listener_a(Some(&pair))));
    }

    let trusting_a = client(&[&a.ca], None);
    let trusting_rotated = client(&[&rotated.ca], None);
    for (fault, faulty) in faults {
        for (a_first, warm) in [(true, false), (false, false), (true, true), (false, true)] {
            let case = format!("{fault}, A first: {a_first}, warm: {warm}");
            let mut proxy = Proxy::start().await;
            let trusting_all = client(&[&a.ca, &b.ca, &rotated.ca, &proxy.bootstrap_cert], None);
            let healthy = || slice(listener_a(Some(&a)), &b, a_first);
            if warm {
                proxy.install(healthy());
                assert_ok(proxy.get(port, &trusting_a, "a.example.com").await, &case);
            }

            proxy.install(slice(faulty.clone(), &rotated, a_first));
            let before = hits.load(Ordering::SeqCst);
            let tcp = proxy.connect(port).await;
            let denied = proxy.handshake(tcp, &trusting_all, "a.example.com").await;
            let error = denied.err().unwrap_or_else(|| panic!("{case}: A served"));
            assert!(is_access_denied(&error), "{case}: {error}");
            assert_eq!(hits.load(Ordering::SeqCst), before, "{case}");
            assert_ok(
                proxy.get(port, &trusting_rotated, "b.example.com").await,
                &case,
            );
            assert_ok(proxy.get_plain(http_port, "plain.test").await, &case);
            assert_eq!(hits.load(Ordering::SeqCst), before + 2, "{case}: B, HTTP");

            proxy.install(healthy());
            assert_ok(proxy.get(port, &trusting_a, "a.example.com").await, &case);
            assert_ok(proxy.get_plain(http_port, "plain.test").await, &case);
            assert_eq!(hits.load(Ordering::SeqCst), before + 4, "{case}: A, HTTP");
        }
    }
}

/// Echoes every byte; counts connections.
async fn tcp_backend() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let dials = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&dials);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let (mut read, mut write) = stream.split();
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
        }
    });
    (addr, dials)
}

/// Exchange a payload with the echo backend of a `TLSRoute`, which the listener
/// manager serves without a hand-off. An error may come from after the
/// handshake, so it does not show that the listener rejects.
async fn echo_through(
    proxy: &Proxy,
    port: u16,
    client: &Arc<rustls::ClientConfig>,
    sni: &str,
) -> std::io::Result<()> {
    let tcp = proxy.connect(port).await;
    tokio::time::timeout(IN_TIME, async {
        let mut tls = handshake(tcp, client, sni).await?;
        tls.write_all(b"payload").await?;
        let mut echoed = [0; 7];
        tls.read_exact(&mut echoed).await?;
        assert_eq!(&echoed, b"payload");
        Ok(())
    })
    .await
    .expect("decided in time")
}

/// MIP-0004 "TLSRoute rotation trace", data plane side: the same as above for a
/// `TLSRoute` listener A in `Terminate` mode on its own port. The controller
/// sends its route without a pair, or a malformed pair arrives on the wire. A
/// rejects without dialling its backend, also after an update of B's endpoint.
/// The slices of a Gateway and of an attached ListenerSet have the same form.
#[tokio::test]
async fn terminating_tls_route_without_a_usable_certificate_rejects_until_repaired() {
    use minkgw_dataplane_core::l4_proxy::{MuxDecision, sni_mux_decision_for_port};

    let (first, first_hits) = backend("first").await;
    let (second, second_hits) = backend("second").await;
    let (tcp, dials) = tcp_backend().await;
    let a = server_cert("a.example.com");
    let (b, rotated) = (server_cert("b.example.com"), server_cert("b.example.com"));
    let (a_port, b_port, http_port) = (free_port().await, free_port().await, free_port().await);
    let slice = |(cert_pem, key_pem): (&str, &str), b: &Issued, web: SocketAddr, a_first: bool| {
        let mut listeners = vec![
            Listener {
                name: "a".to_string(),
                port: a_port.into(),
                protocol: "TLS".to_string(),
                hostname: "a.example.com".to_string(),
                ..Default::default()
            },
            https(b_port, "b.example.com", Some(b), None),
        ];
        if !a_first {
            listeners.reverse();
        }
        listeners.push(Listener {
            name: "http".to_string(),
            port: http_port.into(),
            protocol: "HTTP".to_string(),
            ..Default::default()
        });
        let mut config = config(listeners, web);
        config
            .routes
            .retain(|r| r.listener_port != u32::from(a_port));
        config.tls_passthrough_routes = vec![TlsPassthroughRoute {
            sni_hostnames: vec!["a.example.com".to_string()],
            listener_name: "a".to_string(),
            listener_hostname: "a.example.com".to_string(),
            listener_port: a_port.into(),
            tls_mode: "Terminate".to_string(),
            backend_namespace: "default".to_string(),
            backend_service: "tcp".to_string(),
            backend_port: 9000,
            cert_pem: cert_pem.to_string(),
            key_pem: key_pem.to_string(),
            ..Default::default()
        }];
        config.backends.push(BackendGroup {
            service_namespace: "default".to_string(),
            service_name: "tcp".to_string(),
            port: 9000,
            endpoints: vec![BackendEndpoint {
                address: tcp.ip().to_string(),
                port: tcp.port().into(),
            }],
            backend_tls: None,
            service_exists: true,
        });
        config
    };
    let decision = |proxy: &Proxy| {
        let l4 = proxy.state.l4_config.load();
        sni_mux_decision_for_port(&l4, Some("a.example.com"), a_port)
    };

    let trusting_a = client(&[&a.ca], None);
    let trusting_rotated = client(&[&rotated.ca], None);
    let mut faults = vec![("withheld", String::new(), String::new())];
    faults.extend(malformed(&a).map(|(fault, pair)| (fault, pair.cert, pair.key)));
    for (fault, bad_cert, bad_key) in &faults {
        for (a_first, warm) in [(true, false), (false, false), (true, true), (false, true)] {
            let case = format!("{fault}, A first: {a_first}, warm: {warm}");
            let (good, bad) = ((&*a.cert, &*a.key), (&**bad_cert, &**bad_key));
            let mut proxy = Proxy::start().await;
            let trusting_all = client(&[&a.ca, &b.ca, &rotated.ca, &proxy.bootstrap_cert], None);
            if warm {
                proxy.install(slice(good, &b, first, a_first));
                let served = echo_through(&proxy, a_port, &trusting_a, "a.example.com").await;
                served.unwrap_or_else(|e| panic!("{case}: {e}"));
            }

            let dialled = dials.load(Ordering::SeqCst);
            for (web, hits) in [(first, &first_hits), (second, &second_hits)] {
                proxy.install(slice(bad, &rotated, web, a_first));
                assert!(matches!(decision(&proxy), MuxDecision::Reject), "{case}");
                let tcp = proxy.connect(a_port).await;
                let rejected = handshake(tcp, &trusting_all, "a.example.com");
                let rejected = tokio::time::timeout(IN_TIME, rejected).await;
                let rejected = rejected.unwrap_or_else(|_| panic!("{case}: A hangs"));
                assert!(refused_by_server(rejected), "{case}: A must reject");
                assert_eq!(dials.load(Ordering::SeqCst), dialled, "{case}");

                let before = hits.load(Ordering::SeqCst);
                let response = proxy.get(b_port, &trusting_rotated, "b.example.com").await;
                assert_ok(response, &case);
                assert_ok(proxy.get_plain(http_port, "plain.test").await, &case);
                assert_eq!(hits.load(Ordering::SeqCst), before + 2, "{case}: B, HTTP");
            }

            proxy.install(slice(good, &rotated, second, a_first));
            let served = echo_through(&proxy, a_port, &trusting_a, "a.example.com").await;
            served.unwrap_or_else(|e| panic!("{case}: {e}"));
            assert_eq!(dials.load(Ordering::SeqCst), dialled + 1, "{case}");
            let response = proxy.get(b_port, &trusting_rotated, "b.example.com").await;
            assert_ok(response, &case);
        }
    }
}

/// Whether the server ended the handshake with the alert for a denied name.
fn is_access_denied(error: &std::io::Error) -> bool {
    matches!(
        error.get_ref().and_then(|e| e.downcast_ref()),
        Some(rustls::Error::AlertReceived(
            rustls::AlertDescription::AccessDenied
        ))
    )
}

/// MIP-0004 "Removing the last client CA" (#76): a listener that keeps
/// `AllowValidOnly` without any CA rejects every client, on a pod that served
/// authenticated clients before and as the first config of a cold one, and
/// admits only authenticated ones again once the CA is back.
#[tokio::test]
async fn listener_without_a_client_ca_rejects_every_client() {
    let (backend, hits) = backend("app").await;
    let server = server_cert("localhost");
    let client_ca = issue("client", rcgen::ExtendedKeyUsagePurpose::ClientAuth);
    let anonymous = client(&[&server.ca], None);
    let authenticated = client(&[&server.ca], Some(&client_ca));
    let port = free_port().await;
    let with_ca = || {
        config(
            vec![https(port, "", Some(&server), Some(&client_ca))],
            backend,
        )
    };
    let without_ca = || {
        let mut config = with_ca();
        let policy = config.listeners[0].client_validation.as_mut().unwrap();
        policy.ca_cert_pems.clear();
        config
    };

    for warm in [true, false] {
        let mut proxy = Proxy::start().await;
        hits.store(0, Ordering::SeqCst);
        if warm {
            proxy.install(with_ca());
            assert_ok(proxy.get(port, &authenticated, "localhost").await, "warm");
            hits.store(0, Ordering::SeqCst);
        }
        let old = proxy.state.frontend_tls.config_for_port(port);
        proxy.install(without_ca());
        let new = proxy.state.frontend_tls.config_for_port(port).unwrap();
        if let Some(old) = old {
            assert!(!Arc::ptr_eq(&old, &new));
            assert!(!Arc::ptr_eq(&old.session_storage, &new.session_storage));
        }
        for (who, client) in [
            ("authenticated", &authenticated),
            ("anonymous", &anonymous),
            ("authenticated", &authenticated),
        ] {
            let response = proxy.get(port, client, "localhost").await;
            assert!(response.is_err(), "warm {warm}, {who}: {response:?}");
        }
        assert_eq!(hits.load(Ordering::SeqCst), 0, "warm {warm}");

        proxy.install(with_ca());
        assert_ok(
            proxy.get(port, &authenticated, "localhost").await,
            "restored",
        );
        assert!(proxy.get(port, &anonymous, "localhost").await.is_err());
        assert_eq!(hits.load(Ordering::SeqCst), 1, "warm {warm}");
    }
}

/// Whether a handshake that must fail did so because the server ended it, not
/// because this client distrusts the certificate.
fn refused_by_server(result: std::io::Result<TlsStream<TcpStream>>) -> bool {
    use std::io::ErrorKind::{ConnectionReset, UnexpectedEof};
    result.is_err_and(|e| matches!(e.kind(), UnexpectedEof | ConnectionReset))
}

/// MIP-0004 "When to reuse the TLS table", endpoint-only update: the installed
/// configs and their session caches stay, and new requests reach the new
/// endpoint.
#[tokio::test]
async fn endpoint_only_update_keeps_the_tls_table() {
    let ((old, old_hits), (new, new_hits)) = (backend("old").await, backend("new").await);
    let server = server_cert("localhost");
    let client_ca = issue("client", rcgen::ExtendedKeyUsagePurpose::ClientAuth);
    let anonymous = client(&[&server.ca], None);
    let (p, q) = (free_port().await, free_port().await);
    let listeners = || {
        vec![
            https(p, "", Some(&server), Some(&client_ca)),
            https(q, "", Some(&server), None),
        ]
    };
    let mut proxy = Proxy::start().await;
    proxy.install(config(listeners(), old));
    assert_ok(proxy.get(q, &anonymous, "localhost").await, "old endpoint");
    let handles =
        |proxy: &Proxy| [p, q].map(|port| proxy.state.frontend_tls.config_for_port(port).unwrap());
    let before = handles(&proxy);

    proxy.install(config(listeners(), new));
    for (before, after) in before.iter().zip(&handles(&proxy)) {
        assert!(Arc::ptr_eq(before, after));
        assert!(Arc::ptr_eq(&before.session_storage, &after.session_storage));
        assert!(Arc::ptr_eq(&before.ticketer, &after.ticketer));
    }
    assert_ok(proxy.get(q, &anonymous, "localhost").await, "new endpoint");
    assert_eq!(
        (
            old_hits.load(Ordering::SeqCst),
            new_hits.load(Ordering::SeqCst)
        ),
        (1, 1)
    );
}

/// MIP-0004 "When to reuse the TLS table", port move: the only listener on P
/// moves to Q, unused or already serving a second name.
async fn moved_listener_serves_its_certificate_on_the_new_port_only(q_in_use: bool) {
    let (backend, _) = backend("app").await;
    let (moved, other) = (server_cert("moved.test"), server_cert("other.test"));
    let trusting_moved = client(&[&moved.ca], None);
    let trusting_other = client(&[&other.ca], None);
    let (p, q) = (free_port().await, free_port().await);
    let listeners = |port: u16| {
        let mut listeners = vec![https(port, "moved.test", Some(&moved), None)];
        if q_in_use {
            listeners.push(https(q, "other.test", Some(&other), None));
        }
        config(listeners, backend)
    };
    let mut proxy = Proxy::start().await;
    proxy.install(listeners(p));
    // Accepted before the request below, so under the old config.
    let held = proxy.connect(p).await;
    assert_ok(
        proxy.get(p, &trusting_moved, "moved.test").await,
        "P before the move",
    );
    if q_in_use {
        let on_q = proxy.connect(q).await;
        let hidden = proxy.handshake(on_q, &trusting_moved, "moved.test").await;
        assert!(hidden.is_err(), "P's certificate must not leak to Q");
    }

    proxy.install(listeners(q));
    let old_port = proxy.handshake(held, &trusting_moved, "moved.test").await;
    assert!(refused_by_server(old_port), "P after the move");
    assert_ok(
        proxy.get(q, &trusting_moved, "moved.test").await,
        "Q after the move",
    );
    if q_in_use {
        assert_ok(
            proxy.get(q, &trusting_other, "other.test").await,
            "Q's own name",
        );
    }
}

#[tokio::test]
async fn listener_moved_to_an_unused_port_serves_its_certificate_there() {
    moved_listener_serves_its_certificate_on_the_new_port_only(false).await;
}

#[tokio::test]
async fn listener_moved_to_a_port_in_use_serves_its_certificate_there() {
    moved_listener_serves_its_certificate_on_the_new_port_only(true).await;
}

/// MIP-0004 "When to reuse the TLS table", new port without a certificate: it
/// presents the bootstrap certificate, not one from another port.
#[tokio::test]
async fn new_port_without_a_certificate_presents_the_bootstrap_certificate() {
    let (backend, _) = backend("app").await;
    let server = server_cert("localhost");
    let (p, q) = (free_port().await, free_port().await);
    let mut proxy = Proxy::start().await;
    proxy.install(config(vec![https(p, "", Some(&server), None)], backend));
    proxy.install(config(
        vec![https(p, "", Some(&server), None), https(q, "", None, None)],
        backend,
    ));
    let trusting_bootstrap = client(&[&proxy.bootstrap_cert], None);
    assert_ok(
        proxy.get(q, &trusting_bootstrap, "localhost").await,
        "port without a certificate",
    );
}

/// Dropping the fixture ends its listener manager, so no later test shares
/// ports with it.
#[tokio::test]
async fn dropping_the_proxy_releases_its_ports() {
    let port = free_port().await;
    let proxy = Proxy::start().await;
    proxy.install(config(
        vec![https(port, "", None, None)],
        SocketAddr::from((Ipv4Addr::LOCALHOST, 1)),
    ));
    drop(proxy.connect(port).await);
    drop(proxy);
    TcpListener::bind((Ipv4Addr::UNSPECIFIED, port))
        .await
        .expect("port released");
}

/// Whether `PortTlsAcceptor`, on its own, refuses a TLS handshake on the stream
/// `accept` makes of an accepted socket. `before_hello` runs while the acceptor
/// waits for the ClientHello.
async fn acceptor_refuses(
    table: Arc<PortServerConfigs>,
    server_ca: &str,
    accept: impl FnOnce(TcpStream) -> rama::tcp::TcpStream,
    before_hello: impl FnOnce(),
) -> bool {
    let service = PortTlsAcceptor::new(
        table,
        rama::service::service_fn(|_: rama::tls::rustls::server::TlsStream<_>| async {
            Ok::<_, rama::error::BoxError>(())
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let stream = accept(listener.accept().await.unwrap().0);
    let anonymous = client(&[server_ca], None);
    let connect = async {
        // `join!` polls the acceptor first, so it is already reading.
        before_hello();
        handshake(tcp, &anonymous, "localhost").await
    };
    let (served, tls) = tokio::join!(rama::Service::serve(&service, stream), connect);
    let refused = refused_by_server(tls);
    assert_eq!(served.is_err(), refused);
    refused
}

#[tokio::test]
async fn port_is_looked_up_when_the_client_hello_arrives() {
    let server = server_cert("localhost");
    let table = || tls_table_443((&server.cert, &server.key), None);
    assert!(!acceptor_refuses(table(), &server.ca, accepted_on_443, || ()).await);

    let shared = table();
    let withdraw = || shared.install(Default::default()).unwrap();
    assert!(acceptor_refuses(Arc::clone(&shared), &server.ca, accepted_on_443, withdraw).await);
}

/// The client certificate that `PortTlsAcceptor` passes on to the request
/// path, after a handshake on 443 with a client that presents `identity`.
async fn client_cert_passed_on(
    table: Arc<PortServerConfigs>,
    server_ca: &str,
    identity: Option<&Issued>,
) -> Option<Arc<str>> {
    use rama::tls::client::NegotiatedTlsParameters;

    use super::tls::FrontendClientCert;

    let service = PortTlsAcceptor::new(
        table,
        rama::service::service_fn(
            |stream: rama::tls::rustls::server::TlsStream<_>| async move {
                let extensions = stream.extensions();
                let cert = extensions
                    .get_ref::<FrontendClientCert>()
                    .map(|c| Arc::clone(&c.0));
                let has_chain = extensions
                    .get_ref::<NegotiatedTlsParameters>()
                    .is_some_and(|p| p.peer_certificate_chain.is_some());
                assert_eq!(cert.is_some(), has_chain);
                Ok::<_, rama::error::BoxError>(cert)
            },
        ),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let stream = accepted_on_443(listener.accept().await.unwrap().0);
    let client = client(&[server_ca], identity);
    let (served, tls) = tokio::join!(
        rama::Service::serve(&service, stream),
        handshake(tcp, &client, "localhost")
    );
    tls.expect("the handshake completes");
    served.expect("the connection is served")
}

/// `AllowInsecureFallback` completes the handshake of a client whose
/// certificate does not validate. That certificate says nothing about the
/// client, so the request path, and ExternalAuth after it, must not get it as
/// the client's.
#[tokio::test]
async fn insecure_fallback_passes_on_only_a_client_certificate_that_validates() {
    let client_auth = rcgen::ExtendedKeyUsagePurpose::ClientAuth;
    let server = server_cert("localhost");
    let trusted = issue("admin", client_auth.clone());
    // The same name, from a CA that the listener does not trust.
    let forged = issue("admin", client_auth);
    let table = |mode| tls_table_443_in_mode((&server.cert, &server.key), Some(&trusted.ca), mode);
    let fallback = || table("AllowInsecureFallback");
    // The leaf that the trusted client presents, as ExternalAuth receives it.
    let trusted_leaf: Option<Arc<str>> = certs(&trusted.cert)
        .first()
        .map(|leaf| Arc::from(url_encode_cert_der_as_pem(leaf.as_ref())));
    assert!(trusted_leaf.is_some());

    assert_eq!(
        client_cert_passed_on(fallback(), &server.ca, Some(&trusted)).await,
        trusted_leaf
    );
    assert_eq!(
        client_cert_passed_on(fallback(), &server.ca, Some(&forged)).await,
        None
    );
    assert_eq!(
        client_cert_passed_on(fallback(), &server.ca, None).await,
        None
    );
    // `AllowValidOnly` passes on what its handshake validated.
    assert_eq!(
        client_cert_passed_on(table("AllowValidOnly"), &server.ca, Some(&trusted)).await,
        trusted_leaf
    );
}

/// A connection without a known local port has no policy to apply.
#[tokio::test]
async fn unknown_local_port_is_refused() {
    let server = server_cert("localhost");
    let table = tls_table_443((&server.cert, &server.key), None);
    assert!(acceptor_refuses(table, &server.ca, rama::tcp::TcpStream::new, || ()).await);
}
