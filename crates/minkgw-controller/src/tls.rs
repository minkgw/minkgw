use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use futures::{Stream, StreamExt, future};
use rustls::ServerConfig;
use rustls::pki_types::pem::{self, PemObject};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::server::TlsStream;

/// The pause after a failed accept. Without a free file descriptor each one fails
/// at once.
const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(250);

/// The time limits of [`GrpcTls`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct Timing {
    /// How long a client may take over its handshake, the limit that the data
    /// plane gives the clients of its listeners.
    pub handshake: Duration,
    /// How often the files are read again. The kubelet itself takes up to about
    /// a minute to update them.
    pub reload: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        let ten_seconds = Duration::from_secs(10);
        Self {
            handshake: ten_seconds,
            reload: ten_seconds,
        }
    }
}

/// Paths to the controller's gRPC server certificate and its CA (`GRPC_TLS_*`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrpcTlsPaths {
    pub cert: String,
    pub key: String,
    /// What data planes verify `cert` with. This server only checks that they can.
    pub ca: Option<String>,
}

impl GrpcTlsPaths {
    pub fn from_env() -> Result<Option<Self>, String> {
        let read_opt = |name: &str| {
            std::env::var(name)
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let cert = read_opt("GRPC_TLS_CERT");
        let key = read_opt("GRPC_TLS_KEY");
        let ca = read_opt("GRPC_TLS_CA");

        match (cert, key) {
            (None, None) => Ok(None),
            (Some(cert), Some(key)) => Ok(Some(Self { cert, key, ca })),
            (Some(_), None) | (None, Some(_)) => {
                Err("both GRPC_TLS_CERT and GRPC_TLS_KEY must be set together".to_string())
            }
        }
    }

    fn read(&self) -> Result<Files, String> {
        let ca = self.ca.as_deref();
        Ok(Files {
            cert: read_non_empty("GRPC_TLS_CERT", &self.cert)?,
            key: read_non_empty("GRPC_TLS_KEY", &self.key)?,
            ca: ca.map(|p| read_non_empty("GRPC_TLS_CA", p)).transpose()?,
        })
    }

    /// The server configuration for the contents of these files.
    fn server_config(&self, files: &Files) -> Result<ServerConfig, String> {
        let certs = CertificateDer::pem_slice_iter(files.cert.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("failed to parse GRPC_TLS_CERT PEM at {}: {e}", self.cert))?;
        if certs.is_empty() {
            return Err(format!(
                "GRPC_TLS_CERT at {} contains no valid certificates",
                self.cert
            ));
        }
        let key = PrivateKeyDer::from_pem_slice(files.key.as_bytes()).map_err(|e| match e {
            pem::Error::NoItemsFound => {
                format!("GRPC_TLS_KEY at {} contains no valid private key", self.key)
            }
            e => format!("failed to parse GRPC_TLS_KEY PEM at {}: {e}", self.key),
        })?;
        if let (Some(path), Some(pem)) = (&self.ca, &files.ca) {
            validate_ca(path, pem)?;
        }

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map(|builder| builder.with_no_client_auth())
            .and_then(|builder| builder.with_single_cert(certs, key))
            .map_err(|e| format!("invalid gRPC TLS configuration: {e}"))?;
        config.alpn_protocols.push(b"h2".to_vec());
        Ok(config)
    }
}

/// The contents of the files at [`GrpcTlsPaths`].
#[derive(PartialEq, Eq)]
struct Files {
    cert: String,
    key: String,
    ca: Option<String>,
}

struct Loaded {
    files: Files,
    config: Arc<ServerConfig>,
}

/// TLS for the config stream, with the certificate that its files hold now.
///
/// The data planes get a new CA without a restart, so this server has to use the
/// certificate that belongs to it without one too.
pub struct GrpcTls {
    paths: GrpcTlsPaths,
    timing: Timing,
    current: ArcSwap<Loaded>,
}

impl std::fmt::Debug for GrpcTls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut shown = f.debug_struct("GrpcTls");
        shown.field("paths", &self.paths).finish_non_exhaustive()
    }
}

impl GrpcTls {
    pub(crate) fn load(paths: GrpcTlsPaths, timing: Timing) -> Result<Self, String> {
        let files = paths.read()?;
        let config = Arc::new(paths.server_config(&files)?);
        Ok(Self {
            paths,
            timing,
            current: ArcSwap::from_pointee(Loaded { files, config }),
        })
    }

    /// Use the files as they are now, if they are valid. Returns whether they
    /// have changed.
    fn reload(&self) -> Result<bool, String> {
        let files = self.paths.read()?;
        if files == self.current.load().files {
            return Ok(false);
        }
        let config = Arc::new(self.paths.server_config(&files)?);
        self.current.store(Arc::new(Loaded { files, config }));
        Ok(true)
    }

    /// Reload the files whenever they change. Invalid ones leave the certificate
    /// in use as it is.
    pub(crate) async fn follow_files(&self) -> Infallible {
        let mut problem = None;
        loop {
            tokio::time::sleep(self.timing.reload).await;
            let reloaded = self.reload();
            match &reloaded {
                Ok(true) => log::info!("gRPC server: using the new certificate for new streams"),
                Ok(false) => {}
                Err(e) if problem.as_ref() == Some(e) => {}
                Err(e) => log::warn!("gRPC server: keeping its certificate, the new one: {e}"),
            }
            problem = reloaded.err();
        }
    }

    /// The connections of `incoming` that finish their handshake, in the order
    /// in which they do, so that a slow client does not hold up the others.
    pub(crate) fn accept<IO, E>(
        self: Arc<Self>,
        incoming: impl Stream<Item = Result<IO, E>>,
    ) -> impl Stream<Item = Result<TlsStream<IO>, E>>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        E: Send + 'static,
    {
        incoming
            .then(|connection| async {
                if connection.is_err() {
                    tokio::time::sleep(ACCEPT_RETRY_DELAY).await;
                }
                connection
            })
            .map(move |connection| {
                let tls = Arc::clone(&self);
                tokio::spawn(async move {
                    match connection {
                        Ok(io) => tls.handshake(io).await.map(Ok),
                        Err(e) => Some(Err(e)),
                    }
                })
            })
            .buffer_unordered(usize::MAX)
            .filter_map(|finished| future::ready(finished.ok().flatten()))
    }

    async fn handshake<IO>(&self, io: IO) -> Option<TlsStream<IO>>
    where
        IO: AsyncRead + AsyncWrite + Unpin,
    {
        let acceptor = TlsAcceptor::from(Arc::clone(&self.current.load().config));
        let handshake = tokio::time::timeout(self.timing.handshake, acceptor.accept(io));
        let failure = match handshake.await {
            Ok(Ok(stream)) => return Some(stream),
            Ok(Err(e)) => e.to_string(),
            Err(_) => "timed out".to_string(),
        };
        log::debug!("gRPC server: TLS handshake: {failure}");
        None
    }
}

/// Check that `cert_pem` and `key_pem` form a server certificate that can be
/// served, with the loader the data plane uses for the same pair.
pub(crate) fn validate_server_pair(cert_pem: &str, key_pem: &str) -> Result<(), String> {
    #[cfg(test)]
    SERVER_PAIR_VALIDATIONS.with(|n| n.set(n.get() + 1));

    minkgw_types::load_server_pair(cert_pem, key_pem).map(drop)
}

#[cfg(test)]
thread_local! {
    static SERVER_PAIR_VALIDATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Calls to [`validate_server_pair`] on this thread.
#[cfg(test)]
pub(crate) fn server_pair_validations() -> usize {
    SERVER_PAIR_VALIDATIONS.with(std::cell::Cell::get)
}

/// Check that data planes can load the CA from `path`. A CA they cannot use would
/// only show once every new pod fails to connect.
fn validate_ca(path: &str, pem: &str) -> Result<(), String> {
    let certs = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("failed to parse GRPC_TLS_CA PEM at {path}: {e}"))?;
    if certs.is_empty() {
        return Err(format!(
            "GRPC_TLS_CA at {path} contains no valid certificates"
        ));
    }
    let mut roots = rustls::RootCertStore::empty();
    certs.into_iter().try_for_each(|cert| {
        roots
            .add(cert)
            .map_err(|e| format!("GRPC_TLS_CA at {path} holds an unusable certificate: {e}"))
    })
}

fn read_non_empty(label: &str, path: &str) -> Result<String, String> {
    let contents = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read {label} at {path}: {e}"))?;
    if contents.trim().is_empty() {
        return Err(format!("{label} at {path} is empty"));
    }
    Ok(contents)
}

/// Validate and construct gRPC TLS configuration from configured PEM files
/// before standby readiness or Lease acquisition.
pub fn preflight_grpc_tls(paths: Option<&GrpcTlsPaths>) -> Result<Option<GrpcTls>, String> {
    paths
        .map(|paths| GrpcTls::load(paths.clone(), Timing::default()))
        .transpose()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dataplane_auth::DataPlaneAuthenticator;
    use crate::grpc_server::ConfigServer;
    use crate::reconcilers::gateway::tests::{TEST_CERT_PEM, TEST_KEY_PEM};
    use crate::store::ConfigStore;
    use crate::test_support::MISMATCHED_KEY_PEM;
    use minkgw_types::proto::minkgw::config::v1::config_distribution_client::ConfigDistributionClient;
    use minkgw_types::{CompiledConfig, ConfigRequest};
    use std::net::SocketAddr;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::watch;
    use tokio_util::sync::CancellationToken;
    use tonic::Streaming;
    use tonic::transport::{Certificate, Channel, ClientTlsConfig, Endpoint};

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(prefix: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "minkgw-tls-test-{}-{}-{}",
                prefix,
                std::process::id(),
                id
            ));
            std::fs::create_dir_all(&path).unwrap();
            Self { path }
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    /// What the chart generates: a CA, and a certificate of it for the controller.
    fn generated_files() -> Files {
        let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca = rcgen::CertificateParams::default();
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_pem = ca.self_signed(&ca_key).unwrap().pem();
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["controller".to_string()])
            .unwrap()
            .signed_by(&key, &rcgen::Issuer::new(ca, ca_key))
            .unwrap();
        Files {
            cert: cert.pem(),
            key: key.serialize_pem(),
            ca: Some(ca_pem),
        }
    }

    fn write(paths: &GrpcTlsPaths, files: &Files) {
        std::fs::write(&paths.cert, &files.cert).unwrap();
        std::fs::write(&paths.key, &files.key).unwrap();
        std::fs::write(paths.ca.as_ref().unwrap(), files.ca.as_ref().unwrap()).unwrap();
    }

    /// A controller with `files`, which it reads again every 10 ms.
    struct Controller {
        paths: GrpcTlsPaths,
        addr: SocketAddr,
        auth: Arc<DataPlaneAuthenticator>,
        _config: watch::Sender<CompiledConfig>,
        _dir: TempDirGuard,
    }

    impl Controller {
        async fn start(files: &Files, handshake: Duration) -> Self {
            let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
            let dir = TempDirGuard::new("serving");
            let path = |name| dir.path.join(name).to_string_lossy().into_owned();
            let paths = GrpcTlsPaths {
                cert: path("tls.crt"),
                key: path("tls.key"),
                ca: Some(path("ca.crt")),
            };
            write(&paths, files);
            let reload = Duration::from_millis(10);
            let tls = GrpcTls::load(paths.clone(), Timing { handshake, reload }).unwrap();

            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let config = watch::Sender::new(CompiledConfig::default());
            let auth = crate::dataplane_auth::fake::authenticator();
            let server = ConfigServer {
                tx: config.clone(),
                store: Arc::new(ConfigStore::new()),
                shutdown: CancellationToken::new(),
                auth: Arc::clone(&auth),
            };
            tokio::spawn(server.serve(listener, Some(tls)));
            Self {
                paths,
                addr,
                auth,
                _config: config,
                _dir: dir,
            }
        }

        /// A connection of a data plane that has the CA of `files`.
        async fn connect(&self, files: &Files) -> Result<Channel, tonic::transport::Error> {
            let ca = Certificate::from_pem(files.ca.as_ref().unwrap());
            let tls = ClientTlsConfig::new().ca_certificate(ca);
            Endpoint::from_shared(format!("https://{}", self.addr))?
                .tls_config(tls.domain_name("controller"))?
                .connect()
                .await
        }
    }

    /// Open a config stream on `channel`.
    async fn open_stream(channel: Channel) -> Streaming<CompiledConfig> {
        let request = ConfigRequest {
            node_id: "dp-1".into(),
            schema_version: minkgw_types::SCHEMA_VERSION.into(),
            gateway_namespace: "default".into(),
            gateway_name: "gw".into(),
            ..Default::default()
        };
        ConfigDistributionClient::new(channel)
            .stream_config(crate::dataplane_auth::fake::stream(request))
            .await
            .unwrap()
            .into_inner()
    }

    /// `helm template` renders another CA each time. The controller hands it to
    /// the data planes, which connect again with it.
    #[tokio::test]
    async fn a_new_certificate_is_served_without_a_restart() {
        let (old, new) = (generated_files(), generated_files());
        let controller = Controller::start(&old, Duration::from_secs(10)).await;
        let connected = controller.connect(&old).await.unwrap();
        let _stream = open_stream(connected.clone()).await;
        assert!(controller.connect(&new).await.is_err());
        // The limits for one client need its address, also behind TLS.
        let client = std::net::IpAddr::from([127, 0, 0, 1]);
        assert_eq!(controller.auth.addresses(), [client]);

        write(&controller.paths, &new);
        let followed = async {
            while controller.connect(&new).await.is_err() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), followed)
            .await
            .expect("the new certificate");
        assert!(controller.connect(&old).await.is_err());
        // Connections from before the change stay.
        open_stream(connected).await;

        // Half of a pair, or no file at all, changes nothing.
        std::fs::write(&controller.paths.key, &old.key).unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        controller.connect(&new).await.unwrap();
        std::fs::remove_file(&controller.paths.key).unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        controller.connect(&new).await.unwrap();
    }

    /// Anyone who reaches the port can open a connection and say nothing. The
    /// handshake has a time limit, so such a connection does not stay, and the
    /// others do not wait for it.
    #[tokio::test]
    async fn a_client_that_never_starts_the_handshake_is_dropped() {
        use tokio::io::AsyncReadExt;

        let files = generated_files();
        let controller = Controller::start(&files, Duration::from_secs(1)).await;
        let mut silent = TcpStream::connect(controller.addr).await.unwrap();
        controller.connect(&files).await.unwrap();
        let still_open = tokio::time::timeout(Duration::ZERO, silent.read(&mut [0u8; 1])).await;
        assert!(still_open.is_err(), "{still_open:?}");
        let closed = tokio::time::timeout(Duration::from_secs(5), silent.read(&mut [0u8; 1]))
            .await
            .expect("the server drops a client that never starts the handshake");
        assert!(matches!(closed, Ok(0) | Err(_)), "{closed:?}");
    }

    /// Without a free file descriptor every accept fails at once. Without a pause
    /// the errors would fill the memory of the controller.
    #[tokio::test(start_paused = true)]
    async fn a_failed_accept_is_followed_by_a_pause() {
        let dir = TempDirGuard::new("accept");
        let path = |name| dir.path.join(name).to_string_lossy().into_owned();
        let paths = GrpcTlsPaths {
            cert: path("tls.crt"),
            key: path("tls.key"),
            ca: Some(path("ca.crt")),
        };
        write(&paths, &generated_files());
        let tls = Arc::new(GrpcTls::load(paths, Timing::default()).unwrap());

        let failed = || Err::<tokio::io::DuplexStream, _>("too many open files");
        let start = tokio::time::Instant::now();
        let accepted = tls.accept(futures::stream::repeat_with(failed).take(4));
        assert_eq!(accepted.count().await, 4);
        assert_eq!(start.elapsed(), ACCEPT_RETRY_DELAY * 4);
    }

    #[test]
    fn grpc_tls_paths_preflight_validation() {
        let dir = TempDirGuard::new("tls");
        let cert = dir.path.join("tls.crt");
        let key = dir.path.join("tls.key");

        assert!(preflight_grpc_tls(None).unwrap().is_none());

        // Missing files fail
        let paths = GrpcTlsPaths {
            cert: cert.to_string_lossy().into_owned(),
            key: key.to_string_lossy().into_owned(),
            ca: None,
        };
        assert!(
            preflight_grpc_tls(Some(&paths))
                .unwrap_err()
                .contains("GRPC_TLS_CERT")
        );

        // Empty cert fails
        std::fs::write(&cert, "   \n").unwrap();
        std::fs::write(&key, TEST_KEY_PEM).unwrap();
        assert!(
            preflight_grpc_tls(Some(&paths))
                .unwrap_err()
                .contains("empty")
        );

        // Garbage cert PEM fails
        std::fs::write(&cert, "not a certificate").unwrap();
        assert!(
            preflight_grpc_tls(Some(&paths))
                .unwrap_err()
                .contains("GRPC_TLS_CERT")
        );

        // Garbage key PEM fails
        std::fs::write(&cert, TEST_CERT_PEM).unwrap();
        std::fs::write(&key, "not a private key").unwrap();
        assert!(
            preflight_grpc_tls(Some(&paths))
                .unwrap_err()
                .contains("GRPC_TLS_KEY")
        );

        // A key file holding only a certificate has no key; a key section that
        // does not decode is a parse error. Each gets its own message.
        std::fs::write(&key, TEST_CERT_PEM).unwrap();
        let no_key = preflight_grpc_tls(Some(&paths)).unwrap_err();
        assert!(no_key.contains("contains no valid private key"), "{no_key}");
        std::fs::write(
            &key,
            "-----BEGIN PRIVATE KEY-----\n!!!!\n-----END PRIVATE KEY-----\n",
        )
        .unwrap();
        let bad_key = preflight_grpc_tls(Some(&paths)).unwrap_err();
        assert!(
            bad_key.contains("failed to parse GRPC_TLS_KEY PEM"),
            "{bad_key}"
        );

        // Cryptographically mismatched cert/key pair fails tonic acceptor validation
        std::fs::write(&key, MISMATCHED_KEY_PEM).unwrap();
        assert!(
            preflight_grpc_tls(Some(&paths))
                .unwrap_err()
                .contains("invalid gRPC TLS configuration")
        );

        // A matching pair succeeds.
        std::fs::write(&key, TEST_KEY_PEM).unwrap();
        assert!(preflight_grpc_tls(Some(&paths)).unwrap().is_some());

        // The CA that the data planes get must be one they can load.
        let ca = dir.path.join("ca.crt");
        let paths = GrpcTlsPaths {
            ca: Some(ca.to_string_lossy().into_owned()),
            ..paths
        };
        let not_x509 = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        for (content, expected) in [
            (None, "failed to read GRPC_TLS_CA"),
            (Some(" \n".to_string()), "is empty"),
            (Some("garbage".into()), "contains no valid certificates"),
            (
                Some(not_x509.replace("AAAA", "!!!!")),
                "failed to parse GRPC_TLS_CA PEM",
            ),
            (
                Some(format!("{TEST_CERT_PEM}{not_x509}")),
                "unusable certificate",
            ),
        ] {
            if let Some(content) = content {
                std::fs::write(&ca, content).unwrap();
            }
            let error = preflight_grpc_tls(Some(&paths)).unwrap_err();
            assert!(error.contains(expected), "{expected}: {error}");
        }
        std::fs::write(&ca, TEST_CERT_PEM).unwrap();
        assert!(preflight_grpc_tls(Some(&paths)).unwrap().is_some());
    }

    /// X.509 v1 leaf for `TEST_KEY_PEM`, with the hostname in its common name.
    const V1_CERT_PEM: &str = "-----BEGIN CERTIFICATE-----
MIICsTCCAZkCFEiiioTxuD6oSXENm0PKZtDX8zmjMA0GCSqGSIb3DQEBCwUAMBQx
EjAQBgNVBAMMCWxvY2FsaG9zdDAgFw0yNjEyMjMxOTQ4MjhaGA8yMTI2MTEyOTE5
NDgyOFowFDESMBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEFAAOC
AQ8AMIIBCgKCAQEAtWS6t8vttgYcJJvaCvC57FlXhqyqaMSC3weevQ5CexSE707E
Z9fFmWYeDxIJeXK6v6PO2mHzNkMfTsPojLfh8TsPY/5qcmu3C4dpvM17Kb9vMSmB
21hA2I42oSW9VeLnLpnwOoRL/offZPlsyp64E4Nptay7/4LTirvVW0dk47+VQNMg
PFy4HR6ca7UduodeHsz2v/b+GHM3A/bILWQjRcGamAWO6awUfxq7TwV8SqWKtzHq
Pr88RqhpQIelcQCKGPQSmTNb3Rwh4zZ8FNJI9y87arqPPA0yx0MgZnxlq80K7Nbz
87gLw/gK31ywnpXfR/VGFDWHVk91nzMmSdOztQIDAQABMA0GCSqGSIb3DQEBCwUA
A4IBAQChkWNQulZuIhxk4iTU7JZd9AwxGe6U5Fspyef8/2WUn5D/Ymf1e0NbrxYa
LIx6OpLhdnE5yf5L2ehMxz/x6KSA48TZLprBncN87Ceut35mptxlpX2LluQ+fVVE
abynIwlZHgUV6GqZMccKii7tfVlUEovGCa0aUqPtMHzJocCxoWa6Y0ttQypUNOmC
Q7sF3vAIISzcFTLPEwGYzwijK4cYFWqIdcQNG93NCu0lXXpw0nOQB7TtqUYRWq6q
XpMYVi+BU9pLkRNBDY6s+pOM3pMELg7r40t8Ovqc+NazKu2d5Ou8FCMtWH2Cm3iS
Ri5PHQpSK6UhHoZzH9+k14qdwQHe
-----END CERTIFICATE-----
";

    /// Whether rustls' own key check accepts the pair.
    fn keys_match(cert_pem: &str, key_pem: &str) -> bool {
        let chain = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap();
        let key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key).unwrap();
        rustls::sign::CertifiedKey::new(chain, key)
            .keys_match()
            .is_ok()
    }

    #[test]
    fn server_pair_accepts_every_supported_key_type() {
        validate_server_pair(TEST_CERT_PEM, TEST_KEY_PEM).unwrap();
        for alg in [
            &rcgen::PKCS_ECDSA_P256_SHA256,
            &rcgen::PKCS_ECDSA_P384_SHA384,
            &rcgen::PKCS_ED25519,
        ] {
            let key = rcgen::KeyPair::generate_for(alg).unwrap();
            let cert = rcgen::CertificateParams::new(vec!["localhost".to_string()])
                .unwrap()
                .self_signed(&key)
                .unwrap();
            // The leaf comes first; its issuer's key is irrelevant.
            let chain = format!("{}{TEST_CERT_PEM}", cert.pem());
            validate_server_pair(&chain, &key.serialize_pem()).unwrap();
            let reversed = format!("{TEST_CERT_PEM}{}", cert.pem());
            assert!(validate_server_pair(&reversed, &key.serialize_pem()).is_err());
        }
    }

    /// Leaves that webpki rejects but clients accept today.
    #[test]
    fn server_pair_accepts_v1_and_critical_policy_leaves() {
        validate_server_pair(V1_CERT_PEM, TEST_KEY_PEM).unwrap();
        assert!(!keys_match(V1_CERT_PEM, TEST_KEY_PEM));

        // certificatePolicies = { anyPolicy }, critical.
        let mut policies = rcgen::CustomExtension::from_oid_content(
            &[2, 5, 29, 32],
            vec![0x30, 0x08, 0x30, 0x06, 0x06, 0x04, 0x55, 0x1d, 0x20, 0x00],
        );
        policies.set_criticality(true);
        let mut params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        params.custom_extensions = vec![policies];
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = params.self_signed(&key).unwrap().pem();
        let key = key.serialize_pem();
        validate_server_pair(&cert, &key).unwrap();
        assert!(!keys_match(&cert, &key));

        for cert in [V1_CERT_PEM, &cert] {
            assert!(validate_server_pair(cert, MISMATCHED_KEY_PEM).is_err());
        }
    }

    #[test]
    fn server_pair_rejects_malformed_material() {
        for (fault, cert, key) in crate::test_support::malformed_server_pairs() {
            assert!(validate_server_pair(&cert, key).is_err(), "{fault}");
        }

        let der = CertificateDer::from_pem_slice(TEST_CERT_PEM.as_bytes()).unwrap();
        let mut trailing = der.to_vec();
        trailing.push(0);
        let trailing = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            serde_json::to_value(k8s_openapi::ByteString(trailing))
                .unwrap()
                .as_str()
                .unwrap()
        );
        for (cert, key, expected) in [
            (trailing.as_str(), TEST_KEY_PEM, "trailing bytes"),
            ("", TEST_KEY_PEM, "no certificate"),
            ("garbage", TEST_KEY_PEM, "no certificate"),
            (TEST_KEY_PEM, TEST_KEY_PEM, "no certificate"),
            (TEST_CERT_PEM, "", "not a valid PEM private key"),
            (TEST_CERT_PEM, TEST_CERT_PEM, "not a valid PEM private key"),
            (
                TEST_CERT_PEM,
                "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
                "cannot be loaded",
            ),
            (TEST_CERT_PEM, MISMATCHED_KEY_PEM, "does not match"),
        ] {
            let error = validate_server_pair(cert, key).unwrap_err();
            assert!(error.contains(expected), "{expected}: {error}");
        }
    }
}
