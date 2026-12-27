use rustls::pki_types::pem::{self, PemObject};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use std::time::Duration;
use tonic::transport::ServerTlsConfig;

/// How long a client may take over the TLS handshake of the config stream,
/// the limit that the data plane gives the clients of its listeners.
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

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

    /// The server configuration, built once during preflight so that the gRPC
    /// server need not read the files again.
    pub fn load_validated(&self) -> Result<ServerTlsConfig, String> {
        self.load_with_handshake_timeout(TLS_HANDSHAKE_TIMEOUT)
    }

    fn load_with_handshake_timeout(
        &self,
        handshake_timeout: Duration,
    ) -> Result<ServerTlsConfig, String> {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let cert = read_non_empty("GRPC_TLS_CERT", &self.cert)?;
        let key = read_non_empty("GRPC_TLS_KEY", &self.key)?;

        let certs = CertificateDer::pem_slice_iter(cert.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("failed to parse GRPC_TLS_CERT PEM at {}: {e}", self.cert))?;
        if certs.is_empty() {
            return Err(format!(
                "GRPC_TLS_CERT at {} contains no valid certificates",
                self.cert
            ));
        }

        match PrivateKeyDer::from_pem_slice(key.as_bytes()) {
            Ok(_) => {}
            Err(pem::Error::NoItemsFound) => {
                return Err(format!(
                    "GRPC_TLS_KEY at {} contains no valid private key",
                    self.key
                ));
            }
            Err(e) => {
                return Err(format!(
                    "failed to parse GRPC_TLS_KEY PEM at {}: {e}",
                    self.key
                ));
            }
        }

        let identity = tonic::transport::Identity::from_pem(&cert, &key);
        let tls_config = ServerTlsConfig::new()
            .identity(identity)
            .timeout(handshake_timeout);

        // Build the tonic/rustls acceptor eagerly to catch mismatched cert/key
        // pairs before reporting standby readiness or taking the Lease.
        tonic::transport::Server::builder()
            .tls_config(tls_config.clone())
            .map_err(|e| format!("invalid gRPC TLS configuration: {e}"))?;

        if let Some(ca_path) = &self.ca {
            validate_ca(ca_path)?;
        }
        Ok(tls_config)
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

/// Check that data planes can load the CA at `path`. A CA they cannot use would
/// only show once every new pod fails to connect.
fn validate_ca(path: &str) -> Result<(), String> {
    let pem = read_non_empty("GRPC_TLS_CA", path)?;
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
pub fn preflight_grpc_tls(paths: Option<&GrpcTlsPaths>) -> Result<Option<ServerTlsConfig>, String> {
    match paths {
        Some(tls) => tls.load_validated().map(Some),
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reconcilers::gateway::tests::{TEST_CERT_PEM, TEST_KEY_PEM};
    use crate::test_support::MISMATCHED_KEY_PEM;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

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

    /// Anyone who reaches the port can open a connection and say nothing. The
    /// handshake has a time limit, so such a connection does not stay.
    #[tokio::test]
    async fn a_client_that_never_starts_the_handshake_is_dropped() {
        use tokio::io::AsyncReadExt;

        let dir = TempDirGuard::new("handshake");
        let (cert, key) = (dir.path.join("tls.crt"), dir.path.join("tls.key"));
        std::fs::write(&cert, TEST_CERT_PEM).unwrap();
        std::fs::write(&key, TEST_KEY_PEM).unwrap();
        let paths = GrpcTlsPaths {
            cert: cert.to_string_lossy().into_owned(),
            key: key.to_string_lossy().into_owned(),
            ca: None,
        };
        let tls = paths
            .load_with_handshake_timeout(Duration::from_millis(200))
            .unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, _rx) = tokio::sync::watch::channel(Default::default());
        let server = crate::grpc_server::ConfigServer {
            tx,
            store: std::sync::Arc::new(crate::store::ConfigStore::new()),
            shutdown: Default::default(),
            auth: crate::dataplane_auth::fake::authenticator(),
        };
        let serving = tokio::spawn(
            tonic::transport::Server::builder()
                .tls_config(tls)
                .unwrap()
                .add_service(server.into_service())
                .serve_with_incoming(tonic::transport::server::TcpIncoming::from(listener)),
        );

        let mut silent = tokio::net::TcpStream::connect(addr).await.unwrap();
        let closed = tokio::time::timeout(Duration::from_secs(5), silent.read(&mut [0u8; 1]))
            .await
            .expect("the server drops a client that never starts the handshake");
        assert!(matches!(closed, Ok(0) | Err(_)), "{closed:?}");
        serving.abort();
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
        let key = rcgen::KeyPair::generate().unwrap();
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
