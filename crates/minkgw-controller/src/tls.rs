use rustls::pki_types::pem::{self, PemObject};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

/// Optional paths to controller gRPC TLS/mTLS files (`GRPC_TLS_*`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrpcTlsPaths {
    pub cert: String,
    pub key: String,
    pub ca: Option<String>,
}

/// Pre-validated controller gRPC TLS configuration built once during preflight
/// and passed directly to the gRPC server without re-reading files from disk.
#[derive(Clone, Debug)]
pub struct ValidatedGrpcTls {
    pub tls_config: tonic::transport::ServerTlsConfig,
    pub mtls_enabled: bool,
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

    pub fn load_validated(&self) -> Result<ValidatedGrpcTls, String> {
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
        let mut tls_config = tonic::transport::ServerTlsConfig::new().identity(identity);
        let mut mtls_enabled = false;

        if let Some(ca_path) = self.ca.as_deref() {
            let ca_cert = read_non_empty("GRPC_TLS_CA", ca_path)?;
            let ca_certs = CertificateDer::pem_slice_iter(ca_cert.as_bytes())
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("failed to parse GRPC_TLS_CA PEM at {ca_path}: {e}"))?;
            if ca_certs.is_empty() {
                return Err(format!(
                    "GRPC_TLS_CA at {ca_path} contains no valid certificates"
                ));
            }
            tls_config =
                tls_config.client_ca_root(tonic::transport::Certificate::from_pem(ca_cert));
            mtls_enabled = true;
        }

        // Build the tonic/rustls acceptor eagerly to catch mismatched cert/key
        // pairs and invalid roots before reporting standby readiness or taking the Lease.
        tonic::transport::Server::builder()
            .tls_config(tls_config.clone())
            .map_err(|e| format!("invalid gRPC TLS configuration: {e}"))?;

        Ok(ValidatedGrpcTls {
            tls_config,
            mtls_enabled,
        })
    }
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
pub fn preflight_grpc_tls(
    paths: Option<&GrpcTlsPaths>,
) -> Result<Option<ValidatedGrpcTls>, String> {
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

    #[test]
    fn grpc_tls_paths_preflight_validation() {
        let dir = TempDirGuard::new("tls");
        let cert = dir.path.join("tls.crt");
        let key = dir.path.join("tls.key");
        let ca = dir.path.join("ca.crt");

        assert!(preflight_grpc_tls(None).unwrap().is_none());

        // Missing files fail
        let paths = GrpcTlsPaths {
            cert: cert.to_string_lossy().into_owned(),
            key: key.to_string_lossy().into_owned(),
            ca: Some(ca.to_string_lossy().into_owned()),
        };
        assert!(
            preflight_grpc_tls(Some(&paths))
                .unwrap_err()
                .contains("GRPC_TLS_CERT")
        );

        // Empty cert fails
        std::fs::write(&cert, "   \n").unwrap();
        std::fs::write(&key, TEST_KEY_PEM).unwrap();
        std::fs::write(&ca, TEST_CERT_PEM).unwrap();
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

        // Missing or garbage CA fails
        std::fs::write(&key, TEST_KEY_PEM).unwrap();
        std::fs::remove_file(&ca).unwrap();
        assert!(
            preflight_grpc_tls(Some(&paths))
                .unwrap_err()
                .contains("GRPC_TLS_CA")
        );
        std::fs::write(&ca, "not a ca cert").unwrap();
        assert!(
            preflight_grpc_tls(Some(&paths))
                .unwrap_err()
                .contains("GRPC_TLS_CA")
        );

        // Valid cert + matching key without CA succeeds with mTLS disabled
        let paths_no_ca = GrpcTlsPaths {
            cert: paths.cert.clone(),
            key: paths.key.clone(),
            ca: None,
        };
        let tls_no_ca = preflight_grpc_tls(Some(&paths_no_ca))
            .unwrap()
            .expect("TLS config must be built");
        assert!(!tls_no_ca.mtls_enabled);

        // Valid cert + matching key + valid CA succeeds with mTLS enabled
        std::fs::write(&ca, TEST_CERT_PEM).unwrap();
        let tls_mtls = preflight_grpc_tls(Some(&paths))
            .unwrap()
            .expect("mTLS config must be built");
        assert!(tls_mtls.mtls_enabled);
    }
}
