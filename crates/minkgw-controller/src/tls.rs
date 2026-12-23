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

/// Check that `cert_pem` and `key_pem` form a server certificate that can be
/// served: every certificate block decodes to exactly one X.509 certificate,
/// and the signing key belongs to the first of them. Trust, names and validity
/// dates are not checked.
///
/// The key check compares SubjectPublicKeyInfo bytes. rustls'
/// `CertifiedKey::keys_match` would reparse the leaf with webpki, which rejects
/// certificates that clients accept today, such as X.509 v1 leaves and v3 leaves
/// with a critical `certificatePolicies` extension.
pub(crate) fn validate_server_pair(cert_pem: &str, key_pem: &str) -> Result<(), String> {
    #[cfg(test)]
    SERVER_PAIR_VALIDATIONS.with(|n| n.set(n.get() + 1));

    let chain = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("tls.crt is not valid PEM: {e}"))?;
    let certs = chain
        .iter()
        .enumerate()
        .map(
            |(i, der)| match x509_parser::parse_x509_certificate(der.as_ref()) {
                Ok(([], cert)) => Ok(cert),
                Ok(_) => Err(format!(
                    "certificate {} in tls.crt has trailing bytes",
                    i + 1
                )),
                Err(e) => Err(format!(
                    "certificate {} in tls.crt is not valid X.509: {e}",
                    i + 1
                )),
            },
        )
        .collect::<Result<Vec<_>, _>>()?;
    let leaf = certs
        .first()
        .ok_or_else(|| "tls.crt contains no certificate".to_string())?;

    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
        .map_err(|e| format!("tls.key is not a valid PEM private key: {e}"))?;
    let signing_key = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key)
        .map_err(|e| format!("tls.key cannot be loaded: {e}"))?;
    let public_key = signing_key
        .public_key()
        .ok_or_else(|| "tls.key has no public key to compare with tls.crt".to_string())?;
    if leaf.public_key().raw != public_key.as_ref() {
        return Err("tls.key does not match the first certificate in tls.crt".to_string());
    }
    Ok(())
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
