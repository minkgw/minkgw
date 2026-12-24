//! Rama's view of the core's TLS material: the per-port frontend
//! `ServerConfig` chooser, and the upstream trust, identity and SAN verifier a
//! BackendTLSPolicy asks for.

use std::hash::{Hash, Hasher};
use std::sync::Arc;

use log::debug;
use rama::Service;
use rama::crypto::pki_types::{CertificateDer, PrivateKeyDer};
use rama::error::BoxError;
use rama::extensions::ExtensionsRef;
use rama::net::stream::SocketInfo;
use rama::tcp::TcpStream;
use rama::tls::client::{
    ClientAuth, ClientAuthData, NegotiatedTlsParameters, TlsServerTrust, TlsServerTrustAnchors,
};
use rama::tls::rustls::server::{
    DynamicConfigProvider, RustlsServerConfigExt, TlsAcceptorService, TlsStream,
};
use rama::tls::server::TlsServerConfig;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier;
use rustls::{RootCertStore, ServerConfig};

use minkgw_dataplane_core::ext_authz::url_encode_cert_der_as_pem;
use minkgw_dataplane_core::router::{BackendTlsInfo, ClientIdentity};
use minkgw_dataplane_core::tls::{PortServerConfigs, SanCheckingVerifier, crypto_provider};

/// Verified frontend leaf client certificate encoded as Envoy URL-escaped PEM.
#[derive(Clone, Debug)]
pub struct FrontendClientCert(pub Arc<str>);

impl rama::extensions::Extension for FrontendClientCert {}

/// Terminates TLS with the `ServerConfig` the core holds for the port the
/// connection arrived on (certificates and client validation are per port) and
/// refuses connections to any other port. Stores the ClientHello so the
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

#[derive(Clone)]
struct PeerCertExtractor<S>(S);

impl<S> Service<TlsStream<TcpStream>> for PeerCertExtractor<S>
where
    S: Service<TlsStream<TcpStream>, Error: Into<BoxError>> + Clone,
{
    type Output = S::Output;
    type Error = BoxError;

    async fn serve(&self, stream: TlsStream<TcpStream>) -> Result<Self::Output, Self::Error> {
        let raw: rama::tls::rustls::dep::tokio_rustls::server::TlsStream<TcpStream> = stream.into();
        let peer_certs = raw
            .get_ref()
            .1
            .peer_certificates()
            .filter(|certs| !certs.is_empty())
            .map(|certs| {
                certs
                    .iter()
                    .map(|c| c.clone().into_owned())
                    .collect::<Vec<CertificateDer<'static>>>()
            });
        let stream = TlsStream::new(raw);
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
        self.0.serve(stream).await.map_err(Into::into)
    }
}

impl<S> Service<TcpStream> for PortTlsAcceptor<S>
where
    S: Service<TlsStream<TcpStream>, Error: Into<BoxError>> + Clone,
{
    type Output = S::Output;
    type Error = BoxError;

    async fn serve(&self, stream: TcpStream) -> Result<Self::Output, Self::Error> {
        let port = stream
            .extensions()
            .get_ref::<SocketInfo>()
            .and_then(|s| s.local_addr())
            .map(|a| a.port);
        let provider = PortConfig {
            tls: Arc::clone(&self.tls),
            port,
        };
        let tls_config = TlsServerConfig::new().with_dynamic_config(Arc::new(provider));
        TlsAcceptorService::new(tls_config, PeerCertExtractor(self.inner.clone()), true)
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
}

impl DynamicConfigProvider for PortConfig {
    async fn get_config(
        &self,
        _client_hello: rustls::server::ClientHello<'_>,
    ) -> Result<Arc<ServerConfig>, BoxError> {
        self.port
            .and_then(|port| self.tls.config_for_port(port))
            .ok_or_else(|| {
                debug!(
                    "rama: refusing TLS handshake: local port {:?} is not an active HTTPS port",
                    self.port
                );
                BoxError::from("local port is not an active HTTPS port")
            })
    }
}

/// What a BackendTLSPolicy becomes for Rama's client: trust anchors, an
/// optional required-SANs verifier and a key that keeps pooled connections
/// verified under one policy from serving another. Built once per policy
/// object and cached on it.
pub struct UpstreamTls {
    pub trust: TlsServerTrust,
    pub verifier: Option<Arc<dyn ServerCertVerifier>>,
    pub key: u64,
}

pub fn upstream_tls_for(info: &BackendTlsInfo) -> Arc<UpstreamTls> {
    info.stack.get_or_init(|| build_upstream_tls(info))
}

fn build_upstream_tls(info: &BackendTlsInfo) -> UpstreamTls {
    let certs: Vec<CertificateDer<'static>> = info
        .ca_certs_der
        .iter()
        .map(|der| CertificateDer::from(der.clone()))
        .collect();
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    for der in info.ca_certs_der.iter() {
        der.hash(&mut hasher);
    }
    info.hostname.hash(&mut hasher);
    info.subject_alt_names.hash(&mut hasher);
    let key = hasher.finish();

    let verifier = if info.subject_alt_names.is_empty() {
        None
    } else {
        let mut roots = RootCertStore::empty();
        for cert in &certs {
            let _ = roots.add(cert.clone());
        }
        WebPkiServerVerifier::builder_with_provider(Arc::new(roots), crypto_provider())
            .build()
            .ok()
            .map(|delegate| {
                Arc::new(SanCheckingVerifier::new(
                    delegate,
                    Arc::clone(&info.subject_alt_names),
                )) as Arc<dyn ServerCertVerifier>
            })
    };
    let trust = match TlsServerTrustAnchors::try_new(certs) {
        Ok(anchors) => TlsServerTrust::custom(anchors),
        // An empty bundle never reaches here (the config receiver maps it to
        // BackendTlsEntry::Invalid), but if it did the default roots are the safe answer.
        Err(_) => TlsServerTrust::default_roots(),
    };
    UpstreamTls {
        trust,
        verifier,
        key,
    }
}

/// The Gateway's backend client certificate for Rama's client, and a key that
/// keeps connections authenticated with one certificate from serving another.
/// The key follows the content, because every applied config parses the
/// certificate again. Built once per identity and cached on it.
pub struct UpstreamIdentity {
    /// None if the private key is unusable.
    pub auth: Option<ClientAuth>,
    pub key: u64,
}

pub fn upstream_identity_for(identity: &ClientIdentity) -> Arc<UpstreamIdentity> {
    identity.stack.get_or_init(|| {
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        identity.cert_chain_der.hash(&mut hasher);
        identity.key_der.hash(&mut hasher);
        let auth = PrivateKeyDer::try_from(identity.key_der.clone())
            .ok()
            .map(|private_key| {
                ClientAuth::Single(ClientAuthData {
                    private_key,
                    cert_chain: identity
                        .cert_chain_der
                        .iter()
                        .map(|d| CertificateDer::from(d.clone()))
                        .collect(),
                })
            });
        UpstreamIdentity {
            auth,
            key: hasher.finish(),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use minkgw_dataplane_core::tls::{generate_self_signed_cert, san_matches};
    use rustls::pki_types::pem::PemObject;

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
    fn upstream_tls_views_are_cached_and_keyed_by_policy_content() {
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
        let va = upstream_tls_for(&a);
        assert!(Arc::ptr_eq(&va, &upstream_tls_for(&a)));
        assert!(va.verifier.is_some(), "required SANs install the verifier");
        let vb = upstream_tls_for(&b);
        assert!(vb.verifier.is_none());
        assert_ne!(
            va.key, vb.key,
            "different SAN requirements never share a pooled connection"
        );
        let vc = upstream_tls_for(&vc_host);
        assert_ne!(
            vb.key, vc.key,
            "different SNI hostnames never share a pooled connection"
        );

        let id = ClientIdentity::new(chain, key);
        let view = upstream_identity_for(&id);
        assert!(view.auth.is_some());
        assert!(Arc::ptr_eq(&view, &upstream_identity_for(&id)));
    }
}
