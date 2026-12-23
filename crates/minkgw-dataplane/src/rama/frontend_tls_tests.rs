//! Fixtures for tests that put `PortTlsAcceptor` behind an HTTPS port.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use tokio::net::TcpStream;

use minkgw_dataplane_core::config_receiver::port_tls_from_listeners;
use minkgw_dataplane_core::tls::PortServerConfigs;
use minkgw_types::{ClientValidation, Listener, TlsCertRef};
use rama::extensions::ExtensionsRef;
use rama::net::stream::SocketInfo;

/// The table for a single HTTPS listener on 443 presenting `cert` (chain and
/// key PEM), requiring client certificates from `client_ca` if given.
pub(super) fn tls_table_443(cert: (&str, &str), client_ca: Option<&str>) -> Arc<PortServerConfigs> {
    let listener = Listener {
        port: 443,
        protocol: "HTTPS".to_string(),
        tls_cert_ref: Some(TlsCertRef {
            cert_pem: cert.0.to_string(),
            key_pem: cert.1.to_string(),
        }),
        client_validation: client_ca.map(|ca| ClientValidation {
            ca_cert_pems: vec![ca.to_string()],
            mode: "AllowValidOnly".to_string(),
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
