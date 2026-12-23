//! Loading of the certificate and key an HTTPS or TLS `Terminate` listener
//! serves. Controller and data plane share it, so neither accepts a pair the
//! other refuses.

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::CertifiedKey;

/// Load a server certificate chain and its private key from PEM (the `tls.crt`
/// and `tls.key` of a Secret). Every certificate block must decode to exactly
/// one X.509 certificate, and the signing key must belong to the first of them.
/// Trust, names and validity dates are not checked.
///
/// The key check compares SubjectPublicKeyInfo bytes. rustls'
/// `CertifiedKey::keys_match` would reparse the leaf with webpki, which rejects
/// certificates that clients accept today, such as X.509 v1 leaves and v3 leaves
/// with a critical `certificatePolicies` extension.
pub fn load_server_pair(cert_pem: &str, key_pem: &str) -> Result<CertifiedKey, String> {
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
    Ok(CertifiedKey::new(chain, signing_key))
}
