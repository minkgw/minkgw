//! MIP-0004 §4.2 "Compatibility": X.509 v1 leaves and v3 leaves with a critical
//! `certificatePolicies` extension keep working. webpki rejects both, so the
//! client is the `openssl` command, with CA and hostname verification.

use std::process::{Output, Stdio};
use std::sync::atomic::Ordering;

use minkgw_controller::grant_fixture::Owner;
use rcgen::SigningKey;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use super::frontend_tls_tests::{IN_TIME, Issued, certs, client};
use super::grant_tests::Pod;

const HOST: &str = "localhost";

/// A DER value.
fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let len = content.len();
    let mut out = match u8::try_from(len) {
        Ok(short @ ..0x80) => vec![tag, short],
        Ok(byte) => vec![tag, 0x81, byte],
        Err(_) => {
            let [high, low] = u16::try_from(len).unwrap().to_be_bytes();
            vec![tag, 0x82, high, low]
        }
    };
    out.extend(content);
    out
}

/// `cert` as X.509 v1, which has neither a version nor extensions, signed again
/// by its issuer.
fn as_v1(cert: &[u8], issuer: &rcgen::KeyPair) -> Vec<u8> {
    const V3: [u8; 5] = [0xa0, 3, 2, 1, 2];
    let (_, parsed) = x509_parser::parse_x509_certificate(cert).unwrap();
    // The version comes first, and only the extensions follow the public key.
    let start = cert.windows(V3.len()).position(|w| w == V3).unwrap() + V3.len();
    let key = parsed.public_key().raw;
    let end = cert.windows(key.len()).position(|w| w == key).unwrap() + key.len();
    let to_be_signed = der(0x30, &cert[start..end]);
    let signature = issuer.sign(&to_be_signed).unwrap();

    // ecdsa-with-SHA256, which goes with the P-256 key of the CA.
    let algorithm = der(0x30, &der(6, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2]));
    let signature = der(3, &[&[0], &signature[..]].concat());
    der(0x30, &[to_be_signed, algorithm, signature].concat())
}

/// The two leaves for `localhost`, each with the CA that signed it.
fn legacy_leaves() -> [(&'static str, Issued); 2] {
    let ca_key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca = rcgen::CertificateParams::new(Vec::new()).unwrap();
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca.distinguished_name
        .push(rcgen::DnType::CommonName, "Legacy CA");
    let ca_pem = ca.self_signed(&ca_key).unwrap().pem();
    let issuer = rcgen::Issuer::new(ca, &ca_key);

    // certificatePolicies = { anyPolicy }
    let any_policy = [0x30, 8, 0x30, 6, 6, 4, 0x55, 0x1d, 0x20, 0];
    let mut policies =
        rcgen::CustomExtension::from_oid_content(&[2, 5, 29, 32], any_policy.to_vec());
    policies.set_criticality(true);

    let issue = |names: Vec<String>, extensions| {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = rcgen::CertificateParams::new(names).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, HOST);
        params.custom_extensions = extensions;
        let cert = params.signed_by(&key, &issuer).unwrap();
        (cert.der().to_vec(), key.serialize_pem())
    };
    let issued = |(cert, key): (Vec<u8>, String)| Issued {
        ca: ca_pem.clone(),
        cert: pem::encode(&pem::Pem::new("CERTIFICATE", cert)),
        key,
    };
    let (v1, v1_key) = issue(Vec::new(), Vec::new());
    [
        ("X.509 v1", issued((as_v1(&v1, &ca_key), v1_key))),
        (
            "critical certificatePolicies",
            issued(issue(vec![HOST.into()], vec![policies])),
        ),
    ]
}

/// Send a GET for `localhost` to `port` with the `openssl` command. It gives up
/// unless `ca` signed the certificate and the certificate is for `name`.
async fn openssl_get(port: u16, ca: &str, name: &str) -> Output {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let file = format!(
        "minkgw-ca-{}-{}.pem",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    );
    let file = std::env::temp_dir().join(file);
    std::fs::write(&file, ca).unwrap();
    let mut openssl = Command::new("openssl")
        .args(["s_client", "-ign_eof", "-verify_return_error"])
        .args(["-connect", &format!("127.0.0.1:{port}")])
        .args(["-servername", HOST, "-verify_hostname", name, "-CAfile"])
        .arg(&file)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("the openssl command is installed");
    let request = format!("GET / HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n");
    let mut stdin = openssl.stdin.take().unwrap();
    // It may already have given up.
    let _ = stdin.write_all(request.as_bytes()).await;
    let output = tokio::time::timeout(IN_TIME, openssl.wait_with_output()).await;
    drop(stdin);
    std::fs::remove_file(&file).unwrap();
    output.expect("the client ends in time").unwrap()
}

/// The client verified `leaf` and got a 200.
fn assert_served(output: &Output, leaf: &Issued, case: &str) {
    let text = String::from_utf8_lossy(&output.stdout);
    let errors = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{case}: {errors}");
    assert!(
        text.contains("Verify return code: 0 (ok)"),
        "{case}: {text}"
    );
    assert!(certs(&text) == certs(&leaf.cert), "{case}: another leaf");
    assert!(text.contains("HTTP/1.1 200 "), "{case}: {text}");
}

/// This controller accepts C, and this data plane serves it to the client.
async fn assert_works_now(case: &str, issued: &Issued) {
    let c = Issued {
        ca: issued.ca.clone(),
        cert: issued.cert.clone(),
        key: issued.key.clone(),
    };
    Pod::run_with(Owner::Gateway, c, async |pod| {
        let (port, ca) = (pod.fixture.port, &issued.ca);
        pod.fixture.add_auth_service(pod.auth);
        pod.fixture.grant_c_to("Gateway", "infra");
        let conditions = pod.fixture.reconcile(false);
        let resolved = conditions.iter().find(|c| c.type_ == "ResolvedRefs");
        assert_eq!(resolved.unwrap().status, "True", "{case}");
        pod.deliver(pod.compiled()).await;
        // Wait for the port. A closed socket is not handed off.
        drop(pod.proxy.connect(port).await);

        let (output, ()) = tokio::join!(openssl_get(port, ca, HOST), pod.proxy.pass_next());
        assert_served(&output, issued, case);
        assert_eq!(pod.calls[1].load(Ordering::SeqCst), 1, "{case}");

        // The client does verify the name and the CA.
        let other_ca = &pod.fixture.d.cert;
        for (ca, name) in [(ca, "other.test"), (other_ca, HOST)] {
            let (output, ()) = tokio::join!(openssl_get(port, ca, name), pod.proxy.pass_next());
            assert!(!output.status.success(), "{case}: {name} is verified");
        }
        // webpki is stricter, which is why the pair check avoids it.
        let tcp = pod.proxy.connect(port).await;
        let strict = client(&[ca], None);
        assert!(pod.proxy.handshake(tcp, &strict, HOST).await.is_err());
        assert_eq!(pod.calls[1].load(Ordering::SeqCst), 1, "{case}");
    })
    .await;
}

#[tokio::test]
async fn legacy_leaves_are_accepted_and_served() {
    for (case, issued) in legacy_leaves() {
        assert_works_now(case, &issued).await;
    }
}

mod mixed_version_tests {
    use super::super::frontend_tls_tests::{backend, free_port};
    use super::super::mixed_version_tests::{PreviousController, eventually, previous_dataplane};
    use super::*;

    /// The same leaf and client before and after the upgrade.
    #[tokio::test]
    #[ignore = "needs the binaries of scripts/ci/mixed-versions.sh"]
    async fn legacy_leaves_survive_the_upgrade() {
        for (case, issued) in legacy_leaves() {
            let (app, requests) = backend("app").await;
            let port = free_port().await;
            let controller = PreviousController::start(port, &issued, None, app).await;
            let _pod = previous_dataplane(controller.addr);
            eventually("the previous data plane listens", async || {
                let addr = (std::net::Ipv4Addr::LOCALHOST, port);
                tokio::net::TcpStream::connect(addr).await.is_ok()
            })
            .await;
            let output = openssl_get(port, &issued.ca, HOST).await;
            assert_served(&output, &issued, case);
            assert_eq!(requests.load(Ordering::SeqCst), 1, "{case}");
            assert_works_now(case, &issued).await;
        }
    }
}
