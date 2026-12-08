//! A process-wide default crypto provider does not change the key exchange
//! groups of the attestation fetch, which is not pinned: it keeps offering
//! the hybrid `X25519MLKEM768` first. The pinned connections have a test of
//! their own, inside the crate.
//!
//! The test installs a provider with classical key exchange groups only as
//! the process's default, so it runs in a binary of its own: any rustls
//! builder that a test of another binary reaches first would install a
//! default before this one could.

#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::io::Write;
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::mpsc;
use std::time::Duration;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair};
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::{self as provider, kx_group};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::{Acceptor, ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{NamedGroup, ServerConfig};
use tinfoil::{EnclaveHttpClient, ErrorKind, Trust};

/// Answers every client hello with a key and a certificate that no client
/// accepts. The handshake gets as far as the server's choice of a key
/// exchange group, which is all that the test looks at.
#[derive(Debug)]
struct AnyKey(Arc<CertifiedKey>);

impl ResolvesServerCert for AnyKey {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

/// What the server saw of one handshake: the groups that the client
/// offered, and the group that the server chose.
type Seen = (Vec<NamedGroup>, Option<NamedGroup>);

/// A TLS server on loopback that accepts every group of the provider and
/// reports one handshake.
fn serve() -> (u16, mpsc::Receiver<Seen>) {
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
        .unwrap();
    let pkcs8 = PrivatePkcs8KeyDer::from(pkcs8.as_ref().to_vec());
    let key = provider::sign::any_ecdsa_type(&PrivateKeyDer::Pkcs8(pkcs8)).unwrap();
    let certified = CertifiedKey::new(vec![CertificateDer::from(vec![0x30, 0x00])], key);
    let config = Arc::new(
        ServerConfig::builder_with_provider(Arc::new(provider::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(AnyKey(Arc::new(certified)))),
    );

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (report, seen) = mpsc::channel();
    std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let mut acceptor = Acceptor::default();
        let accepted = loop {
            acceptor.read_tls(&mut socket).unwrap();
            if let Some(accepted) = acceptor.accept().map_err(|(error, _)| error).unwrap() {
                break accepted;
            }
        };
        let offered = accepted
            .client_hello()
            .named_groups()
            .unwrap_or_default()
            .to_vec();
        let mut connection = accepted.into_connection(config).unwrap();
        let chosen = connection
            .negotiated_key_exchange_group()
            .map(|group| group.name());
        report.send((offered, chosen)).unwrap();
        // Lets the client see the server's flight and refuse it.
        let _ = connection.write_tls(&mut socket);
        let _ = socket.flush();
    });
    (port, seen)
}

#[tokio::test]
async fn a_classical_process_default_provider_does_not_change_the_fetchs_groups() {
    // The first rustls call of the process, so the install must succeed.
    let default = provider::default_provider();
    let classical = CryptoProvider {
        kx_groups: vec![kx_group::X25519, kx_group::SECP256R1],
        ..default
    };
    classical
        .install_default()
        .expect("no default provider was installed before");

    let (port, seen) = serve();
    // The client fetches the attestation document first, over its own TLS
    // configuration. The server's certificate is refused, so the
    // connection fails, after the key exchange group was chosen.
    let connect =
        EnclaveHttpClient::builder(format!("127.0.0.1:{port}"), Trust::repo("o/n")).connect();
    let error = tokio::time::timeout(Duration::from_secs(30), connect)
        .await
        .expect("in time")
        .expect_err("a server that no client accepts");
    assert_eq!(error.kind(), ErrorKind::Network, "{error:?}");

    let (offered, chosen) = seen
        .recv_timeout(Duration::from_secs(10))
        .expect("a client hello");
    // The defaults of the client's own aws-lc-rs provider, the hybrid
    // first, and not the classical groups of the process's default.
    assert_eq!(
        offered,
        [
            NamedGroup::X25519MLKEM768,
            NamedGroup::X25519,
            NamedGroup::secp256r1,
            NamedGroup::secp384r1,
        ]
    );
    assert_eq!(chosen, Some(NamedGroup::X25519MLKEM768));
}
