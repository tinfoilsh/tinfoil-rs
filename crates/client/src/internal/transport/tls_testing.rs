//! What the tests of the transport modes share when they need a local TLS
//! server: certificates made when the tests run, and a server that speaks
//! HTTP/2 and HTTP/1.1 and records what it saw.
//!
//! The server is on the aws-lc-rs provider, with the hybrid post-quantum
//! key exchange groups of the clients, unless the test asks for a server
//! that the clients' TLS policy refuses.

use std::convert::Infallible;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use rustls::crypto::aws_lc_rs::kx_group;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{CipherSuite, HandshakeKind, NamedGroup, RootCertStore, ServerConfig};
use tokio::net::TcpListener;
use tokio_rustls::LazyConfigAcceptor;

use crate::internal::BoxFuture;

/// The certificates of these tests, made when the tests run: a
/// certificate authority that only these tests trust, two server keys, and
/// server certificates for them. The keys are fixed numbers, good for
/// nothing but telling two keys apart.
pub(crate) mod made {
    use std::str::FromStr;
    use std::sync::LazyLock;

    use der::asn1::{BitString, GeneralizedTime, Ia5String, OctetString, UtcTime};
    use der::oid::{AssociatedOid, ObjectIdentifier};
    use der::{Decode, Encode};
    use p256::ecdsa::signature::Signer;
    use p256::ecdsa::{DerSignature, SigningKey};
    use p256::pkcs8::{EncodePrivateKey, EncodePublicKey};
    use x509_cert::ext::Extension;
    use x509_cert::ext::pkix::name::GeneralName;
    use x509_cert::ext::pkix::{BasicConstraints, SubjectAltName};
    use x509_cert::name::Name;
    use x509_cert::serial_number::SerialNumber;
    use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
    use x509_cert::time::{Time, Validity};
    use x509_cert::{Certificate, TbsCertificate, Version};

    const ECDSA_WITH_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");

    /// Seconds since the Unix epoch.
    const YEAR_2020: u64 = 1_577_836_800;
    const YEAR_2100: u64 = 4_102_444_800;
    const DAY: u64 = 86_400;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_slice(&[seed; 32]).unwrap()
    }

    fn time(unix: u64) -> Time {
        let since_epoch = std::time::Duration::from_secs(unix);
        // Dates from 2050 on must use the long form.
        match UtcTime::from_unix_duration(since_epoch) {
            Ok(utc) => Time::UtcTime(utc),
            Err(_) => Time::GeneralTime(GeneralizedTime::from_unix_duration(since_epoch).unwrap()),
        }
    }

    fn extension<T: AssociatedOid + Encode>(critical: bool, value: &T) -> Extension {
        Extension {
            extn_id: T::OID,
            critical,
            extn_value: OctetString::new(value.to_der().unwrap()).unwrap(),
        }
    }

    /// A certificate for `subject_key`, signed by `issuer_key`.
    fn certificate(
        subject: &str,
        subject_key: &SigningKey,
        issuer: &str,
        issuer_key: &SigningKey,
        (not_before, not_after): (u64, u64),
        extensions: Vec<Extension>,
    ) -> Vec<u8> {
        let algorithm = AlgorithmIdentifierOwned {
            oid: ECDSA_WITH_SHA256,
            parameters: None,
        };
        let public_key = subject_key.verifying_key().to_public_key_der().unwrap();
        let tbs_certificate = TbsCertificate {
            version: Version::V3,
            serial_number: SerialNumber::from(7u32),
            signature: algorithm.clone(),
            issuer: Name::from_str(issuer).unwrap(),
            validity: Validity {
                not_before: time(not_before),
                not_after: time(not_after),
            },
            subject: Name::from_str(subject).unwrap(),
            subject_public_key_info: SubjectPublicKeyInfoOwned::from_der(public_key.as_bytes())
                .unwrap(),
            issuer_unique_id: None,
            subject_unique_id: None,
            extensions: Some(extensions),
        };
        let signature: DerSignature = issuer_key.sign(&tbs_certificate.to_der().unwrap());
        Certificate {
            tbs_certificate,
            signature_algorithm: algorithm,
            signature: BitString::from_bytes(signature.as_bytes()).unwrap(),
        }
        .to_der()
        .unwrap()
    }

    fn authority(name: &str, key: &SigningKey) -> Vec<u8> {
        let constraints = BasicConstraints {
            ca: true,
            path_len_constraint: None,
        };
        certificate(
            name,
            key,
            name,
            key,
            (YEAR_2020, YEAR_2100),
            vec![extension(true, &constraints)],
        )
    }

    fn leaf(
        key: &SigningKey,
        issuer: &str,
        issuer_key: &SigningKey,
        names: Vec<GeneralName>,
        validity: (u64, u64),
    ) -> Vec<u8> {
        let constraints = BasicConstraints {
            ca: false,
            path_len_constraint: None,
        };
        certificate(
            "CN=test server",
            key,
            issuer,
            issuer_key,
            validity,
            vec![
                extension(true, &constraints),
                extension(false, &SubjectAltName(names)),
            ],
        )
    }

    /// The names of the local server: its address, `localhost`, and the
    /// name that the tests reach it by through a proxy.
    fn local() -> Vec<GeneralName> {
        vec![
            GeneralName::IpAddress(OctetString::new([127, 0, 0, 1]).unwrap()),
            GeneralName::DnsName(Ia5String::new("localhost").unwrap()),
            GeneralName::DnsName(Ia5String::new("enclave.test").unwrap()),
        ]
    }

    const TRUSTED: &str = "CN=Test CA";
    const UNTRUSTED: &str = "CN=Another Test CA";
    static TRUSTED_KEY: LazyLock<SigningKey> = LazyLock::new(|| key(1));
    static UNTRUSTED_KEY: LazyLock<SigningKey> = LazyLock::new(|| key(2));
    static SERVER_KEY_A: LazyLock<SigningKey> = LazyLock::new(|| key(3));
    static SERVER_KEY_B: LazyLock<SigningKey> = LazyLock::new(|| key(4));
    const LONG: (u64, u64) = (YEAR_2020, YEAR_2100);

    /// The authority that the tests trust.
    pub(crate) static CA: LazyLock<Vec<u8>> = LazyLock::new(|| authority(TRUSTED, &TRUSTED_KEY));
    /// Key A, in the form that a TLS server loads.
    pub(crate) static KEY_A: LazyLock<Vec<u8>> =
        LazyLock::new(|| SERVER_KEY_A.to_pkcs8_der().unwrap().as_bytes().to_vec());
    /// Key B, in the form that a TLS server loads.
    pub(crate) static KEY_B: LazyLock<Vec<u8>> =
        LazyLock::new(|| SERVER_KEY_B.to_pkcs8_der().unwrap().as_bytes().to_vec());
    /// Key A, for 127.0.0.1, under the trusted authority.
    pub(crate) static LEAF_A: LazyLock<Vec<u8>> =
        LazyLock::new(|| leaf(&SERVER_KEY_A, TRUSTED, &TRUSTED_KEY, local(), LONG));
    /// Key B, for 127.0.0.1, under the trusted authority.
    pub(crate) static LEAF_B: LazyLock<Vec<u8>> =
        LazyLock::new(|| leaf(&SERVER_KEY_B, TRUSTED, &TRUSTED_KEY, local(), LONG));
    /// Key A, for 127.0.0.1, under an authority that nothing trusts.
    pub(crate) static LEAF_A_OTHER_CA: LazyLock<Vec<u8>> =
        LazyLock::new(|| leaf(&SERVER_KEY_A, UNTRUSTED, &UNTRUSTED_KEY, local(), LONG));
    /// Key A, under the trusted authority, for another name.
    pub(crate) static LEAF_A_WRONG_NAME: LazyLock<Vec<u8>> = LazyLock::new(|| {
        let other = GeneralName::DnsName(Ia5String::new("other.example").unwrap());
        leaf(&SERVER_KEY_A, TRUSTED, &TRUSTED_KEY, vec![other], LONG)
    });
    /// Key A, under the trusted authority, for the address 127.0.0.1 and
    /// for no name.
    pub(crate) static LEAF_A_ADDRESS_ONLY: LazyLock<Vec<u8>> = LazyLock::new(|| {
        let address = GeneralName::IpAddress(OctetString::new([127, 0, 0, 1]).unwrap());
        leaf(&SERVER_KEY_A, TRUSTED, &TRUSTED_KEY, vec![address], LONG)
    });
    /// Key A, under the trusted authority, for another address.
    pub(crate) static LEAF_A_OTHER_ADDRESS: LazyLock<Vec<u8>> = LazyLock::new(|| {
        let address = GeneralName::IpAddress(OctetString::new([127, 0, 0, 2]).unwrap());
        leaf(&SERVER_KEY_A, TRUSTED, &TRUSTED_KEY, vec![address], LONG)
    });
    /// Key A, under the trusted authority, for the names of the local
    /// server and for no address.
    pub(crate) static LEAF_A_NAMES_ONLY: LazyLock<Vec<u8>> = LazyLock::new(|| {
        let names = vec![
            GeneralName::DnsName(Ia5String::new("localhost").unwrap()),
            GeneralName::DnsName(Ia5String::new("127.0.0.1").unwrap()),
        ];
        leaf(&SERVER_KEY_A, TRUSTED, &TRUSTED_KEY, names, LONG)
    });
    /// Key A, for 127.0.0.1, under the trusted authority, expired in 2020.
    pub(crate) static LEAF_A_EXPIRED: LazyLock<Vec<u8>> = LazyLock::new(|| {
        let one_day = (YEAR_2020, YEAR_2020 + DAY);
        leaf(&SERVER_KEY_A, TRUSTED, &TRUSTED_KEY, local(), one_day)
    });
}

/// A certificate from its DER bytes.
pub(crate) fn certificate(der: &[u8]) -> CertificateDer<'static> {
    CertificateDer::from(der.to_vec())
}

/// Root certificates that hold only the tests' own authority.
pub(crate) fn roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.add(certificate(&made::CA)).unwrap();
    roots
}

/// The body of a response from the local server.
pub(crate) type Body = BoxBody<Bytes, Infallible>;

/// A body that holds `bytes`.
pub(crate) fn full(bytes: impl Into<Bytes>) -> Body {
    Full::new(bytes.into()).boxed()
}

/// One request as the local server received it, with its body read to
/// the end.
#[derive(Clone, Debug)]
pub(crate) struct Seen {
    /// The number of the connection that carried it, from zero.
    pub(crate) connection: usize,
    pub(crate) method: String,
    /// The path, with the query if there is one.
    pub(crate) target: String,
    pub(crate) version: http::Version,
    /// The host that the client asked for: the `:authority` of an HTTP/2
    /// request, the `Host` header of an HTTP/1.1 request.
    pub(crate) authority: Option<String>,
    pub(crate) headers: http::HeaderMap,
    pub(crate) body: Bytes,
}

/// What the local server does with a request.
pub(crate) type Handler =
    Arc<dyn Fn(Seen) -> BoxFuture<hyper::Response<Body>> + Send + Sync + 'static>;

/// The protocols that the local server accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Protocols {
    /// HTTP/2 and HTTP/1.1, HTTP/2 preferred, over TLS 1.3 or 1.2 with the
    /// hybrid key exchange groups `X25519MLKEM768` and
    /// `SecP256r1MLKEM768`.
    Both,
    /// HTTP/1.1 only, over TLS as for [`Both`](Protocols::Both).
    Http1Only,
    /// HTTP/2 and HTTP/1.1, over TLS 1.2 and no later version, with the
    /// provider's default groups: a server that the pinned connections
    /// refuse, and that the others reach.
    BothOverTls12,
    /// HTTP/2 and HTTP/1.1, over TLS 1.3 with the classical groups
    /// `X25519` and `secp256r1` only: a server that the pinned connections
    /// refuse, and that the others reach.
    BothWithClassicalGroups,
    /// HTTP/2 and HTTP/1.1, over TLS 1.3 with `SecP256r1MLKEM768` only:
    /// the pinned connections' second choice, which they reach after the
    /// server asks for it.
    BothWithSecp256r1Mlkem768,
}

/// The key exchange groups of the pinned connections, in their order.
pub(crate) const HYBRID_GROUPS: [NamedGroup; 2] =
    [NamedGroup::X25519MLKEM768, NamedGroup::secp256r1MLKEM768];

/// The key exchange groups of the connections that are not pinned, in
/// their order: the defaults of the `aws-lc-rs` provider.
pub(crate) const DEFAULT_GROUPS: [NamedGroup; 4] = [
    NamedGroup::X25519MLKEM768,
    NamedGroup::X25519,
    NamedGroup::secp256r1,
    NamedGroup::secp384r1,
];

/// The TLS error that `error` is or holds somewhere in its chain of
/// sources, I/O errors opened.
pub(crate) fn tls_error_in(error: &(dyn std::error::Error + 'static)) -> Option<rustls::Error> {
    let mut next = Some(error);
    while let Some(error) = next {
        if let Some(tls) = super::tls_error(error) {
            return Some(tls.clone());
        }
        next = error.source();
    }
    None
}

/// Whether `error` is a handshake that failed because the server accepts
/// neither TLS 1.3 nor any of the offered groups: the alert that a
/// `rustls` server sends then.
pub(crate) fn refused_in_negotiation(error: &(dyn std::error::Error + 'static)) -> bool {
    matches!(
        tls_error_in(error),
        Some(rustls::Error::AlertReceived(
            rustls::AlertDescription::ProtocolVersion | rustls::AlertDescription::HandshakeFailure
        ))
    )
}

/// Whether `error` is a handshake that got past the negotiation of the
/// version and the group and failed on the server's certificate, which
/// was issued by the tests' authority: what a client that trusts only the
/// compiled-in roots reports.
pub(crate) fn refused_certificate(error: &(dyn std::error::Error + 'static)) -> bool {
    matches!(
        tls_error_in(error),
        Some(rustls::Error::InvalidCertificate(
            rustls::CertificateError::UnknownIssuer
        ))
    )
}

/// A local TLS server and what it saw.
#[derive(Default)]
pub(crate) struct Server {
    pub(crate) port: u16,
    /// TCP connections accepted.
    accepted: AtomicUsize,
    /// The protocols that each client offered, one entry for each
    /// connection that got as far as a TLS hello.
    offered: Mutex<Vec<Vec<String>>>,
    /// The kind of each completed handshake and the protocol that it
    /// settled on.
    handshakes: Mutex<Vec<(Option<HandshakeKind>, Option<String>)>>,
    /// The key exchange groups that each client offered, one entry for
    /// each connection that got as far as a TLS hello.
    offered_groups: Mutex<Vec<Vec<NamedGroup>>>,
    /// The cipher suites that each client offered, likewise.
    offered_suites: Mutex<Vec<Vec<CipherSuite>>>,
    /// The TLS version of each completed handshake.
    versions: Mutex<Vec<Option<rustls::ProtocolVersion>>>,
    /// The key exchange group of each completed handshake.
    groups: Mutex<Vec<Option<rustls::NamedGroup>>>,
    seen: Mutex<Vec<Seen>>,
    /// Connections that have ended, whether they were served or their
    /// handshake failed.
    closed: AtomicUsize,
}

impl Server {
    pub(crate) fn accepted(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }
    pub(crate) fn closed(&self) -> usize {
        self.closed.load(Ordering::SeqCst)
    }
    pub(crate) fn offered(&self) -> Vec<Vec<String>> {
        self.offered.lock().unwrap().clone()
    }
    pub(crate) fn handshakes(&self) -> Vec<(Option<HandshakeKind>, Option<String>)> {
        self.handshakes.lock().unwrap().clone()
    }
    pub(crate) fn offered_groups(&self) -> Vec<Vec<NamedGroup>> {
        self.offered_groups.lock().unwrap().clone()
    }
    pub(crate) fn offered_suites(&self) -> Vec<Vec<CipherSuite>> {
        self.offered_suites.lock().unwrap().clone()
    }
    pub(crate) fn versions(&self) -> Vec<Option<rustls::ProtocolVersion>> {
        self.versions.lock().unwrap().clone()
    }
    pub(crate) fn groups(&self) -> Vec<Option<rustls::NamedGroup>> {
        self.groups.lock().unwrap().clone()
    }
    /// Asserts that every client hello offered the TLS policy of the
    /// pinned connections: the hybrid groups in their order and nothing
    /// else, and TLS 1.3 cipher suites only.
    pub(crate) fn assert_offered_the_pinned_policy(&self) {
        let groups = self.offered_groups();
        assert!(!groups.is_empty(), "no client hello");
        for offered in groups {
            assert_eq!(offered, HYBRID_GROUPS);
        }
        for offered in self.offered_suites() {
            assert!(!offered.is_empty());
            assert!(
                offered
                    .iter()
                    .all(|suite| format!("{suite:?}").starts_with("TLS13_")),
                "{offered:?}"
            );
        }
    }
    /// Asserts that every client hello offered the defaults of the
    /// `aws-lc-rs` provider, as the connections that are not pinned do:
    /// the groups of [`DEFAULT_GROUPS`] in their order, and TLS 1.2 cipher
    /// suites next to those of TLS 1.3.
    pub(crate) fn assert_offered_the_defaults(&self) {
        let groups = self.offered_groups();
        assert!(!groups.is_empty(), "no client hello");
        for offered in groups {
            assert_eq!(offered, DEFAULT_GROUPS);
        }
        for offered in self.offered_suites() {
            let names: Vec<String> = offered.iter().map(|suite| format!("{suite:?}")).collect();
            assert!(
                names.iter().any(|name| name.starts_with("TLS13_")),
                "{names:?}"
            );
            assert!(
                names.iter().any(|name| name.starts_with("TLS_ECDHE_")),
                "{names:?}"
            );
        }
    }
    pub(crate) fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
    /// The method and target of each request received.
    pub(crate) fn requests(&self) -> Vec<String> {
        self.seen()
            .iter()
            .map(|seen| format!("{} {}", seen.method, seen.target))
            .collect()
    }
}

/// A server that presents `leaf` with `key`, accepts `protocols`, and
/// answers each request with what `handler` returns for it.
pub(crate) async fn serve(
    leaf: &[u8],
    key: &[u8],
    protocols: Protocols,
    handler: Handler,
) -> Arc<Server> {
    let default = rustls::crypto::aws_lc_rs::default_provider();
    let kx_groups = match protocols {
        Protocols::Both | Protocols::Http1Only => {
            vec![kx_group::X25519MLKEM768, kx_group::SECP256R1MLKEM768]
        }
        Protocols::BothOverTls12 => default.kx_groups.clone(),
        Protocols::BothWithClassicalGroups => vec![kx_group::X25519, kx_group::SECP256R1],
        Protocols::BothWithSecp256r1Mlkem768 => vec![kx_group::SECP256R1MLKEM768],
    };
    let provider = Arc::new(rustls::crypto::CryptoProvider {
        kx_groups,
        ..default
    });
    let versions: &[&rustls::SupportedProtocolVersion] = match protocols {
        Protocols::BothOverTls12 => &[&rustls::version::TLS12],
        Protocols::BothWithClassicalGroups | Protocols::BothWithSecp256r1Mlkem768 => {
            &[&rustls::version::TLS13]
        }
        Protocols::Both | Protocols::Http1Only => rustls::DEFAULT_VERSIONS,
    };
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![certificate(leaf)],
            PrivateKeyDer::Pkcs8(key.to_vec().into()),
        )
        .unwrap();
    config.alpn_protocols = match protocols {
        Protocols::Http1Only => vec![b"http/1.1".to_vec()],
        _ => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
    };
    let config = Arc::new(config);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let server = Arc::new(Server {
        port: listener.local_addr().unwrap().port(),
        ..Server::default()
    });
    let state = Arc::clone(&server);
    tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                return;
            };
            let connection = state.accepted.fetch_add(1, Ordering::SeqCst);
            let (state, config, handler) = (
                Arc::clone(&state),
                Arc::clone(&config),
                Arc::clone(&handler),
            );
            tokio::spawn(async move {
                // Every way out of serving the connection, a failed
                // handshake included, counts it as ended.
                let ended = Arc::clone(&state);
                let serving = async move {
                    let acceptor = LazyConfigAcceptor::new(Default::default(), socket);
                    let Ok(start) = acceptor.await else {
                        return;
                    };
                    let offered = start
                        .client_hello()
                        .alpn()
                        .map(|names| {
                            names
                                .map(|name| String::from_utf8_lossy(name).into_owned())
                                .collect()
                        })
                        .unwrap_or_default();
                    state.offered.lock().unwrap().push(offered);
                    let hello = start.client_hello();
                    state
                        .offered_groups
                        .lock()
                        .unwrap()
                        .push(hello.named_groups().unwrap_or_default().to_vec());
                    state
                        .offered_suites
                        .lock()
                        .unwrap()
                        .push(hello.cipher_suites().to_vec());
                    let Ok(stream) = start.into_stream(config).await else {
                        return;
                    };
                    let session = stream.get_ref().1;
                    state
                        .versions
                        .lock()
                        .unwrap()
                        .push(session.protocol_version());
                    state.groups.lock().unwrap().push(
                        session
                            .negotiated_key_exchange_group()
                            .map(|group| group.name()),
                    );
                    state.handshakes.lock().unwrap().push((
                        session.handshake_kind(),
                        session
                            .alpn_protocol()
                            .map(|name| String::from_utf8_lossy(name).into_owned()),
                    ));
                    let service = {
                        let state = Arc::clone(&state);
                        service_fn(move |request: hyper::Request<Incoming>| {
                            let (state, handler) = (Arc::clone(&state), Arc::clone(&handler));
                            async move {
                                let (parts, body) = request.into_parts();
                                // A body that fails while it is read is
                                // not an empty one: the request ends
                                // here, unrecorded and unanswered, and
                                // the connection with it.
                                let body = body.collect().await?.to_bytes();
                                let authority = parts
                                    .uri
                                    .authority()
                                    .map(|authority| authority.to_string())
                                    .or_else(|| {
                                        let host = parts.headers.get(http::header::HOST)?;
                                        Some(host.to_str().ok()?.to_owned())
                                    });
                                let seen = Seen {
                                    connection,
                                    method: parts.method.to_string(),
                                    target: parts
                                        .uri
                                        .path_and_query()
                                        .map(|target| target.to_string())
                                        .unwrap_or_default(),
                                    version: parts.version,
                                    authority,
                                    headers: parts.headers,
                                    body,
                                };
                                state.seen.lock().unwrap().push(seen.clone());
                                Ok::<_, hyper::Error>(handler(seen).await)
                            }
                        })
                    };
                    let _ = auto::Builder::new(TokioExecutor::new())
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                };
                serving.await;
                ended.closed.fetch_add(1, Ordering::SeqCst);
            });
        }
    });
    server
}
