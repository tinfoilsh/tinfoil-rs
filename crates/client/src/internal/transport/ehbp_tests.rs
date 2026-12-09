//! The EHBP mode against a local server that holds an HPKE key and plays
//! the enclave's side of the protocol: it opens sealed request bodies,
//! answers a body that it cannot open with the key-configuration problem,
//! and seals its responses frame by frame. A test's reply can also leave
//! the protocol: answer in plaintext, damage a frame, or send a bad nonce.

use std::error::Error as StdError;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{Aead, KeyInit};
use hpke::aead::AesGcm256;
use hpke::kdf::HkdfSha256;
use hpke::kem::{X25519HkdfSha256, XWing};
use hpke::{Deserializable, Kem, OpModeR, Serializable, setup_receiver};
use reqwest::header::{HeaderName, HeaderValue};
use reqwest::{Method, Request, Response, StatusCode, Url};
use tinfoil_ehbp::Code;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;

use super::{EhbpMode, check_request};
use crate::error::ErrorKind;
use crate::internal::enclave::Enclave;
use crate::internal::fetch::lower_hex;
use crate::internal::testing::{Record, Script, Step, tokio_clock};
use crate::internal::transport::{Failure, KeyFailure, Mode, RoundTrip, Transport};
use crate::verifier::{KEY_MLKEM768_X25519_HPKE_V1_FORMAT, KEY_X25519_HPKE_V1_FORMAT};

/// A private key of either KEM that an `hpke` item may name.
#[derive(Clone)]
enum PrivateKey {
    X25519(<X25519HkdfSha256 as Kem>::PrivateKey),
    Mlkem768X25519(Box<<XWing as Kem>::PrivateKey>),
}

/// Bounds a wait that a regression would turn into a hang.
pub(crate) const PATIENCE: Duration = Duration::from_secs(20);

// The enclave's side of the protocol.

/// An HPKE key pair, with the format of its public key.
#[derive(Clone)]
pub(crate) struct Key {
    private: PrivateKey,
    pub(crate) public_hex: String,
    pub(crate) format: &'static str,
}

/// An X25519 key pair.
pub(crate) fn key(seed: u8) -> Key {
    let (private, public) = X25519HkdfSha256::derive_keypair(&[seed; 32]);
    Key {
        private: PrivateKey::X25519(private),
        public_hex: lower_hex(&public.to_bytes()),
        format: KEY_X25519_HPKE_V1_FORMAT,
    }
}

/// An MLKEM768-X25519 key pair.
pub(crate) fn hybrid_key(seed: u8) -> Key {
    let (private, public) = XWing::derive_keypair(&[seed; 32]);
    Key {
        private: PrivateKey::Mlkem768X25519(Box::new(private)),
        public_hex: lower_hex(&public.to_bytes()),
        format: KEY_MLKEM768_X25519_HPKE_V1_FORMAT,
    }
}

fn unhex(text: &str) -> Vec<u8> {
    assert_eq!(text.len() % 2, 0, "hex of odd length");
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hex"))
        .collect()
}

/// Seals the frames of one response.
struct Sealer {
    cipher: Aes256Gcm,
    nonce_base: [u8; 12],
    sequence: u64,
    nonce_hex: String,
}

impl Sealer {
    /// `plaintext` as the next frame: a length and the ciphertext.
    fn frame(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let nonce = tinfoil_ehbp::compute_nonce(&self.nonce_base, self.sequence);
        self.sequence += 1;
        let sealed = self.cipher.encrypt(&nonce.into(), plaintext).expect("seal");
        let mut frame = u32::try_from(sealed.len())
            .expect("length")
            .to_be_bytes()
            .to_vec();
        frame.extend_from_slice(&sealed);
        frame
    }
}

/// What the server made of a request body.
enum Opened {
    /// The request was not sealed.
    Plain(Vec<u8>),
    /// The body, opened, and the sealer for the response.
    Sealed(Vec<u8>, Box<Sealer>),
    /// The body was sealed to another key.
    Mismatch,
}

fn open(key: &Key, encapsulated: Option<&str>, wire: &[u8]) -> Opened {
    let Some(encapsulated) = encapsulated else {
        return Opened::Plain(wire.to_vec());
    };
    let encapsulated = unhex(encapsulated);
    match &key.private {
        PrivateKey::X25519(private) => open_with::<X25519HkdfSha256>(private, encapsulated, wire),
        PrivateKey::Mlkem768X25519(private) => open_with::<XWing>(private, encapsulated, wire),
    }
}

/// Opens a body sealed to `private` of the KEM `K`. An encapsulated key of
/// another KEM is a mismatch, as a body sealed to another key is.
fn open_with<K: Kem>(private: &K::PrivateKey, encapsulated: Vec<u8>, wire: &[u8]) -> Opened {
    let Ok(encapped) = K::EncappedKey::from_bytes(&encapsulated) else {
        return Opened::Mismatch;
    };
    let Ok(mut context) = setup_receiver::<AesGcm256, HkdfSha256, K>(
        &OpModeR::Base,
        private,
        &encapped,
        tinfoil_ehbp::HPKE_REQUEST_INFO,
    ) else {
        return Opened::Mismatch;
    };
    let mut body = Vec::new();
    let mut rest = wire;
    while !rest.is_empty() {
        let (length, tail) = rest.split_at(4);
        let length = u32::from_be_bytes(length.try_into().expect("length")) as usize;
        let (sealed, tail) = tail.split_at(length);
        match context.open(sealed, &[]) {
            Ok(plaintext) => body.extend_from_slice(&plaintext),
            Err(_) => return Opened::Mismatch,
        }
        rest = tail;
    }
    let mut secret = [0u8; tinfoil_ehbp::EXPORT_LENGTH];
    context
        .export(tinfoil_ehbp::EXPORT_LABEL, &mut secret)
        .expect("export");
    let mut nonce = [0u8; tinfoil_ehbp::RESPONSE_NONCE_LENGTH];
    getrandom::fill(&mut nonce).expect("random");
    let material =
        tinfoil_ehbp::derive_response_keys(&secret, &encapsulated, &nonce).expect("derive");
    Opened::Sealed(
        body,
        Box::new(Sealer {
            cipher: Aes256Gcm::new_from_slice(&material.key).expect("key"),
            nonce_base: material.nonce_base,
            sequence: 0,
            nonce_hex: lower_hex(&nonce),
        }),
    )
}

// The server.

/// One request as the server received it.
#[derive(Clone, Debug)]
pub(crate) struct Seen {
    pub(crate) method: String,
    pub(crate) target: String,
    /// The headers, with their names in lowercase.
    pub(crate) headers: Vec<(String, String)>,
    /// The body as it was on the wire.
    pub(crate) wire: Vec<u8>,
    /// The body after opening; the wire body of a request that was not
    /// sealed.
    pub(crate) body: Vec<u8>,
    pub(crate) sealed: bool,
}

impl Seen {
    pub(crate) fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(have, _)| have == name)
            .map(|(_, value)| value.as_str())
    }
}

/// One step of a response body.
pub(crate) enum Part {
    /// A frame with this plaintext.
    Data(Vec<u8>),
    /// A frame with this plaintext and one bit of its ciphertext flipped.
    Tampered(Vec<u8>),
    /// A frame with this plaintext, without its last byte.
    Cut(Vec<u8>),
    /// Send nothing until the notify is signalled.
    Wait(Arc<Notify>),
    /// A frame with this plaintext that the enclave sealed and that never
    /// arrives: whoever carries the response ends it, as a well-formed
    /// HTTP body, before this frame.
    Withheld(Vec<u8>),
}

pub(crate) fn data(text: &str) -> Part {
    Part::Data(text.as_bytes().to_vec())
}

/// What the response to a sealed request says about its sealing.
pub(crate) enum NonceHeader {
    /// The nonce that the body is sealed under.
    Honest,
    /// No nonce, and the body in plaintext.
    Absent,
    /// This value instead of the nonce.
    Invalid(&'static str),
    /// The nonce, twice.
    Repeated,
}

/// The application's answer to one request.
pub(crate) struct Reply {
    status: u16,
    headers: Vec<(&'static str, String)>,
    parts: Vec<Part>,
    nonce: NonceHeader,
    /// Send nothing, the status line included, until this is signalled.
    hold: Option<Arc<Notify>>,
}

impl Reply {
    pub(crate) fn parts(parts: Vec<Part>) -> Self {
        Self {
            status: 200,
            headers: Vec::new(),
            parts,
            nonce: NonceHeader::Honest,
            hold: None,
        }
    }
    /// An answer that never starts.
    pub(crate) fn never(gate: &Arc<Notify>) -> Self {
        let mut reply = Self::ok("never");
        reply.hold = Some(Arc::clone(gate));
        reply
    }
    pub(crate) fn ok(body: &str) -> Self {
        Self::parts(vec![data(body)])
    }
    pub(crate) fn status(mut self, status: u16) -> Self {
        self.status = status;
        self
    }
    pub(crate) fn header(mut self, name: &'static str, value: &str) -> Self {
        self.headers.push((name, value.to_owned()));
        self
    }
    pub(crate) fn nonce(mut self, nonce: NonceHeader) -> Self {
        self.nonce = nonce;
        self
    }
    /// The same answer, never sealed and without a nonce: what a proxy in
    /// front of the enclave would send.
    pub(crate) fn plaintext(self) -> Self {
        self.nonce(NonceHeader::Absent)
    }
    /// The enclave's answer to a body that it cannot open.
    pub(crate) fn key_mismatch() -> Self {
        Self::ok(&format!(
            r#"{{"type":"{}","title":"failed to decrypt request"}}"#,
            tinfoil_ehbp::KEY_CONFIG_PROBLEM_TYPE
        ))
        .status(422)
        .header("content-type", tinfoil_ehbp::PROBLEM_JSON_MEDIA_TYPE)
        .plaintext()
    }
}

pub(crate) struct Server {
    pub(crate) url: Url,
    /// How many connections the server has accepted.
    accepted: Arc<AtomicUsize>,
    seen: Arc<Mutex<Vec<Seen>>>,
}

impl Server {
    pub(crate) fn accepted(&self) -> usize {
        self.accepted.load(Ordering::SeqCst)
    }
    pub(crate) fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
    pub(crate) fn url(&self, path: &str) -> Url {
        self.url.join(path).expect("url")
    }
}

type App = Arc<dyn Fn(&Seen) -> Reply + Send + Sync>;

/// A server that holds `key` and answers each request that it can open
/// with what `app` returns for it.
pub(crate) async fn serve(
    key: &Key,
    app: impl Fn(&Seen) -> Reply + Send + Sync + 'static,
) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let accepted = Arc::new(AtomicUsize::new(0));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (count, log) = (Arc::clone(&accepted), Arc::clone(&seen));
    let app: App = Arc::new(app);
    let key = key.clone();
    tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                return;
            };
            count.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(connection(
                socket,
                key.clone(),
                Arc::clone(&app),
                Arc::clone(&log),
            ));
        }
    });
    Server {
        url: Url::parse(&format!("http://{address}/")).expect("url"),
        accepted,
        seen,
    }
}

/// Serves the requests of one connection until the client closes it.
async fn connection(
    socket: TcpStream,
    key: Key,
    app: App,
    log: Arc<Mutex<Vec<Seen>>>,
) -> Option<()> {
    let mut socket = BufReader::new(socket);
    loop {
        let (method, target, headers) = read_head(&mut socket).await?;
        let wire = read_body(&mut socket, &headers).await?;
        let encapsulated = headers
            .iter()
            .find(|(name, _)| name == "ehbp-encapsulated-key")
            .map(|(_, value)| value.as_str());
        let (body, sealer, mismatch) = match open(&key, encapsulated, &wire) {
            Opened::Plain(body) => (body, None, false),
            Opened::Sealed(body, sealer) => (body, Some(*sealer), false),
            Opened::Mismatch => (Vec::new(), None, true),
        };
        let seen = Seen {
            method,
            target,
            headers,
            wire,
            body,
            sealed: sealer.is_some(),
        };
        log.lock().unwrap().push(seen.clone());
        let reply = if mismatch {
            Reply::key_mismatch()
        } else {
            app(&seen)
        };
        write_reply(&mut socket, reply, sealer).await?;
    }
}

async fn read_line(socket: &mut BufReader<TcpStream>) -> Option<String> {
    let mut line = String::new();
    if socket.read_line(&mut line).await.ok()? == 0 {
        return None;
    }
    Some(line.trim_end().to_owned())
}

async fn read_head(
    socket: &mut BufReader<TcpStream>,
) -> Option<(String, String, Vec<(String, String)>)> {
    let request_line = read_line(socket).await?;
    let mut words = request_line.split(' ');
    let method = words.next()?.to_owned();
    let target = words.next()?.to_owned();
    let mut headers = Vec::new();
    loop {
        let line = read_line(socket).await?;
        if line.is_empty() {
            return Some((method, target, headers));
        }
        let (name, value) = line.split_once(':')?;
        headers.push((name.to_ascii_lowercase(), value.trim().to_owned()));
    }
}

async fn read_body(
    socket: &mut BufReader<TcpStream>,
    headers: &[(String, String)],
) -> Option<Vec<u8>> {
    let header = |name: &str| {
        headers
            .iter()
            .find(|(have, _)| have == name)
            .map(|(_, value)| value.as_str())
    };
    let mut body = Vec::new();
    if header("transfer-encoding").is_some_and(|value| value.eq_ignore_ascii_case("chunked")) {
        loop {
            let size = usize::from_str_radix(&read_line(socket).await?, 16).ok()?;
            let mut chunk = vec![0u8; size];
            socket.read_exact(&mut chunk).await.ok()?;
            body.extend_from_slice(&chunk);
            read_line(socket).await?;
            if size == 0 {
                break;
            }
        }
    } else if let Some(length) = header("content-length") {
        body = vec![0u8; length.parse().ok()?];
        socket.read_exact(&mut body).await.ok()?;
    }
    Some(body)
}

/// Writes `reply` with a chunked body, one chunk for each part, each
/// flushed before the next part is looked at.
async fn write_reply(
    socket: &mut BufReader<TcpStream>,
    reply: Reply,
    sealer: Option<Sealer>,
) -> Option<()> {
    if let Some(hold) = &reply.hold {
        hold.notified().await;
    }
    // A response is sealed only if the request was, and the reply keeps to
    // the protocol.
    let mut sealer = sealer.filter(|_| !matches!(reply.nonce, NonceHeader::Absent));
    let mut head = format!("HTTP/1.1 {} Status\r\n", reply.status);
    for (name, value) in &reply.headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    if let Some(sealer) = &sealer {
        let honest = sealer.nonce_hex.as_str();
        let values = match reply.nonce {
            NonceHeader::Honest | NonceHeader::Absent => vec![honest],
            NonceHeader::Invalid(value) => vec![value],
            NonceHeader::Repeated => vec![honest, honest],
        };
        for value in values {
            head.push_str(&format!("Ehbp-Response-Nonce: {value}\r\n"));
        }
    }
    head.push_str("transfer-encoding: chunked\r\n\r\n");
    socket.write_all(head.as_bytes()).await.ok()?;
    socket.flush().await.ok()?;
    for part in reply.parts {
        let bytes = match (part, sealer.as_mut()) {
            (Part::Wait(gate), _) => {
                gate.notified().await;
                continue;
            }
            (Part::Withheld(plain), sealer) => {
                if let Some(sealer) = sealer {
                    sealer.frame(&plain);
                }
                break;
            }
            (Part::Data(plain) | Part::Tampered(plain) | Part::Cut(plain), None) => plain,
            (Part::Data(plain), Some(sealer)) => sealer.frame(&plain),
            (Part::Tampered(plain), Some(sealer)) => {
                let mut frame = sealer.frame(&plain);
                *frame.last_mut().expect("a frame") ^= 1;
                frame
            }
            (Part::Cut(plain), Some(sealer)) => {
                let mut frame = sealer.frame(&plain);
                frame.pop();
                frame
            }
        };
        // A chunk of no bytes is how a chunked body ends, so a part with
        // nothing to send must not be written as a chunk: the body would
        // end there, and the real end would follow it as stray bytes that
        // the client reads as its next response.
        if bytes.is_empty() {
            continue;
        }
        let mut chunk = format!("{:x}\r\n", bytes.len()).into_bytes();
        chunk.extend_from_slice(&bytes);
        chunk.extend_from_slice(b"\r\n");
        socket.write_all(&chunk).await.ok()?;
        socket.flush().await.ok()?;
    }
    socket.write_all(b"0\r\n\r\n").await.ok()?;
    socket.flush().await.ok()
}

// The client's side.

/// The mode. Every server of these tests is on a loopback address, which
/// no proxy of the test machine applies to.
pub(crate) fn mode() -> EhbpMode {
    EhbpMode::new().expect("mode")
}

/// Evidence that endorses `hpke`, in the MLKEM768-X25519 format when it
/// has that format's size and in the X25519 format otherwise.
pub(crate) fn evidence(name: &'static str, hpke: Option<&str>) -> Record {
    let format = if hpke.is_some_and(|key| key.len() == 2 * 1216) {
        KEY_MLKEM768_X25519_HPKE_V1_FORMAT
    } else {
        KEY_X25519_HPKE_V1_FORMAT
    };
    evidence_in(name, format, hpke)
}

/// Evidence that endorses `hpke` in `format`.
pub(crate) fn evidence_in(name: &'static str, format: &'static str, hpke: Option<&str>) -> Record {
    Record {
        name,
        tls: Some("tls".to_owned()),
        hpke: hpke.map(str::to_owned),
        hpke_format: format,
        hpke_pq: None,
        expires: None,
    }
}

fn bind(mode: &EhbpMode, hpke: Option<&str>) -> Result<Arc<dyn RoundTrip>, crate::Error> {
    mode.bind(&evidence("a", hpke))
}

fn bind_in(
    mode: &EhbpMode,
    format: &'static str,
    hpke: &str,
) -> Result<Arc<dyn RoundTrip>, crate::Error> {
    mode.bind(&evidence_in("a", format, Some(hpke)))
}

/// A transport bound to `key`, in its format.
fn bound(key: &Key) -> Arc<dyn RoundTrip> {
    bind_in(&mode(), key.format, &key.public_hex).expect("bound")
}

pub(crate) fn get(url: Url) -> Request {
    Request::new(Method::GET, url)
}

pub(crate) fn post(url: Url, body: impl Into<reqwest::Body>) -> Request {
    let mut request = Request::new(Method::POST, url);
    *request.body_mut() = Some(body.into());
    request
}

fn with_header(mut request: Request, name: &str, value: &str) -> Request {
    request.headers_mut().insert(
        HeaderName::from_bytes(name.as_bytes()).expect("name"),
        HeaderValue::from_str(value).expect("value"),
    );
    request
}

async fn text(response: Response) -> String {
    response.text().await.expect("a body")
}

async fn next_chunk(response: &mut Response) -> Result<Option<String>, reqwest::Error> {
    let chunk = tokio::time::timeout(PATIENCE, response.chunk())
        .await
        .expect("the body made no progress")?;
    Ok(chunk.map(|bytes| String::from_utf8(bytes.to_vec()).expect("text")))
}

/// The protocol's error code in the sources of `error`.
fn code_of(error: &(dyn StdError + 'static)) -> Option<Code> {
    let mut next = Some(error);
    while let Some(error) = next {
        if let Some(found) = error.downcast_ref::<tinfoil_ehbp::Error>() {
            return found.code();
        }
        next = error.source();
    }
    None
}

/// A failed request that says nothing about the keys.
fn ordinary(result: Result<Response, Failure>, kind: ErrorKind) -> crate::Error {
    let failure = result.expect_err("a failure");
    assert_eq!(failure.key, KeyFailure::None, "{}", failure.error);
    assert_eq!(failure.error.kind(), kind, "{}", failure.error);
    failure.error
}

/// A transport whose verifications return `records` in order, each valid
/// for an hour, connected on the first.
async fn transport(records: Vec<Record>) -> (Arc<Script>, Transport<Record>) {
    let clock = tokio_clock();
    let script = Script::new(records.into_iter().map(|mut record| {
        record.expires = Some(clock() + Duration::from_secs(3600));
        Step::Ready(Ok(record))
    }));
    let enclave = Enclave::from_source("enclave.example.com", script.source(), None, clock);
    let transport = Transport::connect(enclave, Arc::new(mode()), true)
        .await
        .expect("connected");
    (script, transport)
}

// Binding.

#[test]
fn evidence_without_an_hpke_key_cannot_be_bound() {
    let error = bind(&mode(), None).err().expect("no key");
    assert_eq!(error.kind(), ErrorKind::Attestation);
    assert!(
        error.to_string().contains("endorses no HPKE key"),
        "{error}"
    );
    assert!(
        error.to_string().contains("use the TLS transport mode"),
        "{error}"
    );
}

#[test]
fn an_hpke_key_that_is_not_32_bytes_of_hexadecimal_cannot_be_bound() {
    let good = key(1).public_hex;
    for bad in [
        String::new(),
        "zz".repeat(32),
        "01".repeat(31),
        "01".repeat(33),
        good[1..].to_owned(),
        format!("0x{}", &good[2..]),
        format!(" {good}"),
    ] {
        let error = bind(&mode(), Some(&bad)).err().expect("a malformed key");
        assert_eq!(error.kind(), ErrorKind::Attestation, "{bad:?}");
        assert!(
            error.to_string().contains("HPKE public key"),
            "{bad:?}: {error}"
        );
        assert_eq!(
            code_of(&error),
            Some(Code::InvalidKeyConfig),
            "{bad:?}: {error}"
        );
    }
}

/// `key`'s public key with its ML-KEM-768 part broken: its first
/// coefficient is 4095, above the modulus, so that the key fails the
/// encapsulation key check of FIPS 203 Section 7.2.
fn unreduced(key: &Key) -> String {
    let mut bytes = unhex(&key.public_hex);
    bytes[0] = 0xff;
    bytes[1] |= 0x0f;
    lower_hex(&bytes)
}

#[test]
fn an_hpke_key_binds_with_the_kem_that_its_format_names() {
    assert!(bind_in(&mode(), KEY_X25519_HPKE_V1_FORMAT, &key(1).public_hex).is_ok());
    assert!(
        bind_in(
            &mode(),
            KEY_MLKEM768_X25519_HPKE_V1_FORMAT,
            &hybrid_key(1).public_hex
        )
        .is_ok()
    );

    // A key whose size is not its format's: the verifier refuses such a
    // document, and the binding refuses it again.
    for (format, key) in [
        (KEY_X25519_HPKE_V1_FORMAT, hybrid_key(1).public_hex),
        (KEY_MLKEM768_X25519_HPKE_V1_FORMAT, key(1).public_hex),
    ] {
        let error = bind_in(&mode(), format, &key).err().expect("a mismatch");
        assert_eq!(error.kind(), ErrorKind::Attestation, "{format}");
        assert!(error.to_string().contains("size of its format"), "{error}");
    }
}

#[test]
fn an_hpke_key_in_an_unknown_format_cannot_be_bound() {
    let error = bind_in(
        &mode(),
        "https://example.com/key/future/v1",
        &key(1).public_hex,
    )
    .err()
    .expect("an unknown format");
    assert_eq!(error.kind(), ErrorKind::Attestation);
    assert!(error.to_string().contains("unknown format"), "{error}");
}

#[test]
fn a_hybrid_key_that_fails_the_ml_kem_key_check_cannot_be_bound() {
    let error = bind_in(
        &mode(),
        KEY_MLKEM768_X25519_HPKE_V1_FORMAT,
        &unreduced(&hybrid_key(1)),
    )
    .err()
    .expect("an invalid ML-KEM key");
    assert_eq!(error.kind(), ErrorKind::Attestation);
    assert!(error.to_string().contains("HPKE public key"), "{error}");
    assert_eq!(code_of(&error), Some(Code::InvalidKeyConfig), "{error}");
}

#[tokio::test]
async fn a_hybrid_key_that_fails_the_ml_kem_key_check_sends_nothing() {
    let held = hybrid_key(1);
    let server = serve(&held, |_| Reply::ok("unreachable")).await;
    let clock = tokio_clock();
    let mut record = evidence("a", Some(&unreduced(&held)));
    record.expires = Some(clock() + Duration::from_secs(3600));
    let script = Script::new([Step::Ready(Ok(record))]);
    let enclave = Enclave::from_source("enclave.example.com", script.source(), None, clock);
    let Err(error) = Transport::connect(enclave, Arc::new(mode()), true).await else {
        panic!("connected to a key that fails the ML-KEM key check");
    };
    assert_eq!(error.kind(), ErrorKind::Attestation, "{error}");
    assert_eq!((server.seen().len(), server.accepted()), (0, 0));
}

/// Evidence that endorses an X25519 `hpke` key and a post-quantum
/// `hpke-pq` key, valid for an hour on `clock`.
fn evidence_with_pq(hpke: &Key, pq: &str, clock: &crate::internal::Clock) -> Record {
    let mut record = evidence("a", Some(&hpke.public_hex));
    record.hpke_pq = Some(pq.to_owned());
    record.expires = Some(clock() + Duration::from_secs(3600));
    record
}

#[tokio::test]
async fn an_hpke_pq_key_that_fails_the_ml_kem_key_check_sends_nothing_and_does_not_fall_back() {
    // The enclave holds the `hpke` key, so a fallback to it would reach the
    // application.
    let (classical, pq) = (key(1), hybrid_key(2));
    let server = serve(&classical, |_| Reply::ok("fell back")).await;
    let clock = tokio_clock();
    let record = evidence_with_pq(&classical, &unreduced(&pq), &clock);
    let error = mode().bind(&record).err().expect("refused");
    assert_eq!(error.kind(), ErrorKind::Attestation, "{error}");
    assert_eq!(code_of(&error), Some(Code::InvalidKeyConfig), "{error}");

    let script = Script::new([Step::Ready(Ok(record))]);
    let enclave = Enclave::from_source("enclave.example.com", script.source(), None, clock);
    let Err(error) = Transport::connect(enclave, Arc::new(mode()), true).await else {
        panic!("connected to an hpke-pq key that fails the ML-KEM key check");
    };
    assert_eq!(error.kind(), ErrorKind::Attestation, "{error}");
    assert_eq!((server.seen().len(), server.accepted()), (0, 0));
}

#[test]
fn an_hpke_pq_key_without_an_hpke_key_cannot_be_bound() {
    let clock = tokio_clock();
    let mut record = evidence_with_pq(&key(1), &hybrid_key(2).public_hex, &clock);
    record.hpke = None;
    let error = mode().bind(&record).err().expect("refused");
    assert_eq!(error.kind(), ErrorKind::Attestation, "{error}");
    assert!(
        error.to_string().contains("endorses no HPKE key"),
        "{error}"
    );
}

#[test]
fn an_hpke_pq_key_of_the_x25519_size_cannot_be_bound() {
    // The client's checks refuse an `hpke-pq` item in another format
    // before a transport binds; a key of another size is refused here too.
    let clock = tokio_clock();
    let record = evidence_with_pq(&key(1), &key(2).public_hex, &clock);
    let error = mode().bind(&record).err().expect("refused");
    assert_eq!(error.kind(), ErrorKind::Attestation, "{error}");
    assert!(error.to_string().contains("size of its format"), "{error}");
}

#[test]
fn an_hpke_key_binds_in_either_case_of_hexadecimal() {
    let key = key(1).public_hex;
    assert!(bind(&mode(), Some(&key)).is_ok());
    assert!(bind(&mode(), Some(&key.to_uppercase())).is_ok());
}

// Request checks.

fn example(method: Method, url: &str) -> Request {
    Request::new(method, Url::parse(url).expect("url"))
}

fn refusal(request: &Request) -> String {
    let error = check_request(request).expect_err("refused");
    assert_eq!(error.kind(), ErrorKind::Configuration, "{error}");
    error.to_string()
}

#[test]
fn a_request_whose_traffic_would_continue_outside_its_bodies_is_refused() {
    let connect = example(Method::CONNECT, "https://enclave.example.com/");
    assert!(refusal(&connect).contains("CONNECT tunnel"));

    let upgrade = with_header(
        example(Method::GET, "https://enclave.example.com/v1/realtime"),
        "Upgrade",
        "websocket",
    );
    assert!(refusal(&upgrade).contains("protocol upgrade"));

    let empty = with_header(
        example(Method::GET, "https://enclave.example.com/v1/realtime"),
        "upgrade",
        "",
    );
    assert!(refusal(&empty).contains("protocol upgrade"));
}

#[test]
fn each_header_that_the_transport_sets_is_refused_whatever_its_spelling() {
    for name in [
        "Host",
        "host",
        "Content-Length",
        "CONTENT-LENGTH",
        "Transfer-Encoding",
        "transfer-encoding",
        "Ehbp-Encapsulated-Key",
        "EHBP-ENCAPSULATED-KEY",
        "Ehbp-Response-Nonce",
        "ehbp-response-nonce",
        "Ehbp-Anything-Else",
        "ehbp-",
    ] {
        let request = with_header(
            example(Method::POST, "https://enclave.example.com/v1/chat"),
            name,
            "1",
        );
        let message = refusal(&request);
        assert!(
            message.contains(&format!("`{}`", name.to_ascii_lowercase())),
            "{name}: {message}"
        );
    }
}

#[test]
fn a_reserved_header_is_found_among_other_headers() {
    let mut request = example(Method::POST, "https://enclave.example.com/v1/chat");
    for (name, value) in [
        ("authorization", "Bearer token"),
        ("content-type", "application/json"),
        ("ehbp-encapsulated-key", "00"),
        ("x-request-id", "1"),
    ] {
        request = with_header(request, name, value);
    }
    assert!(refusal(&request).contains("`ehbp-encapsulated-key`"));
}

#[test]
fn a_url_with_credentials_is_refused_without_being_repeated() {
    for url in [
        "https://user:hunter2@enclave.example.com/v1/models",
        "https://hunter2@enclave.example.com/v1/models",
        "https://:hunter2@enclave.example.com/v1/models",
    ] {
        let message = refusal(&example(Method::GET, url));
        assert!(message.contains("credentials"), "{message}");
        assert!(!message.contains("hunter2"), "{message}");
        assert!(!message.contains("enclave.example.com"), "{message}");
    }
}

#[test]
fn only_https_and_loopback_http_urls_are_accepted() {
    for url in [
        "http://enclave.example.com/v1/models",
        "http://10.0.0.1/v1/models",
        "http://localhost.example.com/",
        "ftp://enclave.example.com/",
        "ws://127.0.0.1/",
    ] {
        let message = refusal(&example(Method::GET, url));
        assert!(message.contains("loopback"), "{url}: {message}");
        assert!(!message.contains("example.com"), "{url}: {message}");
    }
}

#[test]
fn ordinary_requests_pass_the_checks() {
    for url in [
        "https://enclave.example.com/v1/models?limit=2",
        "https://proxy.example.com:8443/v1/models",
        "http://127.0.0.1:8080/v1/models",
        "http://localhost/v1/models",
        "http://[::1]:8080/v1/models",
    ] {
        check_request(&example(Method::GET, url)).expect(url);
    }
    let mut request = post(
        Url::parse("https://enclave.example.com/v1/chat").unwrap(),
        "{}",
    );
    for (name, value) in [
        ("authorization", "Bearer token"),
        ("content-type", "application/json"),
        ("x-tinfoil-enclave-url", "https://enclave.example.com"),
        ("connection", "keep-alive"),
    ] {
        request = with_header(request, name, value);
    }
    check_request(&request).expect("accepted");
}

#[tokio::test]
async fn a_refused_request_is_not_sent_and_starts_no_verification() {
    // The server holds another key than the evidence, so the first request
    // invalidates the verification: a request that passed the checks after
    // it would have to verify again.
    let (attested, held) = (key(1), key(2));
    let server = serve(&held, |_| Reply::ok("unreachable")).await;
    let (script, transport) = transport(vec![evidence("a", Some(&attested.public_hex))]).await;
    let rejected = transport
        .round_trip(post(server.url("/v1/chat"), "{}"))
        .await
        .expect_err("rejected");
    assert_eq!(rejected.key, KeyFailure::Rejected);
    assert_eq!((script.calls(), server.seen().len()), (1, 1));

    let mut refused = vec![
        Request::new(Method::CONNECT, server.url("/")),
        with_header(get(server.url("/v1/realtime")), "upgrade", "websocket"),
        get(Url::parse("http://enclave.example.com/v1/models").unwrap()),
    ];
    let mut with_credentials = server.url("/v1/models");
    with_credentials.set_username("user").unwrap();
    refused.push(get(with_credentials));
    for name in [
        "host",
        "content-length",
        "transfer-encoding",
        "ehbp-encapsulated-key",
        "ehbp-response-nonce",
        "ehbp-other",
    ] {
        refused.push(with_header(post(server.url("/v1/chat"), "{}"), name, "1"));
    }
    for request in refused {
        let what = format!("{} {:?}", request.method(), request.headers());
        ordinary(
            transport.round_trip(request).await,
            ErrorKind::Configuration,
        );
        assert_eq!(script.calls(), 1, "{what}: verified");
        assert_eq!(server.seen().len(), 1, "{what}: sent");
        assert_eq!(server.accepted(), 1, "{what}: connected");
    }
}

// Sealed exchanges.

#[tokio::test]
async fn a_json_body_is_sealed_on_the_wire_and_the_response_is_opened() {
    let key = key(1);
    let server = serve(&key, |seen| {
        let body = String::from_utf8(seen.body.clone()).expect("text");
        Reply::ok(&format!(r#"{{"echo":{body}}}"#))
            .status(201)
            .header("content-type", "application/json")
            .header("x-served-by", "enclave")
    })
    .await;
    let secret = r#"{"prompt":"a secret prompt"}"#;
    let request = with_header(
        with_header(
            post(server.url("/v1/chat?stream=false"), secret),
            "content-type",
            "application/json",
        ),
        "authorization",
        "Bearer token",
    );

    let response = bound(&key).round_trip(request).await.expect("a response");
    assert_eq!(response.status(), 201);
    assert_eq!(response.headers()["x-served-by"], "enclave");
    assert_eq!(response.headers()["content-type"], "application/json");
    assert_eq!(
        response.url().as_str(),
        server.url("/v1/chat?stream=false").as_str()
    );
    assert_eq!(
        text(response).await,
        r#"{"echo":{"prompt":"a secret prompt"}}"#
    );

    let seen = server.seen();
    assert_eq!(seen.len(), 1);
    let seen = &seen[0];
    assert_eq!(
        (seen.method.as_str(), seen.target.as_str()),
        ("POST", "/v1/chat?stream=false")
    );
    assert!(seen.sealed);
    assert_eq!(seen.body, secret.as_bytes());
    // The headers travel as they are; only the body is sealed.
    assert_eq!(seen.header("authorization"), Some("Bearer token"));
    assert_eq!(seen.header("content-type"), Some("application/json"));
    assert_eq!(seen.header("ehbp-encapsulated-key").map(str::len), Some(64));
    assert_eq!(seen.header("transfer-encoding"), Some("chunked"));
    assert_eq!(seen.header("content-length"), None);
    let wire = String::from_utf8_lossy(&seen.wire);
    assert!(!wire.contains("secret"), "the body is readable on the wire");
    // One frame: a length, the body and the 16 bytes of its tag.
    assert_eq!(seen.wire.len(), 4 + secret.len() + 16);
}

#[tokio::test]
async fn a_body_is_sealed_with_the_kem_of_the_attested_format_and_not_from_discovery() {
    // The enclave also advertises an X25519 key in its key discovery; the
    // client never asks for it.
    let advertised = key(9);
    for (key, kem_id, enc_size) in [
        (key(1), tinfoil_ehbp::KEM_X25519_HKDF_SHA256, 32),
        (
            hybrid_key(1),
            tinfoil_ehbp::KEM_MLKEM768_X25519,
            tinfoil_ehbp::MLKEM768_X25519_ENC_LENGTH,
        ),
    ] {
        let config = tinfoil_ehbp::ServerIdentity::from_public_key_hex(&advertised.public_hex)
            .expect("config")
            .marshal_public_config();
        let server = serve(&key, move |seen| {
            if seen.target == tinfoil_ehbp::KEYS_PATH {
                // Its body is not the binary key config; the client never asks.
                Reply::ok(&lower_hex(&config)).plaintext()
            } else {
                Reply::ok(&format!("opened {}", String::from_utf8_lossy(&seen.body)))
            }
        })
        .await;
        let transport = bound(&key);
        let response = transport
            .round_trip(post(server.url("/v1/chat"), "secret"))
            .await
            .expect("a response");
        assert_eq!(text(response).await, "opened secret", "{kem_id:#06x}");

        let seen = server.seen();
        assert_eq!(seen.len(), 1, "{kem_id:#06x}: discovery was consulted");
        assert_eq!(seen[0].target, "/v1/chat");
        assert!(seen[0].sealed);
        let enc = seen[0].header("ehbp-encapsulated-key").expect("enc");
        assert_eq!(enc.len(), 2 * enc_size, "{kem_id:#06x}");
    }
}

#[tokio::test]
async fn a_body_is_sealed_to_the_hpke_pq_key_when_the_enclave_endorses_one() {
    // The enclave endorses an X25519 `hpke` key and a hybrid `hpke-pq` key.
    // Its key discovery lists the X25519 key first and then another hybrid
    // key. The test enclave holds only the `hpke-pq` key, so a body sealed
    // to anything else would not open.
    let (classical, pq, advertised) = (key(1), hybrid_key(2), hybrid_key(3));
    let config_of = |key: &Key| {
        tinfoil_ehbp::ServerIdentity::from_public_key_hex(&key.public_hex)
            .expect("config")
            .marshal_public_config()
    };
    let config = [config_of(&classical), config_of(&advertised)].concat();
    let server = serve(&pq, move |seen| {
        if seen.target == tinfoil_ehbp::KEYS_PATH {
            Reply::ok(&lower_hex(&config)).plaintext()
        } else {
            Reply::ok(&format!("opened {}", String::from_utf8_lossy(&seen.body)))
        }
    })
    .await;
    let clock = tokio_clock();
    let transport = mode()
        .bind(&evidence_with_pq(&classical, &pq.public_hex, &clock))
        .expect("bound");
    let response = transport
        .round_trip(post(server.url("/v1/chat"), "secret"))
        .await
        .expect("a response");
    assert_eq!(text(response).await, "opened secret");

    let seen = server.seen();
    assert_eq!(seen.len(), 1, "discovery was consulted");
    assert!(seen[0].sealed);
    let enc = seen[0].header("ehbp-encapsulated-key").expect("enc");
    assert_eq!(enc.len(), 2 * tinfoil_ehbp::MLKEM768_X25519_ENC_LENGTH);
}

#[tokio::test]
async fn a_body_longer_than_a_frame_is_sealed_in_several() {
    let key = key(1);
    let server = serve(&key, |seen| Reply::ok(&seen.body.len().to_string())).await;
    let body = vec![b'x'; 3 * tinfoil_ehbp::REQUEST_FRAME_SIZE + 5];

    let response = bound(&key)
        .round_trip(post(server.url("/upload"), body.clone()))
        .await
        .expect("a response");
    assert_eq!(text(response).await, body.len().to_string());
    let seen = &server.seen()[0];
    assert_eq!(seen.body, body);
    assert_eq!(seen.wire.len(), body.len() + 4 * (4 + 16));
}

#[tokio::test]
async fn a_streamed_request_body_is_sealed_frame_by_frame() {
    let key = key(1);
    let server = serve(&key, |_| Reply::ok("done")).await;
    let parts = ["part one, ", "part two"].map(Ok::<_, std::io::Error>);
    let body = reqwest::Body::wrap_stream(futures_util::stream::iter(parts));

    let response = bound(&key)
        .round_trip(post(server.url("/upload"), body))
        .await
        .expect("a response");
    assert_eq!(text(response).await, "done");
    let seen = &server.seen()[0];
    assert!(seen.sealed);
    assert_eq!(seen.body, b"part one, part two");
    assert_eq!(seen.wire.len(), seen.body.len() + 2 * (4 + 16));
}

#[tokio::test]
async fn each_request_is_sealed_under_a_fresh_context() {
    let key = key(1);
    let server = serve(&key, |_| Reply::ok("ok")).await;
    let bound = bound(&key);
    for _ in 0..2 {
        let response = bound.round_trip(post(server.url("/"), "same body")).await;
        text(response.expect("a response")).await;
    }
    let seen = server.seen();
    assert_ne!(
        seen[0].header("ehbp-encapsulated-key"),
        seen[1].header("ehbp-encapsulated-key")
    );
    assert_ne!(seen[0].wire, seen[1].wire);
}

#[tokio::test]
async fn a_request_without_a_body_is_sent_and_answered_in_plaintext() {
    let key = key(1);
    let server = serve(&key, |seen| {
        Reply::ok(if seen.sealed { "sealed" } else { "plain" })
    })
    .await;
    let bound = bound(&key);

    let requests = [
        get(server.url("/v1/models")),
        post(server.url("/v1/models"), ""),
        post(server.url("/v1/models"), Vec::new()),
    ];
    for request in requests {
        let response = bound.round_trip(request).await.expect("a response");
        assert_eq!(response.status(), 200);
        assert_eq!(text(response).await, "plain");
    }
    for seen in server.seen() {
        assert!(!seen.sealed);
        assert_eq!(seen.header("ehbp-encapsulated-key"), None);
        assert!(seen.wire.is_empty());
    }
}

#[tokio::test]
async fn a_streamed_response_is_delivered_frame_by_frame_as_it_arrives() {
    let key = key(1);
    let release = Arc::new(Notify::new());
    let gate = Arc::clone(&release);
    let server = serve(&key, move |_| {
        Reply::parts(vec![
            data("data: one\n\n"),
            Part::Wait(Arc::clone(&gate)),
            data("data: two\n\n"),
            data("data: [DONE]\n\n"),
        ])
        .header("content-type", "text/event-stream")
    })
    .await;

    let mut response = tokio::time::timeout(
        PATIENCE,
        bound(&key).round_trip(post(server.url("/v1/chat"), r#"{"stream":true}"#)),
    )
    .await
    .expect("the response waited for its whole body")
    .expect("a response");
    assert_eq!(response.headers()["content-type"], "text/event-stream");
    // The server sends nothing after the first event until it is released,
    // which happens only here, after the first event has been read.
    assert_eq!(
        next_chunk(&mut response).await.expect("first"),
        Some("data: one\n\n".to_owned())
    );
    release.notify_one();
    assert_eq!(
        next_chunk(&mut response).await.expect("second"),
        Some("data: two\n\n".to_owned())
    );
    assert_eq!(
        next_chunk(&mut response).await.expect("third"),
        Some("data: [DONE]\n\n".to_owned())
    );
    assert_eq!(next_chunk(&mut response).await.expect("end"), None);
}

#[tokio::test]
async fn a_sealed_error_response_is_opened_whatever_its_status() {
    let key = key(1);
    let server = serve(&key, |_| Reply::ok("model not found").status(404)).await;
    let response = bound(&key)
        .round_trip(post(server.url("/v1/chat"), "{}"))
        .await
        .expect("a response");
    assert_eq!(response.status(), 404);
    assert_eq!(text(response).await, "model not found");
}

// Streams that produce no data.

fn empty_stream() -> reqwest::Body {
    let nothing = [Ok::<_, std::io::Error>(""), Ok("")];
    reqwest::Body::wrap_stream(futures_util::stream::iter(nothing))
}

#[tokio::test]
async fn a_success_to_an_empty_streamed_body_is_refused() {
    let key = key(1);
    for status in [200, 204, 299] {
        let server = serve(&key, move |_| Reply::ok("forged answer").status(status)).await;
        let result = bound(&key)
            .round_trip(post(server.url("/v1/chat"), empty_stream()))
            .await;
        let error = ordinary(result, ErrorKind::Attestation);
        assert!(error.to_string().contains("produced no data"), "{error}");
        assert!(!error.to_string().contains("forged"), "{error}");

        // Nothing was sealed: the request went out without a body.
        let seen = &server.seen()[0];
        assert!(!seen.sealed);
        assert_eq!(seen.header("ehbp-encapsulated-key"), None);
        assert!(seen.wire.is_empty());
    }
}

#[tokio::test]
async fn a_response_nonce_to_an_empty_streamed_body_is_refused() {
    let key = key(1);
    let server = serve(&key, |_| {
        Reply::ok("unopened")
            .status(500)
            .header("Ehbp-Response-Nonce", &"00".repeat(32))
    })
    .await;
    let result = bound(&key)
        .round_trip(post(server.url("/v1/chat"), empty_stream()))
        .await;
    ordinary(result, ErrorKind::Attestation);
}

#[tokio::test]
async fn an_error_to_an_empty_streamed_body_passes_through() {
    let key = key(1);
    let long = format!(
        r#"{{"type":"about:blank","detail":"{}"}}"#,
        "x".repeat(100_000)
    );
    let mismatch = format!(r#"{{"type":"{}"}}"#, tinfoil_ehbp::KEY_CONFIG_PROBLEM_TYPE);
    let answers = [
        (404, "text/plain", "not found".to_owned()),
        (302, "text/plain", String::new()),
        (
            422,
            "application/json",
            r#"{"detail":"invalid"}"#.to_owned(),
        ),
        (
            422,
            "application/problem+json",
            r#"{"type":"about:blank"}"#.to_owned(),
        ),
        (422, "application/problem+json", "not json".to_owned()),
        // The key-configuration problem under another status or media
        // type.
        (400, "application/problem+json", mismatch.clone()),
        (422, "application/json", mismatch),
        // Longer than a problem that is read.
        (422, "application/problem+json", long),
    ];
    for (status, media_type, body) in answers {
        let answer = body.clone();
        let server = serve(&key, move |_| {
            Reply::ok(&answer)
                .status(status)
                .header("content-type", media_type)
                .header("x-served-by", "proxy")
        })
        .await;
        let response = bound(&key)
            .round_trip(post(server.url("/v1/chat?n=1"), empty_stream()))
            .await
            .expect("an ordinary response");
        assert_eq!(response.status(), status);
        assert_eq!(response.headers()["x-served-by"], "proxy");
        assert_eq!(response.url().as_str(), server.url("/v1/chat?n=1").as_str());
        assert_eq!(text(response).await, body, "{status} {media_type}");
    }
}

#[tokio::test]
async fn the_key_configuration_problem_to_an_empty_streamed_body_is_an_error_but_no_key_failure() {
    let key = key(1);
    let server = serve(&key, |seen| {
        if seen.target == "/problem" {
            Reply::key_mismatch()
        } else {
            Reply::ok("ok")
        }
    })
    .await;
    let (script, transport) = transport(vec![evidence("a", Some(&key.public_hex))]).await;

    let result = transport
        .round_trip(post(server.url("/problem"), empty_stream()))
        .await;
    let error = ordinary(result, ErrorKind::Attestation);
    assert!(error.to_string().contains("sent unsealed"), "{error}");
    assert!(!server.seen()[0].sealed);

    // The verification stays: the next request is sent under it.
    let response = transport
        .round_trip(post(server.url("/v1/chat"), "{}"))
        .await
        .expect("a response");
    assert_eq!(text(response).await, "ok");
    assert_eq!(script.calls(), 1);
}

#[tokio::test]
async fn the_key_configuration_problem_to_a_streamed_body_with_data_is_a_key_failure() {
    let (attested, held) = (key(1), key(2));
    let server = serve(&held, |_| Reply::ok("unreachable")).await;
    let (script, transport) = transport(vec![evidence("a", Some(&attested.public_hex))]).await;
    let parts = ["", "data"].map(Ok::<_, std::io::Error>);
    let body = reqwest::Body::wrap_stream(futures_util::stream::iter(parts));

    let failure = transport
        .round_trip(post(server.url("/v1/chat"), body))
        .await
        .expect_err("rejected");
    assert_eq!(failure.key, KeyFailure::Rejected);
    assert_eq!(script.calls(), 1);
}

#[tokio::test]
async fn a_problem_that_is_no_key_failure_keeps_its_body_after_a_streamed_request() {
    let key = key(1);
    let server = serve(&key, |_| {
        Reply::parts(vec![
            data(r#"{"type":"about:blank","#),
            data(r#""title":"invalid"}"#),
        ])
        .status(422)
        .header("content-type", "application/problem+json")
        .plaintext()
    })
    .await;
    let body = reqwest::Body::wrap_stream(futures_util::stream::iter([Ok::<_, std::io::Error>(
        "data",
    )]));
    let response = bound(&key)
        .round_trip(post(server.url("/v1/chat"), body))
        .await
        .expect("an ordinary response");
    assert!(server.seen()[0].sealed);
    assert_eq!(response.status(), 422);
    assert_eq!(
        text(response).await,
        r#"{"type":"about:blank","title":"invalid"}"#
    );
}

// Responses that are not sealed.

#[tokio::test]
async fn a_plaintext_success_to_a_sealed_request_is_refused() {
    let key = key(1);
    for status in [200, 201, 204, 299] {
        let server = serve(&key, move |_| {
            Reply::ok("forged answer").status(status).plaintext()
        })
        .await;
        let result = bound(&key)
            .round_trip(post(server.url("/v1/chat"), "{}"))
            .await;
        let error = ordinary(result, ErrorKind::Attestation);
        assert_eq!(
            code_of(&error),
            Some(Code::MissingResponseNonce),
            "{status}: {error}"
        );
        assert!(!error.to_string().contains("forged"), "{error}");
        assert_eq!(server.seen().len(), 1);
    }
}

#[tokio::test]
async fn a_plaintext_error_to_a_sealed_request_passes_through() {
    let key = key(1);
    for status in [400, 401, 429, 500, 502] {
        let server = serve(&key, move |_| {
            Reply::ok("bad gateway").status(status).plaintext()
        })
        .await;
        let response = bound(&key)
            .round_trip(post(server.url("/v1/chat"), "{}"))
            .await
            .expect("a response");
        assert_eq!(response.status(), status);
        assert_eq!(text(response).await, "bad gateway");
    }
}

#[tokio::test]
async fn a_response_with_a_bad_nonce_is_refused_whatever_its_status() {
    let key = key(1);
    let nonces: [(fn() -> NonceHeader, Code); 4] = [
        (|| NonceHeader::Invalid("abcd"), Code::InvalidResponseNonce),
        (
            || NonceHeader::Invalid("not hexadecimal"),
            Code::InvalidResponseNonce,
        ),
        (|| NonceHeader::Invalid(""), Code::InvalidResponseNonce),
        (|| NonceHeader::Repeated, Code::DuplicateResponseNonce),
    ];
    for (nonce, code) in nonces {
        for status in [200, 500] {
            let server = serve(&key, move |_| {
                Reply::ok("answer").status(status).nonce(nonce())
            })
            .await;
            let result = bound(&key)
                .round_trip(post(server.url("/v1/chat"), "{}"))
                .await;
            let error = ordinary(result, ErrorKind::Attestation);
            assert_eq!(code_of(&error), Some(code), "{status}: {error}");
        }
    }
}

#[tokio::test]
async fn a_tampered_frame_fails_the_body_and_releases_nothing_after_it() {
    let key = key(1);
    let server = serve(&key, |_| {
        Reply::parts(vec![
            data("authentic"),
            Part::Tampered(b"tampered".to_vec()),
            data("after"),
        ])
    })
    .await;
    let mut response = bound(&key)
        .round_trip(post(server.url("/v1/chat"), "{}"))
        .await
        .expect("a response");
    assert_eq!(
        next_chunk(&mut response).await.expect("the first frame"),
        Some("authentic".to_owned())
    );
    let error = next_chunk(&mut response).await.expect_err("tampered");
    assert_eq!(code_of(&error), Some(Code::AeadDecryptFailed), "{error:?}");
    // The stream has ended: the frame after the tampered one never
    // arrives.
    let after = next_chunk(&mut response).await;
    assert!(!matches!(after, Ok(Some(_))), "{after:?}");
}

// Limits of the protocol. The frames of a sealed response authenticate
// their content and their order, and nothing marks the last one. These
// tests record what follows from that, so that a version of the protocol
// that authenticates the end of a response has to change them.

#[tokio::test]
async fn limit_of_the_protocol_a_sealed_response_that_ends_at_a_frame_boundary_is_accepted() {
    let key = key(1);
    let server = serve(&key, |_| {
        Reply::parts(vec![
            data("part one, "),
            Part::Withheld(b"part two".to_vec()),
            data("never sent either"),
        ])
    })
    .await;
    let response = bound(&key)
        .round_trip(post(server.url("/v1/chat"), "{}"))
        .await
        .expect("a response");
    assert_eq!(response.status(), StatusCode::OK);
    // The read ends without an error: the body looks complete.
    let body = tokio::time::timeout(PATIENCE, response.bytes())
        .await
        .expect("the body ends")
        .expect("no error at the early end");
    assert_eq!(&body[..], b"part one, ");
}

#[tokio::test]
async fn a_sealed_success_without_any_frame_is_refused() {
    let key = key(1);
    // Nothing was sealed, or everything that was sealed is withheld: with no
    // frame, nothing shows that the enclave answered.
    for withheld in [false, true] {
        let server = serve(&key, move |_| {
            Reply::parts(if withheld {
                vec![Part::Withheld(b"the whole answer".to_vec())]
            } else {
                Vec::new()
            })
        })
        .await;
        // The response is held back until a frame authenticates, so the
        // request fails, and the failure says nothing about the keys.
        let result = tokio::time::timeout(
            PATIENCE,
            bound(&key).round_trip(post(server.url("/v1/chat"), "{}")),
        )
        .await
        .expect("the request ends");
        let error = ordinary(result, ErrorKind::Attestation);
        assert_eq!(code_of(&error), Some(Code::FramingTruncated), "{error:?}");
    }
}

#[tokio::test]
async fn a_tampered_first_frame_releases_no_plaintext() {
    let key = key(1);
    let server = serve(&key, |_| {
        Reply::parts(vec![Part::Tampered(b"tampered".to_vec())])
    })
    .await;
    // The response is held back until its first frame authenticates, so
    // the request fails before any of it reaches the caller, and the
    // failure says nothing about the keys.
    let result = bound(&key)
        .round_trip(post(server.url("/v1/chat"), "{}"))
        .await;
    let error = ordinary(result, ErrorKind::Attestation);
    assert_eq!(code_of(&error), Some(Code::AeadDecryptFailed), "{error:?}");
}

#[tokio::test]
async fn a_body_that_ends_inside_a_frame_is_an_error_not_a_short_body() {
    let key = key(1);
    let server = serve(&key, |_| {
        Reply::parts(vec![data("whole"), Part::Cut(b"cut short".to_vec())])
    })
    .await;
    let mut response = bound(&key)
        .round_trip(post(server.url("/v1/chat"), "{}"))
        .await
        .expect("a response");
    assert_eq!(
        next_chunk(&mut response).await.expect("the first frame"),
        Some("whole".to_owned())
    );
    let error = next_chunk(&mut response).await.expect_err("truncated");
    assert_eq!(code_of(&error), Some(Code::FramingTruncated), "{error:?}");
}

// Key rejection.

#[tokio::test]
async fn a_body_sealed_to_a_key_that_the_peer_lacks_is_a_key_failure() {
    let (attested, held) = (key(1), key(2));
    let server = serve(&held, |_| Reply::ok("unreachable")).await;
    let failure = bound(&attested)
        .round_trip(post(server.url("/v1/chat"), "{}"))
        .await
        .expect_err("rejected");
    assert_eq!(failure.key, KeyFailure::PeerLacksKey);
    assert_eq!(failure.error.kind(), ErrorKind::Attestation);
    assert_eq!(code_of(&failure.error), Some(Code::KeyConfigMismatch));
    assert!(
        failure
            .error
            .to_string()
            .contains("does not hold the HPKE key"),
        "{}",
        failure.error
    );
}

#[tokio::test]
async fn only_the_key_configuration_problem_is_a_key_failure() {
    let key = key(1);
    let problem = tinfoil_ehbp::KEY_CONFIG_PROBLEM_TYPE;
    let mismatch = format!(r#"{{"type":"{problem}"}}"#);
    // The status, the media type and the problem type, each wrong in turn.
    let others: [(u16, &str, String); 6] = [
        (400, "application/problem+json", mismatch.clone()),
        (500, "application/problem+json", mismatch.clone()),
        (422, "application/json", mismatch.clone()),
        (422, "text/plain", mismatch.clone()),
        (
            422,
            "application/problem+json",
            r#"{"type":"about:blank"}"#.to_owned(),
        ),
        (422, "application/problem+json", "not json".to_owned()),
    ];
    for (status, media_type, body) in others {
        let answer = body.clone();
        let server = serve(&key, move |_| {
            Reply::ok(&answer)
                .status(status)
                .header("content-type", media_type)
                .plaintext()
        })
        .await;
        let response = bound(&key)
            .round_trip(post(server.url("/v1/chat"), "{}"))
            .await
            .expect("an ordinary response");
        assert_eq!(response.status(), status);
        assert_eq!(text(response).await, body, "{status} {media_type}");
    }

    // All three right, with parameters on the media type.
    let server = serve(&key, move |_| {
        Reply::ok(&mismatch)
            .status(422)
            .header("content-type", "Application/Problem+JSON; charset=utf-8")
            .plaintext()
    })
    .await;
    let failure = bound(&key)
        .round_trip(post(server.url("/v1/chat"), "{}"))
        .await
        .expect_err("rejected");
    assert_eq!(failure.key, KeyFailure::PeerLacksKey);

    // A request without a body was sealed to no key, so no answer to it
    // says anything about one.
    let response = bound(&key)
        .round_trip(get(server.url("/v1/models")))
        .await
        .expect("an ordinary response");
    assert_eq!(response.status(), 422);
}

#[tokio::test]
async fn a_rejected_request_succeeds_once_more_under_a_new_verification() {
    let (old, new) = (key(1), key(2));
    let server = serve(&new, |seen| {
        Reply::ok(&format!("opened {}", String::from_utf8_lossy(&seen.body)))
    })
    .await;
    let (script, transport) = transport(vec![
        evidence("old", Some(&old.public_hex)),
        evidence("new", Some(&new.public_hex)),
    ])
    .await;
    let request = post(server.url("/v1/chat"), "the body");
    let replay = request.try_clone().expect("a body held in memory");

    let failure = transport.round_trip(request).await.expect_err("rejected");
    assert_eq!(failure.key, KeyFailure::Rejected);
    assert_eq!(failure.error.kind(), ErrorKind::Attestation);
    // The rejection alone verifies nothing.
    assert_eq!(script.calls(), 1);

    let response = transport.round_trip(replay).await.expect("a response");
    assert_eq!(text(response).await, "opened the body");
    assert_eq!(script.calls(), 2);
    assert_eq!(transport.last_success().name, "new");

    let seen = server.seen();
    assert_eq!(seen.len(), 2);
    assert!(
        !seen[0].sealed,
        "the server opened a body sealed to the old key"
    );
    assert!(seen[1].sealed);
    // The replay went out on a connection of the new binding.
    assert_eq!(server.accepted(), 2);

    // The new verification stays: the next request needs no other.
    let response = transport
        .round_trip(post(server.url("/v1/chat"), "next"))
        .await
        .expect("a response");
    assert_eq!(text(response).await, "opened next");
    assert_eq!((script.calls(), server.accepted()), (2, 2));
}

// The local server itself.

#[tokio::test]
async fn the_local_server_leaves_no_stray_bytes_after_an_empty_unsealed_response() {
    // Two plain requests on one connection, written by hand: whatever the
    // server sends after the end of the first response is read as the
    // start of the second.
    let server = serve(&key(1), |_| Reply::ok("").status(302)).await;
    let address = server.url.socket_addrs(|| None).expect("address");
    let mut socket = TcpStream::connect(address.as_slice())
        .await
        .expect("connected");
    let request = b"GET / HTTP/1.1\r\nhost: local\r\n\r\n";
    let end = b"\r\n0\r\n\r\n";

    let mut received = Vec::new();
    for _ in 0..2 {
        socket.write_all(request).await.expect("written");
        let read = async {
            let mut buffer = [0u8; 1024];
            while !received.ends_with(end) {
                let n = socket.read(&mut buffer).await.expect("read");
                assert_ne!(n, 0, "the server closed the connection");
                received.extend_from_slice(&buffer[..n]);
            }
        };
        tokio::time::timeout(Duration::from_secs(10), read)
            .await
            .expect("a response");
        // Each response is one head and one end of body, and nothing else.
        let text = String::from_utf8_lossy(&received);
        assert!(text.starts_with("HTTP/1.1 302 "), "{text:?}");
        assert_eq!(text.matches("0\r\n\r\n").count(), 1, "{text:?}");
        received.clear();
    }
}

// The carrier.

#[tokio::test]
async fn a_redirect_is_never_followed_and_fails_a_sealed_request() {
    let key = key(1);
    let server = serve(&key, |seen| {
        Reply::ok("")
            .status(if seen.method == "GET" { 302 } else { 307 })
            .header("location", "/elsewhere")
    })
    .await;
    let bound = bound(&key);

    // A request without a body is not sealed: its redirect is handed back.
    let response = bound
        .round_trip(get(server.url("/v1/models")))
        .await
        .expect("a response");
    assert_eq!(response.status(), 302);
    assert_eq!(response.headers()["location"], "/elsewhere");
    text(response).await;

    // Nothing authenticates where a redirect points, so one that answers a
    // sealed request fails it.
    let result = bound.round_trip(post(server.url("/v1/chat"), "{}")).await;
    let error = ordinary(result, ErrorKind::Attestation);
    assert_eq!(code_of(&error), Some(Code::UnexpectedRedirect), "{error}");

    let targets: Vec<String> = server.seen().into_iter().map(|seen| seen.target).collect();
    assert_eq!(targets, ["/v1/models", "/v1/chat"]);
}

#[tokio::test]
async fn connections_are_reused_within_a_binding_and_not_across_bindings() {
    let key = key(1);
    let server = serve(&key, |_| Reply::ok("ok")).await;
    let mode = mode();
    let first = bind(&mode, Some(&key.public_hex)).expect("bound");
    for request in [
        post(server.url("/a"), "{}"),
        get(server.url("/b")),
        post(server.url("/c"), "{}"),
    ] {
        text(first.round_trip(request).await.expect("a response")).await;
    }
    assert_eq!(server.accepted(), 1);

    // A binding to the same key, as after a new verification.
    let second = bind(&mode, Some(&key.public_hex)).expect("bound");
    for _ in 0..2 {
        text(
            second
                .round_trip(get(server.url("/d")))
                .await
                .expect("a response"),
        )
        .await;
    }
    assert_eq!(server.accepted(), 2);

    // The first binding still has its own connection.
    text(
        first
            .round_trip(get(server.url("/e")))
            .await
            .expect("a response"),
    )
    .await;
    assert_eq!(server.accepted(), 2);
    assert_eq!(server.seen().len(), 6);
}

#[tokio::test]
async fn dropping_a_response_in_the_middle_of_its_body_leaves_the_binding_usable() {
    let key = key(1);
    let never = Arc::new(Notify::new());
    let gate = Arc::clone(&never);
    let server = serve(&key, move |seen| {
        if seen.target == "/stream" {
            Reply::parts(vec![
                data("first"),
                Part::Wait(Arc::clone(&gate)),
                data("never"),
            ])
        } else {
            Reply::ok("whole")
        }
    })
    .await;
    let bound = bound(&key);

    let mut response = bound
        .round_trip(post(server.url("/stream"), "{}"))
        .await
        .expect("a response");
    assert_eq!(
        next_chunk(&mut response).await.expect("first"),
        Some("first".to_owned())
    );
    drop(response);

    for _ in 0..2 {
        let response =
            tokio::time::timeout(PATIENCE, bound.round_trip(post(server.url("/next"), "{}")))
                .await
                .expect("the binding is stuck")
                .expect("a response");
        assert_eq!(text(response).await, "whole");
    }
    // The abandoned connection is not reused; the one after it is.
    assert_eq!(server.accepted(), 2);
}

#[tokio::test]
async fn dropping_a_request_before_its_response_leaves_the_binding_usable() {
    let key = key(1);
    let arrived = Arc::new(Notify::new());
    let never = Arc::new(Notify::new());
    let (signal, gate) = (Arc::clone(&arrived), Arc::clone(&never));
    let server = serve(&key, move |seen| {
        if seen.target == "/slow" {
            signal.notify_one();
            Reply::never(&gate)
        } else {
            Reply::ok("whole")
        }
    })
    .await;
    let bound = bound(&key);

    // The request is dropped while it waits for a response that the server
    // has not started.
    let slow = bound.round_trip(post(server.url("/slow"), "{}"));
    tokio::select! {
        result = slow => panic!("the server never answers: {result:?}"),
        () = arrived.notified() => {}
    }

    for _ in 0..2 {
        let response =
            tokio::time::timeout(PATIENCE, bound.round_trip(post(server.url("/next"), "{}")))
                .await
                .expect("the binding is stuck")
                .expect("a response");
        assert_eq!(text(response).await, "whole");
    }
    assert_eq!(server.accepted(), 2);
}

/// A listener that stands for a forward proxy: it answers every request
/// with `502`, and its server records what it received.
async fn proxy() -> (reqwest::Proxy, Server) {
    let listener = serve(&key(9), |_| Reply::ok("").status(502)).await;
    let origin = listener.url.origin().ascii_serialization();
    (reqwest::Proxy::all(origin).expect("proxy"), listener)
}

#[tokio::test]
async fn a_loopback_request_connects_directly_whatever_the_proxy_settings() {
    let key = key(1);
    let (proxy, listener) = proxy().await;
    let server = serve(&key, |_| Reply::ok("direct")).await;
    let mode = EhbpMode {
        proxy: Some(proxy),
        roots: None,
    };
    let bound = bind(&mode, Some(&key.public_hex)).expect("bound");

    for request in [
        get(server.url("/v1/models?key=secret")),
        with_header(
            post(server.url("/v1/chat"), "{}"),
            "authorization",
            "Bearer token",
        ),
    ] {
        let response = bound.round_trip(request).await.expect("a response");
        assert_eq!(text(response).await, "direct");
    }
    assert_eq!(server.seen().len(), 2);
    assert_eq!(listener.accepted(), 0, "{:?}", listener.seen());
}

#[tokio::test]
async fn a_request_to_another_host_goes_through_the_proxy() {
    let key = key(1);
    let (proxy, listener) = proxy().await;
    let mode = EhbpMode {
        proxy: Some(proxy),
        roots: None,
    };
    let bound = bind(&mode, Some(&key.public_hex)).expect("bound");

    // The proxy refuses the tunnel, so nothing leaves the machine.
    let url = Url::parse("https://enclave.example.com/v1/models").unwrap();
    let result = bound.round_trip(get(url)).await;
    ordinary(result, ErrorKind::Network);
    assert_eq!(listener.accepted(), 1);
    let seen = &listener.seen()[0];
    assert_eq!(
        (seen.method.as_str(), seen.target.as_str()),
        ("CONNECT", "enclave.example.com:443")
    );
}

#[tokio::test]
async fn a_binding_sends_no_plaintext_request_to_another_host_even_when_asked_directly() {
    // The request checks refuse such a request; this is the binding by
    // itself, as a request would meet it that had passed them by. A proxy
    // is configured, and would receive a plaintext request whole.
    let key = key(1);
    let (proxy, listener) = proxy().await;
    let mode = EhbpMode {
        proxy: Some(proxy),
        roots: None,
    };
    let bound = bind(&mode, Some(&key.public_hex)).expect("bound");

    for request in [
        get(Url::parse("http://enclave.example.com/v1/models?key=hunter2").unwrap()),
        with_header(
            post(
                Url::parse("http://enclave.example.com/v1/chat?key=hunter2").unwrap(),
                "{}",
            ),
            "authorization",
            "Bearer token",
        ),
        get(Url::parse("http://10.255.255.1/v1/models?key=hunter2").unwrap()),
    ] {
        let failure = tokio::time::timeout(PATIENCE, bound.round_trip(request))
            .await
            .expect("refused without waiting for a connection")
            .expect_err("refused");
        assert_eq!(failure.key, KeyFailure::None, "{}", failure.error);
        let error = failure.error;
        assert!(
            !format!("{error} {error:?}").contains("hunter2"),
            "{error:?}"
        );
    }
    // Nothing reached the proxy.
    assert_eq!(listener.accepted(), 0, "{:?}", listener.seen());

    // Plain `http` to a loopback host is still carried, directly.
    let server = serve(&key, |_| Reply::ok("direct")).await;
    let response = bound
        .round_trip(post(server.url("/v1/chat"), "{}"))
        .await
        .expect("a response");
    assert_eq!(text(response).await, "direct");
    assert_eq!(listener.accepted(), 0);
}

#[tokio::test]
async fn a_connection_failure_is_a_network_error_that_does_not_repeat_the_url() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    drop(listener);
    let url = Url::parse(&format!("http://{address}/v1/chat?key=hunter2")).unwrap();

    let result = bound(&key(1)).round_trip(post(url, "{}")).await;
    let error = ordinary(result, ErrorKind::Network);
    assert!(!error.is_timeout());
    assert!(
        !format!("{error} {error:?}").contains("hunter2"),
        "{error:?}"
    );
}

// Time is paused, and advances by itself to the request's deadline once
// nothing else can run: the server never answers.
#[tokio::test(start_paused = true)]
async fn a_request_timeout_is_a_network_error_marked_as_a_timeout() {
    let key = key(1);
    let never = Arc::new(Notify::new());
    let gate = Arc::clone(&never);
    let server = serve(&key, move |_| Reply::never(&gate)).await;
    let mut request = post(server.url("/v1/chat"), "{}");
    *request.timeout_mut() = Some(Duration::from_secs(5));
    let result = bound(&key).round_trip(request).await;
    let error = ordinary(result, ErrorKind::Network);
    assert!(error.is_timeout(), "{error:?}");
}

// Over HTTP/2, against a local TLS server.

mod over_tls {
    use std::convert::Infallible;

    use http_body_util::{BodyExt, StreamBody};
    use hyper::body::{Bytes, Frame};

    use super::*;
    use crate::internal::transport::tls::testing::made::{KEY_A, LEAF_A};
    use crate::internal::transport::tls::testing::{
        Handler, Protocols, Seen, full, refused_certificate, roots, serve,
    };

    fn https(port: u16, path: &str) -> Url {
        Url::parse(&format!("https://127.0.0.1:{port}{path}")).expect("url")
    }

    #[tokio::test]
    async fn the_carrier_offers_http2_then_http1() {
        let handler: Handler = Arc::new(|_| Box::pin(async { hyper::Response::new(full("")) }));
        let server = serve(&LEAF_A, &KEY_A, Protocols::Both, handler).await;
        // The carrier trusts only the compiled-in roots, so the handshake
        // with the local server fails; what it offered is on record by
        // then.
        let sent = bound(&key(1)).round_trip(post(https(server.port, "/"), "{}"));
        let result = tokio::time::timeout(PATIENCE, sent).await.expect("in time");
        assert!(result.is_err());
        assert_eq!(server.offered(), [["h2", "http/1.1"]]);
        assert!(server.seen().is_empty());
    }

    #[tokio::test]
    async fn the_carrier_offers_the_provider_defaults_and_agrees_on_x25519mlkem768() {
        let handler: Handler = Arc::new(|_| Box::pin(async { hyper::Response::new(full("ok")) }));
        let server = serve(&LEAF_A, &KEY_A, Protocols::Both, handler).await;
        let mode = EhbpMode {
            proxy: None,
            roots: Some(roots()),
        };
        let bound = bind(&mode, Some(&key(1).public_hex)).expect("bound");
        // A request without a body is not sealed, so the server needs no
        // key to answer it.
        let sent = bound.round_trip(get(https(server.port, "/v1/models")));
        let response = tokio::time::timeout(PATIENCE, sent)
            .await
            .expect("in time")
            .expect("a response");
        assert_eq!(text(response).await, "ok");
        assert_eq!(server.versions(), [Some(rustls::ProtocolVersion::TLSv1_3)]);
        assert_eq!(server.groups(), [Some(rustls::NamedGroup::X25519MLKEM768)]);
        server.assert_offered_the_defaults();
    }

    #[tokio::test]
    async fn a_server_without_tls_1_3_or_a_hybrid_group_is_reached() {
        for protocols in [Protocols::BothOverTls12, Protocols::BothWithClassicalGroups] {
            let handler: Handler =
                Arc::new(|_| Box::pin(async { hyper::Response::new(full("ok")) }));
            let server = serve(&LEAF_A, &KEY_A, protocols, handler).await;
            // A carrier that trusts the tests' authority: a request
            // without a body, which is not sealed, gets its answer.
            let trusting = EhbpMode {
                proxy: None,
                roots: Some(roots()),
            };
            let trusted = bind(&trusting, Some(&key(1).public_hex)).expect("bound");
            let sent = trusted.round_trip(get(https(server.port, "/v1/models")));
            let response = tokio::time::timeout(PATIENCE, sent)
                .await
                .expect("in time")
                .expect("a response");
            assert_eq!(text(response).await, "ok", "{protocols:?}");

            // The production carrier gets as far as the certificate, which
            // its roots do not accept: the version and the group were
            // agreed on.
            let sent = bound(&key(1)).round_trip(post(https(server.port, "/v1/chat"), "{}"));
            let result = tokio::time::timeout(PATIENCE, sent).await.expect("in time");
            let error = ordinary(result, ErrorKind::Network);
            assert!(refused_certificate(&error), "{protocols:?}: {error:?}");

            assert_eq!(server.seen().len(), 1, "{protocols:?}");
            server.assert_offered_the_defaults();
        }
    }

    #[tokio::test]
    async fn a_streamed_exchange_over_http2_is_sealed_and_opened_frame_by_frame() {
        let key = key(1);
        // The enclave's side: opens the sealed request and answers with
        // the plaintext in two sealed frames.
        let opened = Arc::new(Mutex::new(Vec::new()));
        let handler: Handler = {
            let (key, opened) = (key.clone(), Arc::clone(&opened));
            Arc::new(move |seen: Seen| {
                let (key, opened) = (key.clone(), Arc::clone(&opened));
                Box::pin(async move {
                    let encapsulated = seen
                        .headers
                        .get("ehbp-encapsulated-key")
                        .and_then(|value| value.to_str().ok());
                    let Opened::Sealed(body, mut sealer) = open(&key, encapsulated, &seen.body)
                    else {
                        let mut refused = hyper::Response::new(full("not sealed to this key"));
                        *refused.status_mut() = hyper::StatusCode::BAD_REQUEST;
                        return refused;
                    };
                    *opened.lock().unwrap() = body.clone();
                    let (first, second) = body.split_at(body.len() / 2);
                    let frames = [first, second].map(|part| {
                        Ok::<_, Infallible>(Frame::data(Bytes::from(sealer.frame(part))))
                    });
                    hyper::Response::builder()
                        .header("Ehbp-Response-Nonce", sealer.nonce_hex.as_str())
                        .body(StreamBody::new(futures_util::stream::iter(frames)).boxed())
                        .expect("a response")
                })
            })
        };
        let server = serve(&LEAF_A, &KEY_A, Protocols::Both, handler).await;
        let mode = EhbpMode {
            proxy: None,
            roots: Some(roots()),
        };
        let bound = bind(&mode, Some(&key.public_hex)).expect("bound");

        let parts = ["part one, ", "part two"].map(Ok::<_, std::io::Error>);
        let body = reqwest::Body::wrap_stream(futures_util::stream::iter(parts));
        let sent = bound.round_trip(post(https(server.port, "/v1/chat"), body));
        let response = tokio::time::timeout(PATIENCE, sent)
            .await
            .expect("in time")
            .expect("a response");

        assert_eq!(response.version(), reqwest::Version::HTTP_2);
        let answer = tokio::time::timeout(PATIENCE, response.text())
            .await
            .expect("in time")
            .expect("a body");
        assert_eq!(answer, "part one, part two");

        // The server saw one HTTP/2 request whose body was two sealed
        // frames, one for each part of the stream, and nothing in the
        // clear.
        assert_eq!(server.handshakes()[0].1.as_deref(), Some("h2"));
        let seen = &server.seen()[0];
        assert_eq!(seen.version, reqwest::Version::HTTP_2);
        assert_eq!(*opened.lock().unwrap(), b"part one, part two");
        assert!(!seen.body.windows(4).any(|window| window == b"part"));
        // However the transport cut the body up on the way, the sealed
        // frames in it are one for each part of the stream: a length, then
        // that many bytes of ciphertext and tag.
        let mut plaintext_lengths = Vec::new();
        let mut rest = &seen.body[..];
        while !rest.is_empty() {
            let (length, after) = rest.split_at(4);
            let length = u32::from_be_bytes(length.try_into().expect("four bytes")) as usize;
            plaintext_lengths.push(length - 16);
            rest = &after[length..];
        }
        assert_eq!(plaintext_lengths, ["part one, ".len(), "part two".len()]);
    }
}
