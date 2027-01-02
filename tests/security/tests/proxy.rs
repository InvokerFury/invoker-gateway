//! Attacks on the running gateway over sockets (IGW-006). The first test builds the binary.

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{self, Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, LazyLock, Mutex};
use std::thread;
use std::time::Duration;

use openssl::asn1::Asn1Time;
use openssl::ec::{EcGroup, EcKey};
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::PKey;
use openssl::ssl::{SslConnector, SslMethod, SslStream, SslVerifyMode};
use openssl::x509::{X509, X509Name};

const PATIENCE: Duration = Duration::from_secs(20);
const HOST: &str = "Host: a.test\r\n";
const HIDDEN: &str = "GET /hidden HTTP/1.1\r\nHost: a.test\r\n\r\n";
const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
const SECRET: &str = "hunter2";

static BINARY: LazyLock<PathBuf> = LazyLock::new(|| {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let target = root.join("target");
    let status = Command::new(env!("CARGO"))
        .current_dir(&root)
        .args(["build", "--locked", "-p", "gateway-proxy", "--target-dir"])
        .arg(&target)
        .status();
    assert!(status.unwrap().success());
    target.join("debug/invoker-gateway")
});

/// Certificate and key, valid for this run only.
static CERTIFICATE: LazyLock<(PathBuf, PathBuf)> = LazyLock::new(|| {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    let key = PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap();
    let mut name = X509Name::builder().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, "a.test").unwrap();
    let name = name.build();
    let mut certificate = X509::builder().unwrap();
    certificate.set_version(2).unwrap();
    certificate.set_subject_name(&name).unwrap();
    certificate.set_issuer_name(&name).unwrap();
    let (from, to) = (Asn1Time::days_from_now(0), Asn1Time::days_from_now(1));
    certificate.set_not_before(&from.unwrap()).unwrap();
    certificate.set_not_after(&to.unwrap()).unwrap();
    certificate.set_pubkey(&key).unwrap();
    certificate.sign(&key, MessageDigest::sha256()).unwrap();
    let files = (temp("certificate"), temp("key"));
    fs::write(&files.0, certificate.build().to_pem().unwrap()).unwrap();
    fs::write(&files.1, key.private_key_to_pem_pkcs8().unwrap()).unwrap();
    files
});

fn temp(name: &str) -> PathBuf {
    let directory = Path::new(env!("CARGO_TARGET_TMPDIR")).join(process::id().to_string());
    fs::create_dir_all(&directory).unwrap();
    directory.join(name)
}

// The gateway.

struct Gateway {
    child: Child,
    address: SocketAddr,
    lines: Receiver<String>,
}

impl Gateway {
    /// `None` if the gateway refuses to start.
    fn try_start(address: SocketAddr, upstream: SocketAddr, transport: &str) -> Option<Self> {
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        let file = temp(&format!("{}.toml", COUNT.fetch_add(1, Ordering::Relaxed)));
        let source = format!(
            "version = 1
[[listeners]]
address = '{address}'
{transport}
[[upstreams]]
name = 'u'
address = '{upstream}'
allow_address_classes = ['loopback']
plaintext = true
[[routes]]
name = 'all'
hosts = ['a.test']
match = 'prefix'
path = '/'
upstream = 'u'
[[routes]]
name = 'one'
hosts = ['b.test']
match = 'exact'
path = '/orders'
upstream = 'u'
"
        );
        fs::write(&file, source).unwrap();
        // A low limit, so that a request that multiplies does not disturb the machine.
        let mut child = Command::new("sh")
            .args(["-c", "ulimit -n 1000; exec \"$0\" --config \"$1\""])
            .arg(&*BINARY)
            .arg(&file)
            .env("RUST_LOG", "trace")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stderr = BufReader::new(child.stderr.take().unwrap());
        let (sender, lines) = mpsc::channel();
        thread::spawn(move || {
            for line in stderr.lines() {
                let _ = sender.send(line.unwrap());
            }
        });
        while let Ok(line) = lines.recv_timeout(PATIENCE) {
            if line.starts_with("listening on ") {
                return Some(Self {
                    child,
                    address,
                    lines,
                });
            }
        }
        let _ = child.wait();
        None
    }

    fn start(upstream: SocketAddr, transport: &str) -> Self {
        // Another process can take the port first.
        let start = || Self::try_start(free_address(), upstream, transport);
        (0..20).find_map(|_| start()).expect("does not start")
    }

    fn plaintext(upstream: &Upstream) -> Self {
        Self::start(upstream.address, "plaintext = true")
    }

    fn tls(upstream: &Upstream) -> Self {
        let (certificate, key) = &*CERTIFICATE;
        let (certificate, key) = (certificate.display(), key.display());
        let transport = format!(
            "tls = {{ certificate = '{certificate}', private_key = {{ file = '{key}' }} }}"
        );
        Self::start(upstream.address, &transport)
    }

    /// Sends the parts in separate writes and returns everything until the connection closes, or
    /// until nothing more arrives for a moment.
    fn send(&self, parts: &[&[u8]]) -> String {
        let mut stream = TcpStream::connect(self.address).unwrap();
        stream.set_nodelay(true).unwrap();
        for (index, part) in parts.iter().enumerate() {
            if index > 0 {
                thread::sleep(Duration::from_millis(30));
            }
            let _ = stream.write_all(part);
        }
        read_all(&mut stream, Duration::from_millis(500))
    }

    /// What it wrote after the start.
    fn output(mut self) -> Vec<String> {
        assert!(self.child.try_wait().unwrap().is_none(), "it has stopped");
        self.child.kill().unwrap();
        self.lines.iter().collect()
    }
}

impl Drop for Gateway {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn free_address() -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.local_addr().unwrap()
}

fn read_all(stream: &mut TcpStream, quiet: Duration) -> String {
    stream.set_read_timeout(Some(quiet)).unwrap();
    let mut data = Vec::new();
    let mut buffer = [0; 4096];
    while let Ok(count @ 1..) = stream.read(&mut buffer) {
        data.extend(&buffer[..count]);
    }
    String::from_utf8_lossy(&data).into_owned()
}

fn status(response: &str) -> &str {
    response.get(9..12).unwrap_or("none")
}

// The upstream.

/// Head and body.
type Request = (String, Vec<u8>);
type Answer = fn(head: &str, body: &[u8]) -> Vec<u8>;

struct Upstream {
    address: SocketAddr,
    requests: Arc<Mutex<Vec<Request>>>,
}

impl Upstream {
    fn start(answer: Answer) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&requests);
        thread::spawn(move || {
            for stream in listener.incoming() {
                let (log, mut stream) = (Arc::clone(&log), BufReader::new(stream.unwrap()));
                thread::spawn(move || {
                    while let Some((head, body)) = read_request(&mut stream) {
                        let response = answer(&head, &body);
                        log.lock().unwrap().push((head, body));
                        if stream.get_mut().write_all(&response).is_err() {
                            return;
                        }
                    }
                });
            }
        });
        Self { address, requests }
    }

    fn take(&self) -> Vec<Request> {
        std::mem::take(&mut self.requests.lock().unwrap())
    }
}

fn header<'a>(head: &'a str, name: &str) -> Vec<&'a str> {
    let fields = head.lines().filter_map(|line| line.split_once(':'));
    fields
        .filter(|(field, _)| field.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.trim())
        .collect()
}

/// Strict: a request that is not framed cleanly is a failure of the gateway.
fn read_request(stream: &mut BufReader<TcpStream>) -> Option<Request> {
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        if stream.read_line(&mut head).ok()? == 0 {
            return None;
        }
    }
    let mut body = Vec::new();
    if header(&head, "transfer-encoding").is_empty() {
        let length = header(&head, "content-length").first().map_or(0, |length| {
            length.parse().expect("a length that is not a number")
        });
        body.resize(length, 0);
        stream.read_exact(&mut body).ok()?;
        return Some((head, body));
    }
    assert_eq!(header(&head, "transfer-encoding"), ["chunked"]);
    assert!(header(&head, "content-length").is_empty());
    loop {
        let mut line = String::new();
        stream.read_line(&mut line).ok()?;
        let size = usize::from_str_radix(line.trim_end(), 16).ok()?;
        let mut chunk = vec![0; size + 2];
        stream.read_exact(&mut chunk).ok()?;
        assert!(chunk.ends_with(b"\r\n"));
        body.extend(&chunk[..size]);
        if size == 0 {
            return Some((head, body));
        }
    }
}

fn ok(_: &str, _: &[u8]) -> Vec<u8> {
    OK.to_vec()
}

// A minimal HTTP/2 client that checks nothing it sends.

struct Http2(SslStream<Repeating>);

/// Repeats calls that a signal interrupts, because rust-openssl treats them as fatal.
#[derive(Debug)]
struct Repeating(TcpStream);

fn repeat<T>(mut call: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    loop {
        match call() {
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            result => return result,
        }
    }
}

impl Read for Repeating {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        repeat(|| self.0.read(buffer))
    }
}

impl Write for Repeating {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        repeat(|| self.0.write(data))
    }

    fn flush(&mut self) -> io::Result<()> {
        repeat(|| self.0.flush())
    }
}

impl Http2 {
    fn connect(gateway: &Gateway) -> Self {
        let mut connector = SslConnector::builder(SslMethod::tls()).unwrap();
        connector.set_verify(SslVerifyMode::NONE);
        connector.set_alpn_protos(b"\x02h2").unwrap();
        let mut connector = connector.build().configure().unwrap();
        connector.set_verify_hostname(false);
        let stream = TcpStream::connect(gateway.address).unwrap();
        stream.set_read_timeout(Some(PATIENCE)).unwrap();
        let mut stream = connector.connect("a.test", Repeating(stream)).unwrap();
        stream
            .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
            .unwrap();
        stream.write_all(&frame(4, 0, 0, b"")).unwrap();
        Self(stream)
    }

    /// Sends one request on stream 1. Returns the first byte of the response's header block, or
    /// `None` if the stream or connection ended without one.
    fn request(&mut self, fields: &[(&str, &str)]) -> Option<u8> {
        let mut block = Vec::new();
        for (name, value) in fields {
            block.push(0); // literal, new name, not indexed
            for text in [name, value] {
                assert!(text.len() < 127);
                block.push(text.len() as u8);
                block.extend(text.as_bytes());
            }
        }
        // END_STREAM and END_HEADERS
        self.0.write_all(&frame(1, 5, 1, &block)).unwrap();
        loop {
            let mut head = [0; 9];
            self.0.read_exact(&mut head).ok()?;
            let length = u32::from_be_bytes([0, head[0], head[1], head[2]]);
            let mut payload = vec![0; length as usize];
            self.0.read_exact(&mut payload).ok()?;
            match head[3] {
                1 => return payload.first().copied(),
                3 | 7 => return None,
                _ => {}
            }
        }
    }
}

fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut frame = (payload.len() as u32).to_be_bytes()[1..].to_vec();
    frame.extend([kind, flags]);
    frame.extend(stream.to_be_bytes());
    frame.extend(payload);
    frame
}

/// `:status: 200` in the static table of HPACK.
const STATUS_200: Option<u8> = Some(0x88);

const METHOD: (&str, &str) = (":method", "GET");
const SCHEME: (&str, &str) = (":scheme", "https");
const AUTHORITY: (&str, &str) = (":authority", "a.test");
const PATH: (&str, &str) = (":path", "/x");

/// A small deterministic generator (xorshift).
struct Random(u64);

impl Random {
    fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % bound as u64) as usize
    }
}

// Attacks that must fail.

#[test]
fn a_hidden_request_never_reaches_the_upstream() {
    let upstream = Upstream::start(ok);
    let gateway = Gateway::plaintext(&upstream);
    let chunked = "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
    let cases = [
        format!("GET /x HTTP/1.1\r\n{HOST}\r\n"),
        format!("POST /x HTTP/1.1\r\n{HOST}{chunked}"),
        format!("POST /x HTTP/1.1\r\n{HOST}Content-Length: 5\r\n{chunked}"),
        format!("POST /x HTTP/1.1\r\n{HOST}Connection: keep-alive\r\n{chunked}"),
        format!("POST /x HTTP/1.1\r\n{HOST}Connection: transfer-encoding\r\n{chunked}"),
        // Answered by the gateway, with the body unread.
        format!("POST /../x HTTP/1.1\r\n{HOST}Content-Length: 500\r\n\r\n"),
        "POST /none HTTP/1.1\r\nHost: b.test\r\nContent-Length: 500\r\n\r\n".into(),
        "TRACE /orders HTTP/1.1\r\nHost: b.test\r\n\r\n".into(),
    ];
    for (index, first) in cases.iter().enumerate() {
        let together = format!("{first}{HIDDEN}");
        // A plain keep-alive connection may send its next request later.
        let later: &[&[u8]] = &[first.as_bytes(), HIDDEN.as_bytes()];
        let sent = [&[together.as_bytes()], later];
        for parts in &sent[..if index == 0 { 1 } else { 2 }] {
            let responses = gateway.send(parts);
            assert_eq!(responses.matches("HTTP/1.1 ").count(), 1, "{first}");
            let requests = upstream.take();
            assert!(requests.len() <= 1, "{first}");
            for (head, _) in requests {
                assert!(head.starts_with("POST /x ") || head.starts_with("GET /x "));
            }
        }
    }
}

/// A client can remove the length through `Connection`. The body must stay a body.
#[test]
fn connection_cannot_unframe_a_body() {
    let upstream = Upstream::start(ok);
    let gateway = Gateway::plaintext(&upstream);
    for nominated in ["content-length", "transfer-encoding, content-length"] {
        for method in ["GET", "POST", "DELETE", "OPTIONS"] {
            let length = HIDDEN.len();
            let request = format!(
                "{method} /x HTTP/1.1\r\n{HOST}Connection: {nominated}\r\nContent-Length: {length}\r\n\r\n{HIDDEN}"
            );
            assert_eq!(status(&gateway.send(&[request.as_bytes()])), "200");
            let requests = upstream.take();
            assert_eq!(requests.len(), 1, "{request}");
            assert_eq!(requests[0].1, HIDDEN.as_bytes(), "{request}");
        }
    }
}

#[test]
fn http1_requests_that_two_servers_could_read_differently_stop_at_the_gateway() {
    let upstream = Upstream::start(ok);
    let gateway = Gateway::plaintext(&upstream);
    let host = |host: &str| format!("GET /x HTTP/1.1\r\nHost: {host}\r\n\r\n");
    let target = |target: &str| format!("GET {target} HTTP/1.1\r\n{HOST}\r\n");
    let with = |field: &str| format!("POST /x HTTP/1.1\r\n{HOST}{field}\r\n\r\n");
    let mut cases = vec![
        format!("GET /x HTTP/1.1\r\n{HOST}{HOST}\r\n"),
        "GET /x\r\n\r\n".into(),
        format!("GET /x HTTP/2.0\r\n{HOST}\r\n"),
        format!("GET\t/x\tHTTP/1.1\r\n{HOST}\r\n"),
        format!("GET /x?a=\r\nX: y HTTP/1.1\r\n{HOST}\r\n"),
        "GET /x HTTP/1.0\r\n\r\n".into(),
    ];
    for name in [
        "",
        "a.test, b.test",
        "a.test b.test",
        "u@a.test",
        "a.test/x",
        "a.test#",
        "a.test:",
        "a.test:1:2",
        "[a.test]",
        "a%2etest",
    ] {
        cases.push(host(name));
    }
    for path in [
        "//b.test/orders",
        "http://a.test/x",
        "http://b.test/orders",
        "?x",
        "*",
        "/a/%2e%2e/b",
        "/a%2fb",
        "/a%252fb",
        "/a;b",
        "/a\0",
        "/a%00",
        "/%ff",
    ] {
        cases.push(target(path));
    }
    for field in [
        "Transfer-Encoding: xchunked",
        "Transfer-Encoding: chunked, identity",
        "Transfer-Encoding : chunked",
        "Transfer-Encoding: \x0bchunked",
        "Content-Length: +5",
        "Content-Length: 0x5",
        "Content-Length: 5\r\nContent-Length: 6",
        "X: a\r\n Content-Length: 5",
        "X: a\0b",
        "X: a\rContent-Length: 5",
        "Connection: host",
        ": x",
    ] {
        cases.push(with(field));
    }
    for case in cases {
        assert_eq!(status(&gateway.send(&[case.as_bytes()])), "400", "{case:?}");
        assert!(upstream.take().is_empty(), "{case:?}");
    }
}

#[test]
fn http2_requests_cannot_inject_into_http1() {
    let upstream = Upstream::start(ok);
    let gateway = Gateway::tls(&upstream);
    let plain = [METHOD, SCHEME, AUTHORITY, PATH];
    assert_eq!(Http2::connect(&gateway).request(&plain), STATUS_200);
    assert_eq!(upstream.take().len(), 1);

    let mut cases: Vec<Vec<(&str, &str)>> = Vec::new();
    for field in [
        ("x", "a\r\ny: z"),
        ("x", "a\0"),
        ("x: a\r\ny", "z"),
        ("x:y", "z"),
        ("X-Upper", "z"),
        ("transfer-encoding", "chunked"),
        ("connection", "x"),
        ("upgrade", "websocket"),
        ("host", "b.test"),
        ("host", "A.test"),
        ("content-length", "5"),
        (":authority", "b.test"),
    ] {
        cases.push([&plain[..], &[field]].concat());
    }
    for path in [
        "/x HTTP/1.1\r\nX: y",
        "/x y",
        "/x?a\rb",
        "http://b.test/orders",
        "//b.test/orders",
        "/a/%2e%2e/b",
        "*",
        "",
    ] {
        cases.push(vec![METHOD, SCHEME, AUTHORITY, (":path", path)]);
    }
    for method in ["GET /y HTTP/1.1\r\nX: y", "GET /y", "get", "CONNECT"] {
        cases.push(vec![(":method", method), SCHEME, AUTHORITY, PATH]);
    }
    for authority in ["", "u@a.test", "a.test/x", "a.test\r\nX: y", "a.test b"] {
        cases.push(vec![METHOD, SCHEME, (":authority", authority), PATH]);
    }
    cases.push(vec![METHOD, SCHEME, PATH]);
    cases.push(vec![
        METHOD,
        SCHEME,
        PATH,
        ("host", "a.test"),
        ("host", "a.test"),
    ]);
    for case in cases {
        let answer = Http2::connect(&gateway).request(&case);
        assert_ne!(answer, STATUS_200, "{case:?}");
        assert!(upstream.take().is_empty(), "{case:?}");
    }
}

/// Many clients at once, bodies in random pieces, over shared upstream connections.
#[test]
fn clients_never_get_the_response_of_another_client() {
    fn echo(head: &str, body: &[u8]) -> Vec<u8> {
        let mut out = format!("{};", header(head, "x-id")[0]).into_bytes();
        out.extend(body);
        let mut response = b"HTTP/1.1 200 OK\r\n".to_vec();
        if body.len().is_multiple_of(2) {
            response.extend(format!("Content-Length: {}\r\n\r\n", out.len()).bytes());
            response.extend(out);
        } else {
            response.extend(b"Transfer-Encoding: chunked\r\n\r\n");
            response.extend(format!("{:x}\r\n", out.len()).bytes());
            response.extend(out);
            response.extend(b"\r\n0\r\n\r\n");
        }
        response
    }
    let upstream = Upstream::start(echo);
    let gateway = Gateway::plaintext(&upstream);
    thread::scope(|scope| {
        for client in 0..24 {
            let address = gateway.address;
            scope.spawn(move || {
                let mut random = Random(client + 1);
                for number in 0..60 {
                    let id = format!("c{client}-{number}");
                    let body: String = (0..random.below(300))
                        .map(|_| ["a", "0", "\r\n", ";"][random.below(4)])
                        .collect();
                    let mut request =
                        format!("POST /x HTTP/1.1\r\n{HOST}Connection: close\r\nX-Id: {id}\r\n");
                    if random.below(2) == 0 {
                        request += &format!("Content-Length: {}\r\n\r\n{body}", body.len());
                    } else {
                        request += "Transfer-Encoding: chunked\r\n\r\n";
                        for chunk in body.as_bytes().chunks(1 + random.below(40)) {
                            let text = std::str::from_utf8(chunk).unwrap();
                            request += &format!("{:x}\r\n{text}\r\n", chunk.len());
                        }
                        request += "0\r\n\r\n";
                    }
                    let mut stream = TcpStream::connect(address).unwrap();
                    stream.set_nodelay(true).unwrap();
                    let size = 1 + random.below(400);
                    for part in request.as_bytes().chunks(size) {
                        stream.write_all(part).unwrap();
                    }
                    let response = read_all(&mut stream, PATIENCE);
                    let expected = format!("{id};{body}");
                    assert_eq!(status(&response), "200", "{response:?}");
                    assert!(response.contains(&expected), "{response:?}");
                    assert_eq!(response.matches("HTTP/1.1 ").count(), 1);
                }
            });
        }
    });
}

/// ADR-0006: bytes that arrive while a request runs are never served, also after earlier requests
/// on the same connection.
#[test]
fn surplus_bytes_of_a_client_are_dropped() {
    let slow = |_: &str, _: &[u8]| {
        thread::sleep(Duration::from_millis(150));
        OK.to_vec()
    };
    let upstream = Upstream::start(slow);
    let gateway = Gateway::plaintext(&upstream);
    let first = format!("POST /x HTTP/1.1\r\n{HOST}Content-Length: 2\r\n\r\nab");
    for earlier in 0..3 {
        for surplus in ["\r\n", "\0", HIDDEN] {
            let mut stream = TcpStream::connect(gateway.address).unwrap();
            for _ in 0..earlier {
                stream.write_all(first.as_bytes()).unwrap();
                let mut response = Vec::new();
                while !response.ends_with(b"\r\n\r\nok") {
                    let mut byte = [0];
                    stream.read_exact(&mut byte).unwrap();
                    response.push(byte[0]);
                }
            }
            stream.write_all(first.as_bytes()).unwrap();
            thread::sleep(Duration::from_millis(50));
            stream.write_all(surplus.as_bytes()).unwrap();
            let rest = read_all(&mut stream, Duration::from_millis(500));
            assert_eq!(
                rest.matches("HTTP/1.1 200").count(),
                1,
                "{surplus:?}: {rest}"
            );
            assert_eq!(rest.matches("HTTP/1.1 ").count(), 1, "{surplus:?}: {rest}");
            let requests = upstream.take();
            assert_eq!(requests.len(), earlier + 1, "{surplus:?}");
            assert!(
                requests
                    .iter()
                    .all(|(head, _)| head.starts_with("POST /x "))
            );
        }
    }
}

/// An upstream that names framing headers in `Connection` cannot change where its body ends.
#[test]
fn connection_cannot_unframe_a_response() {
    let length = |_: &str, _: &[u8]| {
        b"HTTP/1.1 200 OK\r\nCONNECTION: x-a, Content-Length\r\nX-A: 1\r\n\
          Content-Length: 2\r\n\r\nok"
            .to_vec()
    };
    let chunked = |_: &str, _: &[u8]| {
        b"HTTP/1.1 200 OK\r\nConnection: transfer-encoding\r\nTransfer-Encoding: chunked\r\n\r\n\
          2\r\nok\r\n0\r\n\r\n"
            .to_vec()
    };
    let answers: [(Answer, &str, &str); 2] = [
        (length, "content-length", "\r\n\r\nok"),
        (chunked, "transfer-encoding", "ok\r\n0\r\n\r\n"),
    ];
    for (answer, framing, end) in answers {
        let gateway = Gateway::plaintext(&Upstream::start(answer));
        let response = gateway.send(&[format!("GET /x HTTP/1.1\r\n{HOST}\r\n").as_bytes()]);
        assert_eq!(header(&response, framing).len(), 1, "{response}");
        assert!(response.ends_with(end), "{response}");
        assert!(header(&response, "x-a").is_empty(), "{response}");
    }
}

/// Bytes that the upstream sends after its response do not become the next response.
#[test]
fn surplus_bytes_of_an_upstream_are_dropped() {
    fn surplus(head: &str, _: &[u8]) -> Vec<u8> {
        let first: &[u8] = match head.split(' ').nth(1).unwrap() {
            "/length" => OK,
            "/chunked" => {
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n"
            }
            "/204" => b"HTTP/1.1 204 No Content\r\n\r\n",
            "/304" => b"HTTP/1.1 304 Not Modified\r\nContent-Length: 9\r\n\r\n",
            _ => return OK.to_vec(),
        };
        [first, b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nEVIL"].concat()
    }
    let upstream = Upstream::start(surplus);
    let gateway = Gateway::plaintext(&upstream);
    for path in ["/length", "/chunked", "/204", "/304"] {
        for method in ["GET", "HEAD"] {
            let request = format!("{method} {path} HTTP/1.1\r\n{HOST}\r\n");
            assert!(!gateway.send(&[request.as_bytes()]).contains("EVIL"));
            let next = gateway.send(&[format!("GET /next HTTP/1.1\r\n{HOST}\r\n").as_bytes()]);
            assert!(next.ends_with("\r\n\r\nok"), "{method} {path}: {next}");
        }
    }
}

/// Thousands of broken requests, each with a secret. The gateway writes nothing, not even the
/// message of a panic, and still serves.
#[test]
fn hostile_bytes_cause_no_output_and_no_crash() {
    let upstream = Upstream::start(ok);
    let gateway = Gateway::plaintext(&upstream);
    let pieces: Vec<&[u8]> = b"GET |POST |HEAD |CONNECT |/|/x|?q| HTTP/1.1| HTTP/1.0|\r\n|\n|\r|\
        \r\n\r\n|Host: a.test\r\n|Host: |Transfer-Encoding: chunked\r\n|Content-Length: |0|5|\
        99999999999999999999|Connection: |close|upgrade|Upgrade: websocket\r\n|\
        Expect: 100-continue\r\n|:| |\t|\0|\xff|%|%2e|..|;|#|@|[::1]|*|http://a.test/"
        .split(|&byte| byte == b'|')
        .collect();
    thread::scope(|scope| {
        for client in 0..16 {
            let (address, pieces) = (gateway.address, &pieces);
            scope.spawn(move || {
                let mut random = Random(client + 1);
                for _ in 0..250 {
                    let mut request = Vec::new();
                    if random.below(2) == 0 {
                        request.extend(format!("GET /x HTTP/1.1\r\n{HOST}").bytes());
                    }
                    for _ in 0..random.below(12) {
                        request.extend(pieces[random.below(pieces.len())]);
                    }
                    request.extend(format!("Authorization: {SECRET}\r\n\r\n").bytes());
                    let mut stream = TcpStream::connect(address).unwrap();
                    let _ = stream.write_all(&request);
                    let response = read_all(&mut stream, Duration::from_millis(20));
                    assert!(!response.contains(SECRET), "{response}");
                }
            });
        }
    });
    let request = format!("GET /x HTTP/1.1\r\n{HOST}\r\n");
    assert_eq!(status(&gateway.send(&[request.as_bytes()])), "200");
    assert_eq!(gateway.output(), Vec::<String>::new());
}

// Findings of IGW-006. An ignored test belongs to an open one.

#[test]
fn sec_025_one_request_cannot_loop_through_the_gateway() {
    let address = free_address();
    let Some(gateway) = Gateway::try_start(address, address, "plaintext = true") else {
        return; // Refusing to start is a fix.
    };
    let mut stream = TcpStream::connect(address).unwrap();
    write!(stream, "GET /x HTTP/1.1\r\n{HOST}\r\n").unwrap();
    thread::sleep(Duration::from_secs(1));
    let open = fs::read_dir(format!("/proc/{}/fd", gateway.child.id())).unwrap();
    assert!(open.count() < 60);
}

#[test]
fn sec_026_cookie_fields_are_joined_for_http1() {
    let upstream = Upstream::start(ok);
    let gateway = Gateway::tls(&upstream);
    let cookies = [("cookie", "a=1"), ("cookie", "b=2")];
    let fields = [&[METHOD, SCHEME, AUTHORITY, PATH][..], &cookies].concat();
    assert_eq!(Http2::connect(&gateway).request(&fields), STATUS_200);
    assert_eq!(header(&upstream.take()[0].0, "cookie"), ["a=1; b=2"]);
}

#[test]
fn sec_027_an_http10_client_gets_no_chunks() {
    let chunked = |_: &str, _: &[u8]| {
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n".to_vec()
    };
    let upstream = Upstream::start(chunked);
    let gateway = Gateway::plaintext(&upstream);
    let request = format!("GET /x HTTP/1.0\r\n{HOST}Connection: keep-alive\r\n\r\n");
    let response = gateway.send(&[request.as_bytes()]);
    assert!(
        header(&response, "transfer-encoding").is_empty(),
        "{response}"
    );
}

#[test]
fn sec_028_response_headers_for_one_connection_are_removed() {
    let internal = |_: &str, _: &[u8]| {
        b"HTTP/1.1 200 OK\r\nConnection: X-Internal\r\nX-Internal: 1\r\nKeep-Alive: timeout=9\r\n\
          Upgrade: h2c\r\nProxy-Authenticate: Basic\r\nContent-Length: 2\r\n\r\nok"
            .to_vec()
    };
    let upstream = Upstream::start(internal);
    let gateway = Gateway::plaintext(&upstream);
    let response = gateway.send(&[format!("GET /x HTTP/1.1\r\n{HOST}\r\n").as_bytes()]);
    assert_eq!(status(&response), "200");
    let kept: BTreeSet<&str> = ["X-Internal", "Keep-Alive", "Upgrade", "Proxy-Authenticate"]
        .into_iter()
        .filter(|name| !header(&response, name).is_empty())
        .collect();
    assert_eq!(kept, BTreeSet::new());
}

#[test]
#[ignore = "SEC-030"]
fn sec_030_an_http10_client_gets_no_interim_response() {
    let interim = |_: &str, _: &[u8]| [b"HTTP/1.1 100 Continue\r\n\r\n", OK].concat();
    let upstream = Upstream::start(interim);
    let gateway = Gateway::plaintext(&upstream);
    let request = format!("GET /x HTTP/1.0\r\n{HOST}Expect: 100-continue\r\n\r\n");
    let response = gateway.send(&[request.as_bytes()]);
    assert_eq!(status(&response), "200", "{response}");
}

/// The upstream never answers. The gateway must notice that the client is gone.
#[test]
#[ignore = "SEC-031"]
fn sec_031_extra_bytes_do_not_hide_a_client_that_left() {
    for extra in ["", "\r\n"] {
        let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let gateway = Gateway::start(upstream.local_addr().unwrap(), "plaintext = true");
        let mut client = TcpStream::connect(gateway.address).unwrap();
        write!(client, "GET /x HTTP/1.1\r\n{HOST}\r\n").unwrap();
        let (mut stream, _) = upstream.accept().unwrap();
        // The head has arrived, so the gateway now waits for the client and the upstream.
        stream.read_exact(&mut [0; 20]).unwrap();
        thread::sleep(Duration::from_millis(100));
        client.write_all(extra.as_bytes()).unwrap();
        thread::sleep(Duration::from_millis(100));
        drop(client);
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let end = stream.read_to_end(&mut Vec::new());
        assert!(end.is_ok(), "{extra:?}: still connected to the upstream");
    }
}
