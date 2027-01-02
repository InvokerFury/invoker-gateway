//! A strict HTTP/1 reader and raw writer over TCP or TLS.
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};

pub const PATIENCE: Duration = Duration::from_secs(15);

pub trait Stream: Read + Write + Send {}
impl<T: Read + Write + Send> Stream for T {}

/// A socket that repeats interrupted calls. Linux interrupts calls on a socket with a timeout even
/// without a signal handler, for example when the process is stopped and continued. rust-openssl
/// treats that as fatal, and the session is dead afterwards.
#[derive(Debug)]
struct Patient(TcpStream);

impl Read for Patient {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        repeat(|| self.0.read(buf))
    }
}

impl Write for Patient {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        repeat(|| self.0.write(buf))
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

fn repeat(mut call: impl FnMut() -> std::io::Result<usize>) -> std::io::Result<usize> {
    loop {
        match call() {
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            result => return result,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// The body ended as its framing says.
    Complete,
    /// The connection ended or broke earlier.
    Cut,
}

#[derive(Debug, Clone)]
pub struct Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub end: End,
}

impl Response {
    pub fn all(&self, name: &str) -> Vec<&str> {
        all(&self.headers, name)
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.all(name).first().copied()
    }

    /// Checks everything the design says about an answer of the gateway's own code.
    #[track_caller]
    pub fn assert_own_answer(&self, status: u16) {
        assert_eq!(self.status, status, "{self:?}");
        assert_eq!(self.all("content-length"), ["0"], "{self:?}");
        assert_eq!(self.all("cache-control"), ["no-store"], "{self:?}");
        assert_eq!(self.all("connection"), ["close"], "{self:?}");
        assert_eq!(self.all("date").len(), 1, "{self:?}");
        assert!(self.all("server").is_empty(), "{self:?}");
        assert!(self.all("transfer-encoding").is_empty(), "{self:?}");
        assert!(self.body.is_empty(), "{self:?}");
    }
}

pub fn all<'a>(headers: &'a [(String, String)], name: &str) -> Vec<&'a str> {
    let same = headers.iter().filter(|(n, _)| n.eq_ignore_ascii_case(name));
    same.map(|(_, v)| v.as_str()).collect()
}

#[derive(Debug, PartialEq, Eq)]
pub enum Fill {
    Data,
    Closed,
    Quiet,
}

pub struct Wire {
    stream: Box<dyn Stream>,
    pub tcp: TcpStream,
    pub buf: Vec<u8>,
    pub alpn: Option<Vec<u8>>,
    /// How the connection ended, for messages.
    pub ending: String,
}

impl Wire {
    pub fn plain(addr: SocketAddr) -> Self {
        Self::from_tcp(TcpStream::connect(addr).unwrap())
    }

    pub fn from_tcp(tcp: TcpStream) -> Self {
        prepare(&tcp);
        let stream = Box::new(Patient(tcp.try_clone().unwrap()));
        Self {
            stream,
            tcp,
            buf: Vec::new(),
            alpn: None,
            ending: String::new(),
        }
    }

    /// TLS without certificate checks, offering the given ALPN wire list.
    pub fn tls(addr: SocketAddr, alpn: &[u8]) -> Self {
        let tcp = TcpStream::connect(addr).unwrap();
        prepare(&tcp);
        let mut connector = SslConnector::builder(SslMethod::tls()).unwrap();
        connector.set_verify(SslVerifyMode::NONE);
        if !alpn.is_empty() {
            connector.set_alpn_protos(alpn).unwrap();
        }
        let tls = connector
            .build()
            .connect("api.test", Patient(tcp.try_clone().unwrap()))
            .unwrap();
        let alpn = tls.ssl().selected_alpn_protocol().map(<[u8]>::to_vec);
        Self {
            stream: Box::new(tls),
            tcp,
            buf: Vec::new(),
            alpn,
            ending: String::new(),
        }
    }

    #[track_caller]
    pub fn send(&mut self, bytes: impl AsRef<[u8]>) {
        self.try_send(bytes).unwrap();
    }

    pub fn try_send(&mut self, bytes: impl AsRef<[u8]>) -> std::io::Result<()> {
        self.stream.write_all(bytes.as_ref())?;
        self.stream.flush()
    }

    pub fn fill_for(&mut self, wait: Duration) -> Fill {
        self.tcp
            .set_read_timeout(Some(wait.max(Duration::from_millis(1))))
            .unwrap();
        let mut part = [0; 65536];
        match self.stream.read(&mut part) {
            Ok(0) => {
                self.ending = "end of stream".to_owned();
                Fill::Closed
            }
            Ok(n) => {
                self.buf.extend_from_slice(&part[..n]);
                Fill::Data
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                Fill::Quiet
            }
            Err(e) => {
                self.ending = e.to_string();
                Fill::Closed
            }
        }
    }

    /// Waits for more bytes. False means that the peer closed.
    #[track_caller]
    fn more(&mut self) -> bool {
        match self.fill_for(PATIENCE) {
            Fill::Data => true,
            Fill::Closed => false,
            Fill::Quiet => panic!("nothing for {PATIENCE:?}, buffer {:?}", text(&self.buf)),
        }
    }

    /// Reads up to and including the empty line. `None` if the peer closed before that.
    #[track_caller]
    pub fn head(&mut self) -> Option<Vec<u8>> {
        loop {
            if let Some(at) = self.buf.windows(4).position(|w| w == b"\r\n\r\n") {
                return Some(self.buf.drain(..at + 4).collect());
            }
            if !self.more() {
                return None;
            }
        }
    }

    #[track_caller]
    fn line(&mut self) -> Option<String> {
        loop {
            if let Some(at) = self.buf.windows(2).position(|w| w == b"\r\n") {
                let line: Vec<u8> = self.buf.drain(..at + 2).collect();
                return Some(text(&line[..at]));
            }
            if !self.more() {
                return None;
            }
        }
    }

    #[track_caller]
    fn exact(&mut self, length: usize, body: &mut Vec<u8>) -> End {
        let end = body.len() + length;
        loop {
            let take = (end - body.len()).min(self.buf.len());
            body.extend(self.buf.drain(..take));
            if body.len() == end {
                return End::Complete;
            }
            if !self.more() {
                return End::Cut;
            }
        }
    }

    /// Reads a body as the headers frame it. `until_close` is for responses without framing.
    #[track_caller]
    pub fn body(&mut self, headers: &[(String, String)], until_close: bool) -> (Vec<u8>, End) {
        let mut body = Vec::new();
        if !all(headers, "transfer-encoding").is_empty() {
            assert!(
                all(headers, "content-length").is_empty(),
                "both framings: {headers:?}"
            );
            loop {
                let Some(line) = self.line() else {
                    return (body, End::Cut);
                };
                let size = line.split(';').next().unwrap();
                let size = usize::from_str_radix(size, 16)
                    .unwrap_or_else(|_| panic!("bad chunk line {line:?}"));
                if size == 0 {
                    loop {
                        match self.line() {
                            Some(line) if line.is_empty() => return (body, End::Complete),
                            Some(_) => {}
                            None => return (body, End::Cut),
                        }
                    }
                }
                if self.exact(size, &mut body) == End::Cut {
                    return (body, End::Cut);
                }
                match self.line() {
                    Some(line) => assert_eq!(line, "", "after a chunk"),
                    None => return (body, End::Cut),
                }
            }
        }
        if let Some(length) = all(headers, "content-length").first() {
            let end = self.exact(length.parse().unwrap(), &mut body);
            return (body, end);
        }
        if until_close {
            while self.more() {}
            body.append(&mut self.buf);
        }
        (body, End::Complete)
    }

    /// Reads one response, or `None` if the peer closed without one.
    #[track_caller]
    pub fn try_response(&mut self, method: &str) -> Option<Response> {
        let head = self.head()?;
        let (first, headers) = parse_head(&head);
        let mut parts = first.splitn(3, ' ');
        assert!(parts.next().unwrap().starts_with("HTTP/1."), "{first:?}");
        let status: u16 = parts.next().unwrap().parse().unwrap();
        let empty = method == "HEAD" || status < 200 || status == 204 || status == 304;
        let (body, end) = if empty {
            (Vec::new(), End::Complete)
        } else {
            self.body(&headers, true)
        };
        Some(Response {
            status,
            headers,
            body,
            end,
        })
    }

    #[track_caller]
    pub fn response(&mut self, method: &str) -> Response {
        let response = self.try_response(method);
        response.unwrap_or_else(|| panic!("closed without a response: {}", self.ending))
    }

    #[track_caller]
    pub fn ask(&mut self, request: impl AsRef<[u8]>) -> Response {
        let method = text(request.as_ref()).split(' ').next().unwrap().to_owned();
        self.send(request);
        self.response(&method)
    }

    /// The peer closes without sending another byte.
    #[track_caller]
    pub fn assert_closes(&mut self) {
        let start = Instant::now();
        let mut fill = Fill::Quiet;
        while fill == Fill::Quiet && start.elapsed() < Duration::from_secs(5) {
            fill = self.fill_for(Duration::from_secs(1));
        }
        assert!(self.buf.is_empty(), "extra bytes {:?}", text(&self.buf));
        assert_eq!(fill, Fill::Closed, "the connection stays open");
    }
}

fn prepare(tcp: &TcpStream) {
    tcp.set_nodelay(true).unwrap();
    tcp.set_write_timeout(Some(PATIENCE)).unwrap();
    tcp.set_read_timeout(Some(PATIENCE)).unwrap();
}

pub fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(&bytes[..bytes.len().min(4096)]).into_owned()
}

pub fn parse_head(head: &[u8]) -> (String, Vec<(String, String)>) {
    let head = String::from_utf8_lossy(head).into_owned();
    let mut lines = head.trim_end_matches("\r\n").split("\r\n");
    let first = lines.next().unwrap().to_owned();
    let headers = lines.map(|line| {
        let (name, value) = line
            .split_once(':')
            .unwrap_or_else(|| panic!("bad line {line:?}"));
        (name.to_owned(), value.trim().to_owned())
    });
    (first, headers.collect())
}

impl Wire {
    /// Status of the answer, or `None` for any failure.
    pub fn try_ask(&mut self, request: impl AsRef<[u8]>) -> Option<u16> {
        self.try_send(request).ok()?;
        while !self.buf.windows(4).any(|w| w == b"\r\n\r\n") {
            if self.fill_for(Duration::from_secs(2)) != Fill::Data {
                return None;
            }
        }
        Some(self.response("GET").status)
    }
}
