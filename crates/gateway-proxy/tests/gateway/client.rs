//! An HTTP/1.1 client that sends exact bytes.

use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};

use openssl::ssl::{SslConnector, SslConnectorBuilder, SslMethod, SslStream};

use crate::certificates::FILES;
use crate::gateway::PATIENCE;

pub trait Stream: Read + Write {}
impl<T: Read + Write> Stream for T {}

pub struct Client {
    stream: Box<dyn Stream>,
    received: Vec<u8>,
}

#[derive(Debug)]
pub struct Response {
    pub status: u16,
    /// Names in lower case.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// Whether the body has the end that the headers announce.
    pub complete: bool,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        let mut values = self.headers.iter().filter(|(field, _)| field == name);
        let value = values.next().map(|(_, value)| value.as_str());
        assert!(values.next().is_none(), "two {name} headers");
        value
    }

    /// Everything but the date, which must be there.
    pub fn without_date(mut self) -> (u16, Vec<(String, String)>, Vec<u8>) {
        assert!(self.header("date").is_some());
        self.headers.retain(|(name, _)| name != "date");
        (self.status, self.headers, self.body)
    }
}

pub fn tcp(address: SocketAddr) -> TcpStream {
    let stream = TcpStream::connect(address).unwrap();
    stream.set_read_timeout(Some(PATIENCE)).unwrap();
    stream
}

/// Trusts only the root certificate, not the intermediate one.
pub fn connector(protocols: &[u8]) -> SslConnectorBuilder {
    let mut connector = SslConnector::builder(SslMethod::tls()).unwrap();
    connector
        .cert_store_mut()
        .add_cert(FILES.root.clone())
        .unwrap();
    if !protocols.is_empty() {
        connector.set_alpn_protos(protocols).unwrap();
    }
    connector
}

pub fn tls(address: SocketAddr, protocols: &[u8]) -> SslStream<TcpStream> {
    let connector = connector(protocols).build();
    connector.connect("api.example.com", tcp(address)).unwrap()
}

impl Client {
    pub fn plaintext(address: SocketAddr) -> Self {
        Self::new(tcp(address))
    }

    pub fn new(stream: impl Stream + 'static) -> Self {
        Self {
            stream: Box::new(stream),
            received: Vec::new(),
        }
    }

    /// The gateway may have closed the connection already. Reading shows that.
    pub fn send(&mut self, bytes: &[u8]) {
        let _ = self
            .stream
            .write_all(bytes)
            .and_then(|()| self.stream.flush());
    }

    /// Returns `false` at the end of the connection.
    fn read_more(&mut self) -> bool {
        let mut buffer = [0; 4096];
        match self.stream.read(&mut buffer) {
            Ok(0) => false,
            Ok(count) => {
                self.received.extend(&buffer[..count]);
                true
            }
            Err(error) if matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                panic!(
                    "the connection stays open: {:?}",
                    String::from_utf8_lossy(&self.received)
                )
            }
            Err(_) => false,
        }
    }

    /// Everything until the gateway closes the connection.
    pub fn rest(&mut self) -> Vec<u8> {
        while self.read_more() {}
        std::mem::take(&mut self.received)
    }

    pub fn response(&mut self) -> Response {
        let end = loop {
            if let Some(end) = find(&self.received, b"\r\n\r\n") {
                break end;
            }
            assert!(
                self.read_more(),
                "closed without a response: {:?}",
                self.received
            );
        };
        let head = String::from_utf8(self.received.drain(..end + 4).collect()).unwrap();
        let mut lines = head.trim_end().split("\r\n");
        let status = lines.next().unwrap().strip_prefix("HTTP/1.1 ").unwrap()[..3].parse();
        let mut response = Response {
            status: status.unwrap(),
            headers: lines
                .map(|line| line.split_once(": ").unwrap())
                .map(|(name, value)| (name.to_ascii_lowercase(), value.to_owned()))
                .collect(),
            body: Vec::new(),
            complete: true,
        };
        let length = response
            .header("content-length")
            .map(|length| length.parse().unwrap());
        let body_end = |received: &[u8]| match length {
            Some(length) => (received.len() >= length).then_some(length),
            None => find(received, b"0\r\n\r\n").map(|at| at + 5),
        };
        while body_end(&self.received).is_none() {
            if !self.read_more() {
                response.complete = false;
                break;
            }
        }
        let end = body_end(&self.received).unwrap_or(self.received.len());
        response.body = self.received.drain(..end).collect();
        response
    }
}

fn find(data: &[u8], text: &[u8]) -> Option<usize> {
    data.windows(text.len()).position(|window| window == text)
}

/// A request without a body for `api.example.com`.
pub fn get(target: &[u8]) -> Vec<u8> {
    request(b"GET", target, "Host: api.example.com\r\n")
}

pub fn request(method: &[u8], target: &[u8], headers: &str) -> Vec<u8> {
    [
        method,
        b" ",
        target,
        b" HTTP/1.1\r\n",
        headers.as_bytes(),
        b"\r\n",
    ]
    .concat()
}

/// Sends the bytes on a new connection and reads one response.
pub fn exchange(address: SocketAddr, bytes: &[u8]) -> Response {
    let mut client = Client::plaintext(address);
    client.send(bytes);
    client.response()
}

/// Like [`exchange`], for an answer that must be the last thing on the connection.
pub fn last_exchange(address: SocketAddr, bytes: &[u8]) -> Response {
    let mut client = Client::plaintext(address);
    client.send(bytes);
    let response = client.response();
    assert_eq!(client.rest(), b"", "more than one response");
    response
}
