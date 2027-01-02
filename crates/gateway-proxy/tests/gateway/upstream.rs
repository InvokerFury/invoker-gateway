//! An HTTP/1.1 upstream that records what it receives. The path selects what it answers.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;

use crate::gateway::PATIENCE;

#[derive(Clone, Debug)]
pub struct Recorded {
    /// Starts at 1.
    pub connection: usize,
    pub head: String,
    pub body: Vec<u8>,
}

impl Recorded {
    pub fn request_line(&self) -> &str {
        self.head.lines().next().unwrap()
    }

    /// With this name, in any case.
    pub fn header(&self, name: &str) -> Vec<&str> {
        let fields = self
            .head
            .lines()
            .skip(1)
            .filter_map(|line| line.split_once(": "));
        fields
            .filter(|(field, _)| field.eq_ignore_ascii_case(name))
            .map(|(_, value)| value)
            .collect()
    }
}

#[derive(Default)]
struct Log {
    connections: usize,
    requests: Vec<Recorded>,
    /// Connections that are over.
    ends: usize,
    /// Requests for `/gate` that may still be answered.
    gate: usize,
}

type Shared = Arc<(Mutex<Log>, Condvar)>;

pub struct Upstream {
    pub address: SocketAddr,
    log: Shared,
}

impl Upstream {
    pub fn start() -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let log = Shared::default();
        let shared = Arc::clone(&log);
        // Ends with the test process.
        thread::spawn(move || {
            for stream in listener.incoming() {
                let log = Arc::clone(&shared);
                let connection = {
                    let mut log = log.0.lock().unwrap();
                    log.connections += 1;
                    log.connections
                };
                thread::spawn(move || {
                    serve(stream.unwrap(), connection, &log);
                    log.0.lock().unwrap().ends += 1;
                    log.1.notify_all();
                });
            }
        });
        Self { address, log }
    }

    pub fn requests(&self) -> Vec<Recorded> {
        self.log.0.lock().unwrap().requests.clone()
    }

    pub fn request_lines(&self) -> Vec<String> {
        let requests = self.requests();
        let lines = requests
            .iter()
            .map(|request| request.request_line().to_owned());
        lines.collect()
    }

    /// Connections are counted in the order they were made. So after a request that was answered,
    /// every earlier connection is in this number.
    pub fn connections(&self) -> usize {
        self.log.0.lock().unwrap().connections
    }

    /// Lets one request for `/gate` get its answer.
    pub fn open_gate(&self) {
        self.log.0.lock().unwrap().gate += 1;
        self.log.1.notify_all();
    }

    pub fn wait_for_requests(&self, count: usize) {
        self.wait_while(|log| log.requests.len() < count);
    }

    pub fn wait_for_ends(&self, count: usize) {
        self.wait_while(|log| log.ends < count);
    }

    fn wait_while(&self, missing: impl FnMut(&mut Log) -> bool) {
        let log = self.log.0.lock().unwrap();
        let (_log, result) = self
            .log
            .1
            .wait_timeout_while(log, PATIENCE, missing)
            .unwrap();
        assert!(!result.timed_out(), "the upstream waits in vain");
    }
}

const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

const INTERIM: &[u8] =
    b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n\
    HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

const HOP_LENGTH: &[u8] = b"HTTP/1.1 200 OK\r\nConnection: Content-Length, X-One\r\n\
    connection: keep-alive ,x-two\r\nX-One: 1\r\nX-Two: 1\r\nX-Kept: 1\r\nKeep-Alive: timeout=9\r\n\
    Proxy-Connection: keep-alive\r\nProxy-Authenticate: Basic\r\nUpgrade: h2c\r\n\
    Content-Length: 2\r\n\r\nok";

const HOP_CHUNKED: &[u8] = b"HTTP/1.1 200 OK\r\nConnection: transfer-encoding, X-One\r\n\
    connection: keep-alive ,x-two\r\nX-One: 1\r\nX-Two: 1\r\nX-Kept: 1\r\nKeep-Alive: timeout=9\r\n\
    Proxy-Connection: keep-alive\r\nProxy-Authenticate: Basic\r\nUpgrade: h2c\r\n\
    Transfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n";

fn serve(mut stream: TcpStream, connection: usize, log: &(Mutex<Log>, Condvar)) {
    while let Some((head, body)) = read_request(&mut stream) {
        let path = head.split(' ').nth(1).unwrap_or_default().to_owned();
        log.0.lock().unwrap().requests.push(Recorded {
            connection,
            head,
            body,
        });
        log.1.notify_all();
        let (response, keep): (&[u8], bool) = match path.split('?').next().unwrap() {
            "/close" | "/close-early" | "/close-half" => (b"", false),
            "/broken" => (b"this is not HTTP\r\n\r\n", false),
            "/cut-length" => (b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nabc", false),
            "/cut-chunked" => (
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n",
                false,
            ),
            "/switch" => (
                b"HTTP/1.1 101 Switching Protocols\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\r\n",
                true,
            ),
            "/gate" => {
                let mut log = log
                    .1
                    .wait_while(log.0.lock().unwrap(), |log| log.gate == 0)
                    .unwrap();
                log.gate -= 1;
                (OK, true)
            }
            "/until-close" => (b"HTTP/1.1 200 OK\r\n\r\nok", false),
            "/interim" => (INTERIM, true),
            "/hop-length" => (HOP_LENGTH, true),
            "/hop-chunked" => (HOP_CHUNKED, true),
            // No answer, until the gateway closes the connection.
            "/hold" => (b"", true),
            _ => (OK, true),
        };
        if stream.write_all(response).is_err() || !keep {
            return;
        }
    }
}

/// `None` when the connection ends. `/close-early` and `/close-half` end it during the body.
fn read_request(stream: &mut TcpStream) -> Option<(String, Vec<u8>)> {
    let head = read_until(stream, b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&head).into_owned();
    let lower = head.to_ascii_lowercase();
    let length = lower
        .lines()
        .find_map(|line| line.strip_prefix("content-length: "));
    let length = length.map_or(0, |length| length.parse().unwrap());
    let length = match lower.split(' ').nth(1) {
        Some("/close-early") => 0,
        Some("/close-half") => length / 2,
        _ => length,
    };
    let body = if lower.contains("transfer-encoding: chunked") {
        read_until(stream, b"0\r\n\r\n")?
    } else {
        let mut body = vec![0; length];
        stream.read_exact(&mut body).ok()?;
        body
    };
    Some((head, body))
}

fn read_until(stream: &mut TcpStream, end: &[u8]) -> Option<Vec<u8>> {
    let mut data = Vec::new();
    let mut byte = [0];
    while !data.ends_with(end) {
        stream.read_exact(&mut byte).ok()?;
        data.extend(byte);
    }
    Some(data)
}
