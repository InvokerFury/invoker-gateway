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
                thread::spawn(move || serve(stream.unwrap(), connection, &log));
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

    pub fn wait_for_requests(&self, count: usize) {
        let log = self.log.0.lock().unwrap();
        let few = |log: &mut Log| log.requests.len() < count;
        let (_log, result) = self.log.1.wait_timeout_while(log, PATIENCE, few).unwrap();
        assert!(!result.timed_out(), "the request does not arrive");
    }
}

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
            "/close" => (b"", false),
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
            // No answer, until the gateway closes the connection.
            "/hold" => (b"", true),
            _ => (b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", true),
        };
        if stream.write_all(response).is_err() || !keep {
            return;
        }
    }
}

/// `None` when the connection ends.
fn read_request(stream: &mut TcpStream) -> Option<(String, Vec<u8>)> {
    let head = read_until(stream, b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&head).into_owned();
    let lower = head.to_ascii_lowercase();
    let length = lower
        .lines()
        .find_map(|line| line.strip_prefix("content-length: "));
    let body = if lower.contains("transfer-encoding: chunked") {
        read_until(stream, b"0\r\n\r\n")?
    } else {
        let mut body = vec![0; length.map_or(0, |length| length.parse().unwrap())];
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
