//! An upstream that records every connection and request.
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::wire::{End, Wire, all, parse_head};

#[derive(Debug, Clone)]
pub struct Request {
    pub connection: usize,
    pub line: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub end: End,
}

impl Request {
    pub fn target(&self) -> &str {
        self.line.split(' ').nth(1).unwrap()
    }

    pub fn method(&self) -> &str {
        self.line.split(' ').next().unwrap()
    }

    pub fn all(&self, name: &str) -> Vec<&str> {
        all(&self.headers, name)
    }
}

#[derive(Clone)]
pub struct Upstream {
    pub addr: SocketAddr,
    connections: Arc<AtomicUsize>,
    requests: Arc<Mutex<Vec<Request>>>,
}

impl Upstream {
    /// Hands every accepted connection to `serve`, each on its own thread.
    pub fn raw(serve: impl Fn(Wire, usize, &Upstream) + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream = Self {
            addr: listener.local_addr().unwrap(),
            connections: Arc::default(),
            requests: Arc::default(),
        };
        let (shared, serve) = (upstream.clone(), Arc::new(serve));
        std::thread::spawn(move || {
            for tcp in listener.incoming() {
                let Ok(tcp) = tcp else { continue };
                let number = shared.connections.fetch_add(1, Ordering::SeqCst);
                let (shared, serve) = (shared.clone(), Arc::clone(&serve));
                std::thread::spawn(move || serve(Wire::from_tcp(tcp), number, &shared));
            }
        });
        upstream
    }

    /// Reads whole requests and calls `answer`. False closes the connection.
    pub fn http(answer: impl Fn(&Request, &mut Wire) -> bool + Send + Sync + 'static) -> Self {
        Self::raw(move |mut wire, number, upstream| {
            while let Some(request) = upstream.read(&mut wire, number) {
                let cut = request.end == End::Cut;
                if cut || !answer(&request, &mut wire) {
                    return;
                }
            }
        })
    }

    /// Sends the same bytes after every request and keeps the connection.
    pub fn fixed(response: impl Into<Vec<u8>>) -> Self {
        let response = response.into();
        Self::http(move |_, wire| wire.try_send(&response).is_ok())
    }

    pub fn ok() -> Self {
        Self::fixed("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
    }

    /// Reads the head of a request, waiting as long as the connection lives.
    pub fn read_head(wire: &mut Wire, connection: usize) -> Option<Request> {
        let start = Instant::now();
        while wire.buf.is_empty() {
            match wire.fill_for(Duration::from_secs(1)) {
                super::wire::Fill::Closed => return None,
                _ if start.elapsed() > Duration::from_secs(120) => return None,
                _ => {}
            }
        }
        let (line, headers) = parse_head(&wire.head()?);
        Some(Request {
            connection,
            line,
            headers,
            body: Vec::new(),
            end: End::Complete,
        })
    }

    /// Reads and records one request with its body.
    pub fn read(&self, wire: &mut Wire, connection: usize) -> Option<Request> {
        let mut request = Self::read_head(wire, connection)?;
        (request.body, request.end) = wire.body(&request.headers, false);
        self.record(request.clone());
        Some(request)
    }

    pub fn record(&self, request: Request) {
        self.requests.lock().unwrap().push(request);
    }

    pub fn requests(&self) -> Vec<Request> {
        self.requests.lock().unwrap().clone()
    }

    pub fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    /// Waits until `count` requests are recorded and returns them.
    #[track_caller]
    pub fn wait_for(&self, count: usize) -> Vec<Request> {
        let start = Instant::now();
        while self.requests().len() < count {
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "{:?}",
                self.requests()
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        self.requests()
    }

    /// Nothing contacted this upstream, also not a moment later.
    #[track_caller]
    pub fn assert_untouched(&self) {
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(self.connections(), 0, "{:?}", self.requests());
    }
}
