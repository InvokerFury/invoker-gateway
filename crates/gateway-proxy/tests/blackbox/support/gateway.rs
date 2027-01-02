//! Starts the binary and talks to its process.
use std::fmt::Write as _;
use std::io::Read;
use std::net::{SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::wire::{PATIENCE, Response, Wire};

pub const BINARY: &str = env!("CARGO_BIN_EXE_invoker-gateway");

/// An own directory for each caller.
pub fn directory() -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let number = NEXT.fetch_add(1, Ordering::SeqCst);
    let name = format!("blackbox-{}-{number}", std::process::id());
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    std::fs::create_dir_all(&path).unwrap();
    path
}

/// A port outside the range from which the system takes ports for outgoing connections. A lock
/// file keeps other runs of these tests away from it until this process ends, also between the
/// check here and the bind of the gateway.
pub fn free_address() -> SocketAddr {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    static HELD: Mutex<Vec<std::fs::File>> = Mutex::new(Vec::new());
    let locks = std::env::temp_dir().join("invoker-blackbox-ports");
    std::fs::create_dir_all(&locks).unwrap();
    let first = std::process::id() as usize * 97;
    loop {
        let port = 10_000 + (first + NEXT.fetch_add(1, Ordering::SeqCst)) % 22_000;
        let address = SocketAddr::from(([127, 0, 0, 1], u16::try_from(port).unwrap()));
        let lock = std::fs::File::create(locks.join(port.to_string())).unwrap();
        // The wildcard address also finds listeners on other addresses.
        if lock.try_lock().is_ok() && TcpListener::bind(("0.0.0.0", address.port())).is_ok() {
            HELD.lock().unwrap().push(lock);
            return address;
        }
    }
}

/// A plaintext listener, one upstream and the given routes.
pub fn config(listener: SocketAddr, upstream: SocketAddr, routes: &str) -> String {
    format!(
        "version = 1\n[[listeners]]\naddress = \"{listener}\"\nplaintext = true\n{}{routes}",
        upstream_table("up", upstream)
    )
}

pub fn upstream_table(name: &str, address: SocketAddr) -> String {
    format!(
        "[[upstreams]]\nname = \"{name}\"\naddress = \"{address}\"\n\
         allow_address_classes = [\"loopback\"]\nplaintext = true\n"
    )
}

/// All methods below `/` on `api.test`.
pub const ALL: &str = "[[routes]]\nname = \"all\"\nhosts = [\"api.test\"]\nmatch = \"prefix\"\n\
                       path = \"/\"\nupstream = \"up\"\n";

pub fn route(name: &str, host: &str, kind: &str, path: &str, extra: &str) -> String {
    let mut route = String::new();
    write!(
        route,
        "[[routes]]\nname = \"{name}\"\nhosts = [\"{host}\"]\nmatch = \"{kind}\"\n\
         path = \"{path}\"\nupstream = \"up\"\n{extra}\n"
    )
    .unwrap();
    route
}

pub struct Exit {
    pub code: Option<i32>,
    pub output: String,
    pub took: Duration,
}

pub fn write_config(text: &str) -> PathBuf {
    let path = directory().join("gateway.toml");
    std::fs::write(&path, text).unwrap();
    path
}

/// Runs the binary until it ends by itself.
#[track_caller]
pub fn run_to_end(args: &[&str]) -> Exit {
    let mut command = Command::new(BINARY);
    command.args(args);
    let mut process = Process::spawn(command);
    process.wait(PATIENCE)
}

pub struct Process {
    pub child: Child,
    output: Arc<Mutex<Vec<u8>>>,
    readers: Vec<std::thread::JoinHandle<()>>,
}

impl Process {
    pub fn spawn(mut command: Command) -> Self {
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().unwrap();
        let output = Arc::new(Mutex::new(Vec::new()));
        let pipes: [Box<dyn Read + Send>; 2] = [
            Box::new(child.stdout.take().unwrap()),
            Box::new(child.stderr.take().unwrap()),
        ];
        let readers = pipes.map(|mut pipe| {
            let output = Arc::clone(&output);
            std::thread::spawn(move || {
                let mut part = [0; 4096];
                while let Ok(n @ 1..) = pipe.read(&mut part) {
                    output.lock().unwrap().extend_from_slice(&part[..n]);
                }
            })
        });
        Self {
            child,
            output,
            readers: readers.into(),
        }
    }

    pub fn output(&self) -> String {
        String::from_utf8_lossy(&self.output.lock().unwrap()).into_owned()
    }

    #[track_caller]
    pub fn wait(&mut self, limit: Duration) -> Exit {
        let start = Instant::now();
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                let took = start.elapsed();
                for reader in self.readers.drain(..) {
                    reader.join().unwrap();
                }
                return Exit {
                    code: status.code(),
                    output: self.output(),
                    took,
                };
            }
            assert!(start.elapsed() < limit, "still running: {}", self.output());
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    /// Sends a signal by name, such as `TERM`.
    pub fn signal(&self, name: &str) {
        let pid = self.child.id().to_string();
        let status = Command::new("kill")
            .args(["-s", name, &pid])
            .status()
            .unwrap();
        assert!(status.success());
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub struct Gateway {
    pub addr: SocketAddr,
    pub process: Process,
}

impl Gateway {
    /// One plaintext listener, everything on `api.test` goes to `upstream`.
    #[track_caller]
    pub fn all(upstream: SocketAddr) -> Self {
        Self::routes(upstream, ALL)
    }

    #[track_caller]
    pub fn routes(upstream: SocketAddr, routes: &str) -> Self {
        let addr = free_address();
        Self::start(addr, &config(addr, upstream, routes), &[])
    }

    /// Like `all`, with a TLS listener.
    #[track_caller]
    pub fn tls(upstream: SocketAddr) -> Self {
        Self::tls_routes(upstream, ALL)
    }

    #[track_caller]
    pub fn tls_routes(upstream: SocketAddr, routes: &str) -> Self {
        let addr = free_address();
        let files = super::certificates::shared();
        let tls = format!(
            "tls = {{ certificate = \"{}\", private_key = {{ file = \"{}\" }} }}\n",
            files.chain.display(),
            files.key.display()
        );
        let text = config(addr, upstream, routes).replacen("plaintext = true\n", &tls, 1);
        Self::start(addr, &text, &[])
    }

    #[track_caller]
    pub fn start(addr: SocketAddr, text: &str, env: &[(&str, &str)]) -> Self {
        let mut command = Command::new(BINARY);
        command
            .arg("--config")
            .arg(write_config(text))
            .envs(env.iter().copied());
        Self::ready(addr, Process::spawn(command))
    }

    #[track_caller]
    pub fn ready(addr: SocketAddr, mut process: Process) -> Self {
        let start = Instant::now();
        while !process.output().contains(&format!("listening on {addr}")) {
            if process.child.try_wait().unwrap().is_some() {
                panic!("ended at start: {}", process.wait(PATIENCE).output);
            }
            assert!(
                start.elapsed() < PATIENCE,
                "not ready: {}",
                process.output()
            );
            std::thread::sleep(Duration::from_millis(2));
        }
        Self { addr, process }
    }

    pub fn connect(&self) -> Wire {
        Wire::plain(self.addr)
    }

    /// One request on its own connection.
    #[track_caller]
    pub fn ask(&self, request: impl AsRef<[u8]>) -> Response {
        self.connect().ask(request)
    }

    /// Resident memory in KiB: now and the highest so far.
    pub fn memory(&self) -> (u64, u64) {
        let path = format!("/proc/{}/status", self.process.child.id());
        let status = std::fs::read_to_string(path).unwrap();
        let field = |name| {
            let line = status.lines().find(|l| l.starts_with(name)).unwrap();
            line.split_whitespace().nth(1).unwrap().parse().unwrap()
        };
        (field("VmRSS:"), field("VmHWM:"))
    }

    pub fn open_files(&self) -> usize {
        std::fs::read_dir(format!("/proc/{}/fd", self.process.child.id()))
            .unwrap()
            .count()
    }
}

pub fn get(path: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: api.test\r\n\r\n")
}

pub fn post(path: &str, body: &str) -> String {
    let length = body.len();
    format!("POST {path} HTTP/1.1\r\nHost: api.test\r\nContent-Length: {length}\r\n\r\n{body}")
}
