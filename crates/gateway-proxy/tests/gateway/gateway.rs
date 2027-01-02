//! Runs the binary.

use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{self, Child, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use crate::certificates::FILES;

/// Far more than needed, so that only a hanging gateway reaches it.
pub const PATIENCE: Duration = Duration::from_secs(20);
pub const BINARY: &str = env!("CARGO_BIN_EXE_invoker-gateway");

const LISTEN: &str = "LISTEN";
pub const PLAINTEXT: &str = "plaintext = true";

/// `api.example.com` accepts every path. `small.example.com` has only `/orders`.
const ROUTES: &str = "
[[routes]]
name = 'all'
hosts = ['api.example.com']
match = 'prefix'
path = '/'
upstream = 'u'
[[routes]]
name = 'small'
hosts = ['small.example.com']
match = 'exact'
path = '/orders'
methods = ['GET', 'POST']
upstream = 'u'
";

/// A file for [`Gateway::start`], which fills in the address of the listener.
pub fn config(transport: &str, upstream: SocketAddr) -> String {
    format!(
        "version = 1
[[listeners]]
address = '{LISTEN}'
{transport}
[[upstreams]]
name = 'u'
address = '{upstream}'
allow_address_classes = ['loopback']
plaintext = true
{ROUTES}"
    )
}

pub fn tls(certificate: &Path, key: &Path) -> String {
    format!(
        "tls = {{ certificate = '{}', private_key = {{ file = '{}' }} }}",
        certificate.display(),
        key.display()
    )
}

/// Not the same for two runs of the tests.
pub fn temp_dir() -> PathBuf {
    let directory = Path::new(env!("CARGO_TARGET_TMPDIR")).join(process::id().to_string());
    fs::create_dir_all(&directory).unwrap();
    directory
}

pub fn write_config(source: &str, address: SocketAddr) -> PathBuf {
    static COUNT: AtomicUsize = AtomicUsize::new(0);
    let name = format!("{}.toml", COUNT.fetch_add(1, Ordering::Relaxed));
    let path = temp_dir().join(name);
    fs::write(&path, source.replace(LISTEN, &address.to_string())).unwrap();
    path
}

pub fn command(config: &Path) -> Command {
    let mut command = Command::new(BINARY);
    command.arg("--config").arg(config);
    command
}

pub struct Finished {
    pub code: Option<i32>,
    pub output: String,
    pub time: Duration,
}

/// Runs a command that must end by itself. `output` is stdout and then stderr.
pub fn finish(command: &mut Command) -> Finished {
    let begin = Instant::now();
    let mut child = command
        // Stays open, so that a prompt would wait.
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let mut stderr = child.stderr.take().unwrap();
    let status = wait(&mut child);
    let time = begin.elapsed();
    let mut output = String::new();
    stdout.read_to_string(&mut output).unwrap();
    stderr.read_to_string(&mut output).unwrap();
    Finished {
        code: status.code(),
        output,
        time,
    }
}

pub fn wait(child: &mut Child) -> ExitStatus {
    let begin = Instant::now();
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        if begin.elapsed() > PATIENCE {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("the process does not end");
        }
        thread::sleep(Duration::from_millis(2));
    }
}

/// A start that must fail, with an address that is already in use. An error about anything else
/// shows that the gateway gave up before it opened the port.
pub fn failed_start(source: &str) -> Finished {
    let blocked = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let path = write_config(source, blocked.local_addr().unwrap());
    let finished = finish(&mut command(&path));
    assert_eq!(finished.code, Some(1), "{}\n{source}", finished.output);
    assert!(!finished.output.contains("listening on"));
    finished
}

pub struct Gateway {
    child: Child,
    pub address: SocketAddr,
    lines: Receiver<String>,
    /// The lines up to `listening on`.
    pub start_output: String,
    stdout: ChildStdout,
}

impl Gateway {
    pub fn plaintext(upstream: SocketAddr) -> Self {
        Self::start(&config(PLAINTEXT, upstream))
    }

    pub fn tls(upstream: SocketAddr) -> Self {
        Self::start(&config(&tls(&FILES.chain, &FILES.key), upstream))
    }

    pub fn start(source: &str) -> Self {
        for _ in 0..50 {
            // Another process can take the port before the gateway does. Then try another one.
            let free = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let address = free.local_addr().unwrap();
            drop(free);
            if let Some(gateway) = Self::start_at(source, address) {
                return gateway;
            }
        }
        panic!("no free port");
    }

    fn start_at(source: &str, address: SocketAddr) -> Option<Self> {
        match Self::launch(&mut command(&write_config(source, address)), address) {
            Ok(gateway) => Some(gateway),
            Err(output) => {
                assert!(output.starts_with("cannot listen on"), "{output}");
                None
            }
        }
    }

    /// Gives the output if the start fails.
    pub fn launch(command: &mut Command, address: SocketAddr) -> Result<Self, String> {
        let mut child = command
            .env("RUST_LOG", "trace")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stderr = BufReader::new(child.stderr.take().unwrap());
        let stdout = child.stdout.take().unwrap();
        let (sender, lines) = mpsc::channel();
        thread::spawn(move || {
            for line in stderr.lines() {
                if sender.send(line.unwrap()).is_err() {
                    break;
                }
            }
        });
        let mut start_output = String::new();
        while let Ok(line) = lines.recv_timeout(PATIENCE) {
            start_output += &line;
            start_output.push('\n');
            if line.starts_with("listening on ") {
                return Ok(Self {
                    child,
                    address,
                    lines,
                    start_output,
                    stdout,
                });
            }
        }
        child.kill().unwrap();
        child.wait().unwrap();
        Err(start_output)
    }

    /// The descriptor table of the process.
    pub fn has_open(&self, socket: u64) -> bool {
        let target = format!("socket:[{socket}]");
        let descriptors = fs::read_dir(format!("/proc/{}/fd", self.child.id())).unwrap();
        descriptors
            // One can be closed in the meantime.
            .filter_map(|descriptor| fs::read_link(descriptor.unwrap().path()).ok())
            .any(|link| link.as_os_str() == target.as_str())
    }

    pub fn signal(&self, name: &str) {
        let id = self.child.id().to_string();
        let status = Command::new("kill").args(["-s", name, &id]).status();
        assert!(status.unwrap().success());
    }

    pub fn wait(&mut self) -> ExitStatus {
        wait(&mut self.child)
    }

    /// Stops the gateway. Returns stdout, and stderr after the start.
    pub fn stop(mut self) -> (String, String) {
        self.signal("TERM");
        assert_eq!(self.wait().code(), Some(0));
        let mut stdout = String::new();
        self.stdout.read_to_string(&mut stdout).unwrap();
        // Ends when the thread has read everything.
        let stderr: Vec<String> = self.lines.iter().collect();
        (stdout, stderr.join("\n"))
    }
}

impl Drop for Gateway {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
