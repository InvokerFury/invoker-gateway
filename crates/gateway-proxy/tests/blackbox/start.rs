//! Start, exit codes, refused settings and TLS files.
use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use openssl::symm::Cipher;

use crate::support::certificates::{new_key, shared};
use crate::support::gateway::{
    ALL, BINARY, Exit, Process, directory, free_address, route, run_to_end, write_config,
};
use crate::support::{Gateway, Upstream, Wire, config};

const LIMITS: [(&str, u64); 3] = [
    ("max_header_bytes", 32768),
    ("max_header_count", 100),
    ("max_body_bytes", 10_485_760),
];
const TIMEOUTS: [(&str, u64); 10] = [
    ("client_read_ms", 30000),
    ("client_write_ms", 30000),
    ("client_keepalive_s", 60),
    ("upstream_connect_ms", 5000),
    ("upstream_read_ms", 60000),
    ("upstream_write_ms", 60000),
    ("upstream_idle_ms", 60000),
    ("request_total_ms", 300_000),
    ("upgrade_idle_ms", 3_600_000),
    ("shutdown_s", 30),
];

fn run(text: &str) -> Exit {
    run_to_end(&["--config", write_config(text).to_str().unwrap()])
}

/// The port is already taken, so an error about the setting shows that it came before the bind.
struct Refusals {
    listener: TcpListener,
    upstream: Upstream,
}

impl Refusals {
    fn new() -> Self {
        Self {
            listener: TcpListener::bind("127.0.0.1:0").unwrap(),
            upstream: Upstream::ok(),
        }
    }

    fn address(&self) -> SocketAddr {
        self.listener.local_addr().unwrap()
    }

    #[track_caller]
    fn check(&self, text: &str, expected: &[&str]) {
        let exit = run(text);
        assert_eq!(exit.code, Some(1), "{text}\n{}", exit.output);
        for part in expected {
            assert!(exit.output.contains(part), "no {part:?} in {}", exit.output);
        }
        assert!(!exit.output.contains("listening on"), "{}", exit.output);
        self.listener.set_nonblocking(true).unwrap();
        assert!(self.listener.accept().is_err());
        assert_eq!(self.upstream.connections(), 0);
    }

    fn base(&self, routes: &str) -> String {
        config(self.address(), self.upstream.addr, routes)
    }
}

fn secure_upstream(address: SocketAddr, protocol: &str) -> String {
    format!(
        "[[upstreams]]\nname = \"secure\"\naddress = \"{address}\"\nprotocol = \"{protocol}\"\n\
         allow_address_classes = [\"loopback\"]\ntls = {{ server_name = \"up.test\" }}\n"
    )
}

#[test]
fn wrong_arguments_exit_with_2() {
    let addr = free_address();
    let file = write_config(&config(addr, addr, ALL));
    let file = file.to_str().unwrap();
    let joined = format!("--config={file}");
    let wrong: [&[&str]; 11] = [
        &[],
        &["--config"],
        &[file],
        &["--config", file, "x"],
        &["--config", file, "--config", file],
        &["--config", file, ""],
        &["--Config", file],
        &["-c", file],
        &["--help"],
        &[joined.as_str()],
        &["x", "--config", file],
    ];
    for args in wrong {
        let exit = run_to_end(args);
        assert_eq!(exit.code, Some(2), "{args:?}: {}", exit.output);
        assert!(!exit.output.is_empty(), "{args:?}");
    }
}

#[test]
fn arguments_that_are_not_utf8_do_not_crash() {
    use std::os::unix::ffi::OsStrExt;
    let odd = std::ffi::OsStr::from_bytes(b"/no/\xff/file");
    let mut one = Command::new(BINARY);
    one.arg("--config").arg(odd);
    assert_eq!(
        Process::spawn(one).wait(Duration::from_secs(5)).code,
        Some(1)
    );
    let mut two = Command::new(BINARY);
    two.arg(odd);
    assert_eq!(
        Process::spawn(two).wait(Duration::from_secs(5)).code,
        Some(2)
    );
}

#[test]
fn unusable_configuration_files_exit_with_1() {
    let dir = directory();
    let taken = Refusals::new();
    let base = taken.base(ALL);
    for path in [
        dir.join("missing.toml"),
        dir.clone(),
        "".into(),
        "/dev/null".into(),
    ] {
        let exit = run_to_end(&["--config", path.to_str().unwrap()]);
        assert_eq!(exit.code, Some(1), "{path:?}: {}", exit.output);
    }
    taken.check(&base.replace("version = 1", "version = 2"), &["version"]);
    taken.check(
        &base.replace("version = 1", "version = 1\nversion = 1"),
        &[],
    );
    taken.check(&format!("{base}hunter2 = 1\n"), &["hunter2"]);
    taken.check(&base[..base.len() / 2], &[]);
}

/// Text with a TLS listener on the taken port and the given files.
fn tls_text(taken: &Refusals, certificate: &Path, key: &Path) -> String {
    let tls = format!(
        "tls = {{ certificate = \"{}\", private_key = {{ file = \"{}\" }} }}\n",
        certificate.display(),
        key.display()
    );
    taken.base(ALL).replacen("plaintext = true\n", &tls, 1)
}

#[test]
fn unusable_tls_files_name_the_setting_and_hide_the_key() {
    let taken = Refusals::new();
    let good = shared();
    let dir = directory().join("secretdir");
    std::fs::create_dir(&dir).unwrap();
    let file = |name: &str, content: &[u8]| {
        let path = dir.join(name);
        std::fs::write(&path, content).unwrap();
        path
    };
    let other = new_key();
    let pkcs8 = other
        .private_key_to_pem_pkcs8_passphrase(Cipher::aes_256_cbc(), b"sesame-7")
        .unwrap();
    let old = other.ec_key().unwrap();
    let old = old
        .private_key_to_pem_passphrase(Cipher::aes_128_cbc(), b"sesame-7")
        .unwrap();
    let empty = other
        .private_key_to_pem_pkcs8_passphrase(Cipher::aes_256_cbc(), b"")
        .unwrap();
    let broken = [
        &good.leaf[..],
        b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
    ]
    .concat();
    let half_key = &good.key_pem[..good.key_pem.len() / 2];

    let certificate = "listeners.tls.certificate";
    for path in [
        dir.join("missing"),
        dir.clone(),
        file("empty", b""),
        file("space", b"\n\n"),
        file("garbage", b"hunter2 is not a certificate"),
        file("key-as-cert", &good.key_pem),
        file("broken-second", &broken),
        file("cut", &good.leaf[..good.leaf.len() / 2]),
    ] {
        taken.check(&tls_text(&taken, &path, &good.key), &[certificate]);
    }
    let key = "listeners.tls.private_key";
    for path in [
        dir.join("missing"),
        dir.clone(),
        file("empty-key", b""),
        file("garbage-key", b"hunter2 is not a key"),
        file("cert-as-key", &good.leaf),
        file("cut-key", half_key),
        file("other-key", &other.private_key_to_pem_pkcs8().unwrap()),
        file("encrypted-pkcs8", &pkcs8),
        file("encrypted-old", &old),
        file("encrypted-empty", &empty),
    ] {
        let exit = run(&tls_text(&taken, &good.chain, &path));
        let output = exit.output;
        assert_eq!(exit.code, Some(1), "{path:?} {output}");
        assert!(
            exit.took < Duration::from_secs(2),
            "{path:?} took {:?}",
            exit.took
        );
        assert!(output.contains(key), "{path:?}: {output}");
        for secret in ["secretdir", "hunter2", "BEGIN", "sesame", "PEM routines"] {
            assert!(!output.contains(secret), "{secret} for {path:?}: {output}");
        }
        for line in String::from_utf8_lossy(&std::fs::read(&path).unwrap_or_default()).lines() {
            assert!(
                line.is_empty() || !output.contains(line),
                "{path:?}: {output}"
            );
        }
    }
    // Leaf and intermediate swapped: the first certificate does not fit the key.
    let swapped = file("swapped", &[&good.intermediate[..], &good.leaf].concat());
    taken.check(&tls_text(&taken, &swapped, &good.key), &["listeners.tls"]);
}

#[test]
fn an_encrypted_key_does_not_ask_on_a_terminal() {
    let taken = Refusals::new();
    let path = directory().join("encrypted.pem");
    let key = new_key()
        .private_key_to_pem_pkcs8_passphrase(Cipher::aes_256_cbc(), b"sesame-7")
        .unwrap();
    std::fs::write(&path, key).unwrap();
    let file = write_config(&tls_text(&taken, &shared().chain, &path));
    let mut command = Command::new("script");
    let inner = format!("{BINARY} --config {}", file.display());
    command.args(["-qec", &inner, "/dev/null"]);
    let exit = Process::spawn(command).wait(Duration::from_secs(10));
    assert_eq!(exit.code, Some(1), "{}", exit.output);
    assert!(exit.took < Duration::from_secs(2), "{:?}", exit.took);
    assert!(exit.output.contains("private_key"), "{}", exit.output);
    assert!(
        !exit.output.to_lowercase().contains("pass phrase"),
        "{}",
        exit.output
    );
}

#[test]
fn an_unusable_address_exits_with_1() {
    let taken = Refusals::new();
    let upstream = taken.upstream.addr;
    // 192.0.2.0/24 and 2001:db8::/32 are for documentation, so no host has them.
    for address in [taken.address(), "192.0.2.7:8080".parse().unwrap()] {
        let exit = run(&config(address, upstream, ALL));
        assert_eq!(exit.code, Some(1), "{address}: {}", exit.output);
        assert!(
            exit.took < Duration::from_secs(2),
            "{address}: {:?}",
            exit.took
        );
        assert!(!exit.output.contains("listening on"), "{}", exit.output);
    }
    let v6 = config(taken.address(), upstream, ALL)
        .replace(&taken.address().to_string(), "[2001:db8::7]:8080");
    assert_eq!(run(&v6).code, Some(1));
}

#[test]
fn each_setting_that_is_not_enforced_stops_the_start() {
    let taken = Refusals::new();
    for (table, fields, step) in [("limits", &LIMITS[..], 1), ("timeouts", &TIMEOUTS[..], 1)] {
        for (field, default) in fields {
            let task = if *field == "upgrade_idle_ms" {
                "IGW-017"
            } else {
                "IGW-016"
            };
            for value in [default - step, default + step] {
                let text = taken.base(&format!("{ALL}[{table}]\n{field} = {value}\n"));
                taken.check(&text, &[&format!("{table}.{field}"), task]);
            }
        }
    }
    for list in ["reject", "remove", "allow"] {
        let name = if list == "allow" {
            "api_key"
        } else {
            "X-Remote-User"
        };
        let text = taken.base(&format!("{ALL}[headers]\n{list} = [\"{name}\"]\n"));
        taken.check(&text, &["headers", "IGW-013"]);
    }
    let upgrade = route("chat", "api.test", "prefix", "/chat", "upgrade = true");
    taken.check(&taken.base(&upgrade), &["upgrade", "IGW-017"]);
    for protocol in ["http1", "http2"] {
        let secure = secure_upstream(taken.upstream.addr, protocol);
        let text = taken.base(&format!("{secure}{}", ALL.replace("\"up\"", "\"secure\"")));
        taken.check(&text, &["tls", "IGW-014"]);
    }
}

#[test]
fn all_settings_that_are_not_enforced_are_reported_together() {
    let taken = Refusals::new();
    let mut text = taken.base(ALL);
    text += &secure_upstream(taken.upstream.addr, "http1");
    text += &route("tls", "tls.test", "prefix", "/", "").replace("\"up\"", "\"secure\"");
    text += &route("chat", "chat.test", "prefix", "/", "upgrade = true");
    let mut expected = vec!["IGW-013".to_owned(), "IGW-014".into(), "IGW-016".into()];
    expected.push("IGW-017".into());
    for (table, fields) in [("limits", &LIMITS[..]), ("timeouts", &TIMEOUTS[..])] {
        text += &format!("[{table}]\n");
        for (field, default) in fields {
            text += &format!("{field} = {}\n", default + 1);
            expected.push(format!("{table}.{field}"));
        }
    }
    text += "[headers]\nreject = [\"X-A\"]\nremove = [\"X-B\"]\nallow = [\"api_key\"]\n";
    let expected: Vec<&str> = expected.iter().map(String::as_str).collect();
    taken.check(&text, &expected);
}

#[test]
fn written_defaults_start_and_warn() {
    let upstream = Upstream::ok();
    let addr = free_address();
    let mut text = config(addr, upstream.addr, ALL);
    // An upstream without a route is not in the snapshot, so it does not stop the start.
    text += &secure_upstream(upstream.addr, "http2");
    for (table, fields) in [("limits", &LIMITS[..]), ("timeouts", &TIMEOUTS[..])] {
        text += &format!("[{table}]\n");
        for (field, default) in fields {
            text += &format!("{field} = {default}\n");
        }
    }
    text += "[headers]\nreject = []\nremove = []\nallow = []\n";
    let gateway = Gateway::start(addr, &text, &[]);
    let output = gateway.process.output();
    let listening = output.find("listening on").unwrap();
    for part in [
        "untrusted",
        "IGW-008",
        "IGW-012",
        "IGW-013",
        "IGW-015",
        "IGW-016",
    ] {
        let at = output
            .find(part)
            .unwrap_or_else(|| panic!("no {part}: {output}"));
        assert!(at < listening, "{output}");
    }
    assert_eq!(gateway.ask(crate::support::gateway::get("/")).status, 200);
}

#[test]
fn tls_offers_both_protocols_with_the_whole_chain() {
    use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode, SslVersion};
    let upstream = Upstream::ok();
    let gateway = Gateway::tls(upstream.addr);
    for (offer, chosen) in [
        (&b"\x02h2"[..], Some(&b"h2"[..])),
        (b"\x08http/1.1", Some(b"http/1.1")),
        (b"\x02h2\x08http/1.1", Some(b"h2")),
        (b"\x08http/1.1\x02h2", Some(b"h2")),
        (b"", None),
    ] {
        assert_eq!(
            Wire::tls(gateway.addr, offer).alpn.as_deref(),
            chosen,
            "{offer:?}"
        );
    }
    let mut plain_alpn = Wire::tls(gateway.addr, b"");
    assert_eq!(
        plain_alpn.ask(crate::support::gateway::get("/")).status,
        200
    );

    let handshake = |version: SslVersion| {
        let mut connector = SslConnector::builder(SslMethod::tls()).unwrap();
        connector.set_verify(SslVerifyMode::NONE);
        connector.set_security_level(0);
        connector.set_cipher_list("ALL:@SECLEVEL=0").unwrap();
        connector.set_min_proto_version(Some(version)).unwrap();
        connector.set_max_proto_version(Some(version)).unwrap();
        let tcp = std::net::TcpStream::connect(gateway.addr).unwrap();
        connector.build().connect("api.test", tcp).map(|tls| {
            let chain = tls.ssl().peer_cert_chain().unwrap();
            chain
                .iter()
                .map(|c| c.to_pem().unwrap())
                .collect::<Vec<_>>()
        })
    };
    assert!(handshake(SslVersion::TLS1).is_err());
    assert!(handshake(SslVersion::TLS1_1).is_err());
    let chain = [shared().leaf.clone(), shared().intermediate.clone()];
    assert_eq!(handshake(SslVersion::TLS1_2).unwrap(), chain);
    assert_eq!(handshake(SslVersion::TLS1_3).unwrap(), chain);
}

/// Listener and upstream with the same port.
fn to_itself(listener: &str, upstream: &str, port: u16, upstream_port: u16) -> String {
    let any: SocketAddr = "127.0.0.1:1".parse().unwrap();
    let text = config(any, any, ALL);
    let mut parts = text.splitn(3, "127.0.0.1:1");
    let (first, middle, last) = (
        parts.next().unwrap(),
        parts.next().unwrap(),
        parts.next().unwrap(),
    );
    let text = format!("{first}{listener}:{port}{middle}{upstream}:{upstream_port}{last}");
    if upstream.starts_with("127.") || upstream == "[::1]" {
        return text;
    }
    text.replace("allow_address_classes = [\"loopback\"]\n", "")
}

/// An address of this machine that is not loopback, if it has one.
fn machine_address() -> Option<String> {
    let output = Command::new("hostname").arg("-I").output().ok()?;
    let all = String::from_utf8(output.stdout).ok()?;
    all.split_whitespace()
        .find(|a| a.contains('.'))
        .map(str::to_owned)
}

#[test]
fn an_upstream_that_is_the_gateway_itself_stops_the_start() {
    let port = free_address().port();
    let other = free_address().port();
    let machine = machine_address();
    let mut own = vec![
        ("127.0.0.1", "127.0.0.1"),
        ("0.0.0.0", "127.0.0.1"),
        ("0.0.0.0", "127.0.0.5"),
        ("0.0.0.0", "127.255.255.254"),
    ];
    let mut others = vec![("127.0.0.1", "127.0.0.5"), ("0.0.0.0", "192.0.2.1")];
    match &machine {
        Some(machine) => {
            own.extend([("0.0.0.0", machine.as_str()), (machine, machine)]);
            others.push(("127.0.0.1", machine));
        }
        None => eprintln!("NOT RUN: no address besides loopback"),
    }
    if TcpListener::bind("[::]:0").is_ok() {
        own.extend([("[::]", "[::1]"), ("[::]", "127.0.0.1"), ("[::1]", "[::1]")]);
        own.extend(machine.iter().map(|m| ("[::]", m.as_str())));
        others.push(("0.0.0.0", "[::1]"));
    } else {
        eprintln!("NOT RUN: no IPv6");
    }
    for (listener, upstream) in own {
        let exit = run(&to_itself(listener, upstream, port, port));
        assert_eq!(exit.code, Some(1), "{listener} {upstream}: {}", exit.output);
        assert!(
            exit.output.contains("itself"),
            "{listener} {upstream}: {}",
            exit.output
        );
        assert!(!exit.output.contains("listening on"), "{}", exit.output);
        others.push((listener, upstream));
    }
    // Those work with another port, and the rest with the same one too.
    for (listener, upstream) in others {
        let itself = run_briefly(&to_itself(listener, upstream, port, other));
        assert!(
            itself.contains("listening on"),
            "{listener} {upstream}: {itself}"
        );
    }
    for (listener, upstream) in [("127.0.0.1", "127.0.0.5"), ("0.0.0.0", "192.0.2.1")] {
        let output = run_briefly(&to_itself(listener, upstream, port, port));
        assert!(
            output.contains("listening on"),
            "{listener} {upstream}: {output}"
        );
    }
    // Without a route nothing goes there.
    let address = SocketAddr::from(([127, 0, 0, 1], port));
    let spare = crate::support::gateway::upstream_table("spare", address);
    let text = config(address, free_address(), ALL) + &spare;
    assert!(run_briefly(&text).contains("listening on"));
}

/// Starts the gateway, waits until it listens or ends, and returns its output.
fn run_briefly(text: &str) -> String {
    let mut command = Command::new(BINARY);
    command.arg("--config").arg(write_config(text));
    output_of(command)
}

fn output_of(command: Command) -> String {
    let mut process = Process::spawn(command);
    for _ in 0..5000 {
        if process.child.try_wait().unwrap().is_some() {
            // Also waits for the rest of the output.
            return process.wait(Duration::from_secs(5)).output;
        }
        if process.output().contains("listening on") {
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    process.output()
}

#[test]
fn pipes_and_directories_as_tls_files_end_the_start() {
    let taken = Refusals::new();
    let good = shared();
    let dir = directory().join("secretdir");
    std::fs::create_dir(&dir).unwrap();
    let pipe = dir.join("pipe");
    assert!(
        Command::new("mkfifo")
            .arg(&pipe)
            .status()
            .unwrap()
            .success()
    );
    let link = dir.join("link");
    std::os::unix::fs::symlink(&pipe, &link).unwrap();
    for path in [&pipe, &link, &dir, &"/dev/zero".into()] {
        for (text, setting) in [
            (
                tls_text(&taken, path, &good.key),
                "listeners.tls.certificate",
            ),
            (
                tls_text(&taken, &good.chain, path),
                "listeners.tls.private_key",
            ),
        ] {
            let exit = run(&text);
            assert_eq!(exit.code, Some(1), "{path:?}: {}", exit.output);
            assert!(
                exit.took < Duration::from_secs(2),
                "{path:?}: {:?}",
                exit.took
            );
            assert!(exit.output.contains(setting), "{}", exit.output);
            assert!(!exit.output.contains("secretdir"), "{}", exit.output);
        }
    }
}

#[test]
fn permissions_of_the_key_file() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let upstream = Upstream::ok();
    let good = shared();
    let dir = directory().join("secretdir");
    std::fs::create_dir(&dir).unwrap();
    let key = dir.join("key.pem");
    std::fs::write(&key, &good.key_pem).unwrap();
    let link = dir.join("link.pem");
    symlink(&key, &link).unwrap();
    for (mode, starts, warns) in [
        (0o600, true, false),
        (0o400, true, false),
        (0o640, true, false),
        (0o660, true, false),
        (0o644, true, true),
        (0o444, true, true),
        (0o666, false, false),
        (0o602, false, false),
        (0o777, false, false),
    ] {
        std::fs::set_permissions(&key, PermissionsExt::from_mode(mode)).unwrap();
        for path in [&key, &link] {
            let tls = format!(
                "tls = {{ certificate = \"{}\", private_key = {{ file = \"{}\" }} }}\n",
                good.chain.display(),
                path.display()
            );
            let text = config(free_address(), upstream.addr, ALL);
            let output = run_briefly(&text.replacen("plaintext = true\n", &tls, 1));
            assert_eq!(
                output.contains("listening on"),
                starts,
                "{mode:o}: {output}"
            );
            let named = output.contains("listeners.tls.private_key");
            assert_eq!(named, warns || !starts, "{mode:o}: {output}");
            assert!(!output.contains("secretdir"), "{mode:o}: {output}");
        }
    }
}

/// Runs the library in a process of its own, because the hook is for the whole process.
#[test]
fn a_panic_prints_only_its_place() {
    const CHILD: &str = "BLACKBOX_PANIC";
    if std::env::var_os(CHILD).is_some() {
        assert!(gateway_proxy::run(Path::new("/missing/gateway.toml")).is_err());
        let thread = std::thread::spawn(|| panic!("hunter2 {}", 1));
        assert!(thread.join().is_err());
        std::process::exit(7);
    }
    let output = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "--nocapture",
            "start::a_panic_prints_only_its_place",
        ])
        .env(CHILD, "1")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(7));
    let all = String::from_utf8([output.stdout, output.stderr].concat()).unwrap();
    assert!(!all.contains("hunter2"), "{all}");
    assert!(all.contains("blackbox/start.rs:"), "{all}");
}

/// Gives a new network namespace the addresses 10.9.0.1 and, as a secondary one, 10.9.0.2, sets
/// `ip_nonlocal_bind` to the first argument and runs the rest. There may be no `ip` command.
const TWO_ADDRESSES: &str = "
import fcntl, os, socket, struct, sys
SIOCSIFFLAGS, SIOCSIFADDR, SIOCSIFNETMASK = 0x8914, 0x8916, 0x891c
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
def put(request, name, value):
    data = struct.pack('16sHH4s8x', name, socket.AF_INET, 0, socket.inet_aton(value))
    fcntl.ioctl(s, request, data)
fcntl.ioctl(s, SIOCSIFFLAGS, struct.pack('16sH14x', b'lo', 1))
for name, value in ((b'lo:1', '10.9.0.1'), (b'lo:2', '10.9.0.2')):
    put(SIOCSIFADDR, name, value)
    put(SIOCSIFNETMASK, name, '255.255.255.0')
open('/proc/sys/net/ipv4/ip_nonlocal_bind', 'w').write(sys.argv[1])
os.execvp(sys.argv[2], sys.argv[2:])
";

#[test]
fn secondary_addresses_and_ip_nonlocal_bind() {
    use std::io::Write as _;
    let inside = |nonlocal: &str, program: &[&str]| {
        let mut command = Command::new("unshare");
        command.args([
            "--net",
            "--map-root-user",
            "python3",
            "-c",
            TWO_ADDRESSES,
            nonlocal,
        ]);
        command.args(program);
        command
    };
    let probe = inside("0", &["true"]).output();
    if !probe.as_ref().is_ok_and(|output| output.status.success()) {
        // Unlike `eprintln`, this is visible for a test that passes.
        let _ = writeln!(
            std::io::stderr(),
            "NOT RUN: no network namespace: {probe:?}"
        );
        return;
    }
    for (nonlocal, listener, upstream, port, starts) in [
        ("0", "0.0.0.0", "10.9.0.1", 8080, false),
        ("0", "0.0.0.0", "10.9.0.2", 8080, false),
        ("0", "0.0.0.0", "10.9.0.2", 8081, true),
        ("0", "0.0.0.0", "10.10.0.1", 8080, true),
        ("0", "10.9.0.1", "10.9.0.2", 8080, true),
        ("1", "0.0.0.0", "10.9.0.1", 8080, false),
        ("1", "0.0.0.0", "127.0.0.5", 8080, false),
        ("1", "0.0.0.0", "10.10.0.1", 8080, true),
        ("1", "0.0.0.0", "192.0.2.77", 8080, true),
    ] {
        let file = write_config(&to_itself(listener, upstream, 8080, port));
        let output = output_of(inside(
            nonlocal,
            &[BINARY, "--config", file.to_str().unwrap()],
        ));
        let what = format!("nonlocal {nonlocal}, {listener}, {upstream}:{port}: {output}");
        assert_eq!(output.contains("listening on"), starts, "{what}");
        assert_eq!(output.contains("itself"), !starts, "{what}");
    }
}
