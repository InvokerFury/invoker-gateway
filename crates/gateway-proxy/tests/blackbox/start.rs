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
