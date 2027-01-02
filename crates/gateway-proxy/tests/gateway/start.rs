//! Command line, start, refused settings, signals and output.

use std::fs;
use std::io::{self, ErrorKind, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::certificates::{self, DIRECTORY, FILES};
use crate::client::{Client, exchange, get, request};
use crate::gateway::{
    BINARY, Gateway, PLAINTEXT, command, config, failed_start, finish, tls, write_config,
};
use crate::upstream::Upstream;

const LIMIT: Duration = Duration::from_secs(2);

/// Nothing listens here, and nothing is sent there.
const UNUSED: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), 9);

const ALSO_UNUSED: SocketAddr = SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::LOCALHOST), 10);

const WARNING: &str = "\
warning: this build is not safe for untrusted traffic. Not enforced yet:
  - limits and timeouts (IGW-016)
  - check of the request head (IGW-012)
  - header rules (IGW-013)
  - handling of early responses (IGW-015)
  - request logs (IGW-008)
";

const EVERYONE_CAN_READ: &str =
    "warning: `listeners.tls.private_key`: everyone can read the file\n";

#[test]
fn wrong_arguments_give_exit_code_2() {
    let valid = write_config(&config(PLAINTEXT, UNUSED), UNUSED);
    let valid = valid.to_str().unwrap();
    let joined = format!("--config={valid}");
    let cases: [&[&str]; 7] = [
        &[],
        &["--config"],
        &[valid],
        &[&joined],
        &["--help"],
        &["--config", valid, "--check"],
        &["--config", valid, "--config", valid],
    ];
    for arguments in cases {
        let finished = finish(Command::new(BINARY).args(arguments));
        assert_eq!(finished.code, Some(2), "{arguments:?}");
        assert_eq!(finished.output, "usage: invoker-gateway --config <file>\n");
    }
}

#[test]
fn a_bad_configuration_file_stops_the_start() {
    let missing = finish(&mut command(Path::new("/does/not/exist.toml")));
    assert_eq!(missing.code, Some(1));
    assert!(
        missing
            .output
            .contains("cannot read the configuration file")
    );
    let invalid = failed_start("version = 1\nroutes = 3\n");
    assert!(invalid.output.starts_with("line "), "{}", invalid.output);
}

/// Also covers the time limit of an encrypted key without a terminal.
#[test]
fn a_bad_certificate_or_key_stops_the_start() {
    let missing = Path::new("/certificate-directory/missing");
    let empty = certificates::write("empty", b"");
    let garbage = certificates::write("garbage", b"-----BEGIN PRIVATE KEY-----\nc2VjcmV0\n");
    let folder = FILES.key.parent().unwrap();
    let pipe = folder.join("pipe");
    // An earlier run can have had the same process number.
    let _ = fs::remove_file(&pipe);
    let made = Command::new("mkfifo").arg(&pipe).status().unwrap();
    assert!(made.success());
    let certificate = "`listeners.tls.certificate`: ";
    let key = "`listeners.tls.private_key`: ";
    for (chain, private_key, setting, reason) in [
        (missing, &*FILES.key, certificate, "cannot read the file"),
        (folder, &FILES.key, certificate, "not a regular file"),
        (&pipe, &FILES.key, certificate, "not a regular file"),
        (&empty, &FILES.key, certificate, "contains no certificate"),
        (&FILES.key, &FILES.key, certificate, "certificate"),
        (&FILES.chain, missing, key, "cannot read the file"),
        (&FILES.chain, folder, key, "not a regular file"),
        (&FILES.chain, &pipe, key, "not a regular file"),
        (&FILES.chain, &empty, key, "not a valid PEM key"),
        (&FILES.chain, &garbage, key, "not a valid PEM key"),
        (&FILES.chain, &FILES.other_key, key, "does not fit"),
        (
            &FILES.chain,
            &FILES.encrypted_keys[0],
            key,
            "without a passphrase",
        ),
        (
            &FILES.chain,
            &FILES.encrypted_keys[1],
            key,
            "without a passphrase",
        ),
    ] {
        let finished = failed_start(&config(&tls(chain, private_key), UNUSED));
        let output = finished.output;
        assert!(output.starts_with(setting), "{private_key:?}: {output}");
        assert!(output.contains(reason), "{private_key:?}: {output}");
        assert_eq!(output.lines().count(), 1, "{output}");
        assert!(!output.contains(DIRECTORY), "{output}");
        assert!(!output.to_ascii_lowercase().contains("openssl"), "{output}");
        for line in content(private_key).lines() {
            assert!(line.is_empty() || !output.contains(line), "{output}");
        }
        assert!(
            finished.time < LIMIT,
            "{private_key:?}: {:?}",
            finished.time
        );
    }
}

/// Nothing for a pipe, which would wait.
fn content(path: &Path) -> String {
    if path.is_file() {
        fs::read_to_string(path).unwrap()
    } else {
        String::new()
    }
}

#[test]
fn permissions_of_the_key() {
    let content = fs::read(&FILES.key).unwrap();
    for (mode, warning) in [(0o600, ""), (0o640, ""), (0o644, EVERYONE_CAN_READ)] {
        let key = certificates::write(&format!("key-{mode:o}"), &content);
        certificates::set_mode(&key, mode);
        let gateway = Gateway::start(&config(&tls(&FILES.chain, &key), UNUSED));
        let expected = format!("{WARNING}{warning}listening on {}\n", gateway.address);
        assert_eq!(gateway.start_output, expected, "{mode:o}");
    }
    for mode in [0o666, 0o602] {
        let key = certificates::write(&format!("key-{mode:o}"), &content);
        certificates::set_mode(&key, mode);
        let output = failed_start(&config(&tls(&FILES.chain, &key), UNUSED)).output;
        assert_eq!(
            output,
            "`listeners.tls.private_key`: everyone can write the file\n"
        );
    }
}

/// Every case is refused before the port is opened, so it does not matter whether the machine has
/// IPv6.
#[test]
fn the_gateway_as_its_own_upstream_stops_the_start() {
    let mut cases = vec![
        ("127.0.0.1:18080".to_owned(), "127.0.0.1:18080".to_owned()),
        ("0.0.0.0:18080".to_owned(), "127.0.0.1:18080".to_owned()),
        ("0.0.0.0:18080".to_owned(), "127.0.0.5:18080".to_owned()),
        ("[::]:18080".to_owned(), "[::1]:18080".to_owned()),
        ("[::]:18080".to_owned(), "127.0.0.1:18080".to_owned()),
    ];
    // The address that this machine uses to reach others, if there is one.
    let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
    if socket.connect("192.0.2.1:9").is_ok() {
        let own = socket.local_addr().unwrap().ip();
        if !own.is_loopback() {
            cases.push(("0.0.0.0:18080".to_owned(), format!("{own}:18080")));
        }
    }
    for (listener, upstream) in cases {
        let upstream: SocketAddr = upstream.parse().unwrap();
        let mut source = config(PLAINTEXT, upstream);
        if !upstream.ip().is_loopback() {
            source = source.replace("allow_address_classes = ['loopback']\n", "");
        }
        let path = write_config(&source, listener.parse().unwrap());
        let finished = finish(&mut command(&path));
        assert_eq!(finished.code, Some(1), "{}", finished.output);
        let expected = "upstream `u`, used by route `small`, is the gateway itself\n";
        let other = "upstream `u`, used by route `all`, is the gateway itself\n";
        assert!(
            [expected, other].contains(&finished.output.as_str()),
            "{listener}, {upstream}: {}",
            finished.output
        );
    }
}

/// Gives the network namespace two addresses in one subnet, sets `ip_nonlocal_bind` to the first
/// argument and becomes the program in the other arguments. The numbers are `SIOCSIFADDR`,
/// `SIOCSIFNETMASK` and `SIOCSIFFLAGS`, the last one with up and running.
const NAMESPACE: &str = "
import fcntl, os, socket, struct, sys
control = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
def address(name, value):
    return struct.pack('16sH2x4s8x', name, socket.AF_INET, socket.inet_aton(value))
for name, value in ((b'lo', '10.5.0.5'), (b'lo:1', '10.5.0.6')):
    fcntl.ioctl(control, 0x8916, address(name, value))
    fcntl.ioctl(control, 0x891c, address(name, '255.255.255.0'))
fcntl.ioctl(control, 0x8914, struct.pack('16sH14x', b'lo', 0x41))
with open('/proc/sys/net/ipv4/ip_nonlocal_bind', 'w') as setting:
    setting.write(sys.argv[1])
os.execvp(sys.argv[2], sys.argv[2:])
";

fn in_namespace(nonlocal_bind: &str) -> Command {
    let mut command = Command::new("unshare");
    command.args(["-rn", "python3", "-c", NAMESPACE, nonlocal_bind]);
    command
}

#[test]
fn other_addresses_of_the_machine_as_the_upstream() {
    let problem = match in_namespace("1").arg("true").output() {
        Ok(output) if output.status.success() => None,
        Ok(output) => Some(String::from_utf8_lossy(&output.stderr).into_owned()),
        Err(error) => Some(error.to_string()),
    };
    if let Some(problem) = problem {
        // Unlike `eprintln`, this is visible for a test that passes.
        let _ = writeln!(
            io::stderr(),
            "other_addresses_of_the_machine_as_the_upstream: not run, no network namespace: {problem}"
        );
        return;
    }
    let listener: SocketAddr = "0.0.0.0:18080".parse().unwrap();
    for (nonlocal_bind, upstream, starts) in [
        ("0", "10.5.0.5:18080", false),
        // The secondary address.
        ("0", "10.5.0.6:18080", false),
        ("0", "10.5.0.6:18081", true),
        // Not an address of the machine. All of 10.5.0.0/24 is, because it belongs to `lo`.
        ("0", "10.6.0.7:18080", true),
        // Now every address can be bound.
        ("1", "10.5.0.5:18080", false),
        ("1", "10.6.0.7:18080", true),
    ] {
        let source = config(PLAINTEXT, upstream.parse().unwrap())
            .replace("allow_address_classes = ['loopback']\n", "");
        let path = write_config(&source, listener);
        let mut command = in_namespace(nonlocal_bind);
        command.arg(BINARY).arg("--config").arg(path);
        let case = format!("{nonlocal_bind}, {upstream}");
        match Gateway::launch(&mut command, listener) {
            Ok(_) => assert!(starts, "{case}"),
            Err(output) => {
                assert!(!starts, "{case}: {output}");
                assert!(output.ends_with("is the gateway itself\n"), "{output}");
            }
        }
    }
}

/// OpenSSL asks on the terminal, not on stdin. `script` gives the gateway one.
#[test]
fn an_encrypted_key_gives_no_prompt_on_a_terminal() {
    for key in &FILES.encrypted_keys {
        let path = write_config(&config(&tls(&FILES.chain, key), UNUSED), ALSO_UNUSED);
        let line = format!("test -t 0 && '{BINARY}' --config '{}'", path.display());
        let mut script = Command::new("script");
        let finished =
            finish(script.args(["--quiet", "--return", "--command", &line, "/dev/null"]));
        assert_eq!(finished.code, Some(1), "{}", finished.output);
        assert!(
            finished.output.contains("without a passphrase"),
            "{}",
            finished.output
        );
        assert_eq!(finished.output.lines().count(), 1, "{}", finished.output);
        assert!(finished.time < LIMIT, "{:?}", finished.time);
    }
}

#[test]
fn an_address_that_cannot_be_bound_stops_the_start() {
    let blocked = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    // Reserved for documentation, so no host has it.
    let foreign = SocketAddr::from(([192, 0, 2, 1], 8080));
    for address in [blocked.local_addr().unwrap(), foreign] {
        let path = write_config(&config(PLAINTEXT, UNUSED), address);
        let finished = finish(&mut command(&path));
        assert_eq!(finished.code, Some(1), "{}", finished.output);
        let expected = format!("cannot listen on {address}: ");
        assert!(
            finished.output.starts_with(&expected),
            "{}",
            finished.output
        );
        assert!(finished.time < LIMIT, "{:?}", finished.time);
    }
}

/// Text to append to or to replace in a valid file, the setting and the task.
const REFUSED_TABLES: [(&str, &str, &str); 16] = [
    ("[headers]\nreject = ['X-A']", "headers.reject", "IGW-013"),
    ("[headers]\nremove = ['X-A']", "headers.remove", "IGW-013"),
    ("[headers]\nallow = ['x_a']", "headers.allow", "IGW-013"),
    (
        "[limits]\nmax_header_bytes = 32769",
        "limits.max_header_bytes",
        "IGW-016",
    ),
    (
        "[limits]\nmax_header_count = 99",
        "limits.max_header_count",
        "IGW-016",
    ),
    (
        "[limits]\nmax_body_bytes = 1",
        "limits.max_body_bytes",
        "IGW-016",
    ),
    (
        "[timeouts]\nclient_read_ms = 30001",
        "timeouts.client_read_ms",
        "IGW-016",
    ),
    (
        "[timeouts]\nclient_write_ms = 100",
        "timeouts.client_write_ms",
        "IGW-016",
    ),
    (
        "[timeouts]\nclient_keepalive_s = 1",
        "timeouts.client_keepalive_s",
        "IGW-016",
    ),
    (
        "[timeouts]\nupstream_connect_ms = 100",
        "timeouts.upstream_connect_ms",
        "IGW-016",
    ),
    (
        "[timeouts]\nupstream_read_ms = 100",
        "timeouts.upstream_read_ms",
        "IGW-016",
    ),
    (
        "[timeouts]\nupstream_write_ms = 100",
        "timeouts.upstream_write_ms",
        "IGW-016",
    ),
    (
        "[timeouts]\nupstream_idle_ms = 100",
        "timeouts.upstream_idle_ms",
        "IGW-016",
    ),
    (
        "[timeouts]\nrequest_total_ms = 1000",
        "timeouts.request_total_ms",
        "IGW-016",
    ),
    (
        "[timeouts]\nupgrade_idle_ms = 30000",
        "timeouts.upgrade_idle_ms",
        "IGW-017",
    ),
    (
        "[timeouts]\nshutdown_s = 1",
        "timeouts.shutdown_s",
        "IGW-016",
    ),
];

const UPSTREAM_TLS: &str = "tls = { server_name = 'u.example' }\nprotocol = ";

/// The upstream is the second `plaintext = true` in the file.
fn with_upstream_tls(source: &str, protocol: &str) -> String {
    let (before, after) = source.rsplit_once(PLAINTEXT).unwrap();
    format!("{before}{UPSTREAM_TLS}'{protocol}'{after}")
}

#[test]
fn a_setting_that_is_not_enforced_stops_the_start() {
    let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    upstream.set_nonblocking(true).unwrap();
    let valid = config(PLAINTEXT, upstream.local_addr().unwrap());
    let mut cases: Vec<_> = REFUSED_TABLES
        .iter()
        .map(|(table, setting, task)| (format!("{valid}{table}\n"), *setting, *task))
        .collect();
    cases.extend([
        (
            with_upstream_tls(&valid, "http1"),
            "upstreams.tls",
            "IGW-014",
        ),
        (
            with_upstream_tls(&valid, "http2"),
            "upstreams.tls",
            "IGW-014",
        ),
        (
            format!("{valid}upgrade = true\n"),
            "routes.upgrade",
            "IGW-017",
        ),
    ]);
    for (source, setting, task) in cases {
        let output = failed_start(&source).output;
        assert_eq!(output.lines().count(), 1, "{output}");
        assert!(output.contains(setting), "{setting}: {output}");
        assert!(output.contains(task), "{setting}: {output}");
    }
    let contact = upstream.accept().unwrap_err();
    assert_eq!(contact.kind(), ErrorKind::WouldBlock);
}

#[test]
fn all_refused_settings_are_reported_at_once() {
    let source = with_upstream_tls(&config(PLAINTEXT, UNUSED), "http1")
        + "upgrade = true\n[headers]\nremove = ['X-A']\n[limits]\nmax_body_bytes = 1\n\
           [timeouts]\nshutdown_s = 1\nclient_read_ms = 100\n";
    let output = failed_start(&source).output;
    assert_eq!(output.lines().count(), 6, "{output}");
    for setting in [
        "headers.remove",
        "upstreams.tls",
        "routes.upgrade",
        "limits.max_body_bytes",
        "timeouts.shutdown_s",
        "timeouts.client_read_ms",
    ] {
        assert!(output.contains(setting), "{setting}: {output}");
    }
}

#[test]
fn written_defaults_start_with_the_warning() {
    let source = config(PLAINTEXT, UNUSED)
        + "[limits]
max_header_bytes = 32768
max_header_count = 100
max_body_bytes = 10485760
[timeouts]
client_read_ms = 30000
client_write_ms = 30000
client_keepalive_s = 60
upstream_connect_ms = 5000
upstream_read_ms = 60000
upstream_write_ms = 60000
upstream_idle_ms = 60000
request_total_ms = 300000
upgrade_idle_ms = 3600000
shutdown_s = 30
";
    let gateway = Gateway::start(&source);
    let expected = format!("{WARNING}listening on {}\n", gateway.address);
    assert_eq!(gateway.start_output, expected);
}

#[test]
fn a_signal_ends_the_process_with_a_request_in_flight() {
    for signal in ["TERM", "INT"] {
        let upstream = Upstream::start();
        let mut gateway = Gateway::plaintext(upstream.address);
        let mut client = Client::plaintext(gateway.address);
        client.send(&get(b"/hold"));
        upstream.wait_for_requests(1);
        let begin = Instant::now();
        gateway.signal(signal);
        assert_eq!(gateway.wait().code(), Some(0), "{signal}");
        assert!(begin.elapsed() < LIMIT, "{signal}: {:?}", begin.elapsed());
        assert_eq!(client.rest(), b"");
    }
}

#[test]
fn a_signal_ends_an_idle_process() {
    for signal in ["TERM", "INT"] {
        let mut gateway = Gateway::tls(UNUSED);
        let begin = Instant::now();
        gateway.signal(signal);
        assert_eq!(gateway.wait().code(), Some(0), "{signal}");
        assert!(begin.elapsed() < LIMIT, "{signal}: {:?}", begin.elapsed());
    }
}

/// Every write to such a stderr fails.
#[test]
fn a_stderr_that_cannot_be_written_does_not_change_the_exit_code() {
    let full = fs::File::options().write(true).open("/dev/full").unwrap();
    let mut child = Command::new(BINARY)
        .stderr(Stdio::from(full))
        .spawn()
        .unwrap();
    assert_eq!(crate::gateway::wait(&mut child).code(), Some(2));
}

/// The tests run every gateway with `RUST_LOG=trace`.
#[test]
fn requests_leave_nothing_in_the_output() {
    let upstream = Upstream::start();
    let gateway = Gateway::plaintext(upstream.address);
    let host = "Host: api.example.com\r\n";
    let secret = format!("{host}Authorization: Bearer secret\r\n");
    let malformed = format!("{secret}bad header\r\n");
    for (target, headers, status) in [
        ("/a?token=secret", &secret, 200),
        ("/a//b?token=secret", &secret, 400),
        ("/a?token=secret", &malformed, 400),
        ("/close?token=secret", &secret, 502),
        ("/broken?token=secret", &secret, 502),
    ] {
        let response = exchange(
            gateway.address,
            &request(b"GET", target.as_bytes(), headers),
        );
        assert_eq!(response.status, status, "{target}");
    }
    let start = format!("{WARNING}listening on {}\n", gateway.address);
    assert_eq!(gateway.start_output, start);
    assert_eq!(gateway.stop(), (String::new(), String::new()));
}
