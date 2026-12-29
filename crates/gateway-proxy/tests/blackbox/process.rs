//! Signals, restart, output, and running out of file descriptors.
use std::io::Write as _;
use std::process::Command;
use std::time::{Duration, Instant};

use crate::support::gateway::{
    ALL, BINARY, Process, free_address, get, post, run_to_end, write_config,
};
use crate::support::{Gateway, Request, Upstream, Wire, config, h2};

const TWO_SECONDS: Duration = Duration::from_secs(2);

/// Ends the gateway with a signal and checks code and time.
#[track_caller]
fn stop(gateway: &mut Gateway, signal: &str) {
    let start = Instant::now();
    gateway.process.signal(signal);
    let exit = gateway.process.wait(Duration::from_secs(10));
    assert_eq!(exit.code, Some(0), "{signal}: {}", exit.output);
    assert!(
        start.elapsed() < TWO_SECONDS,
        "{signal}: {:?}",
        start.elapsed()
    );
}

#[test]
fn signals_end_the_process_at_bad_moments() {
    for signal in ["TERM", "INT"] {
        for tls in [false, true] {
            let upstream = Upstream::raw(|mut wire, number, upstream| {
                let Some(request) = Upstream::read_head(&mut wire, number) else {
                    return;
                };
                let slow = request.target() == "/slow";
                upstream.record(request);
                if slow {
                    std::thread::sleep(Duration::from_secs(20));
                }
                wire.send("HTTP/1.1 200 OK\r\nContent-Length: 1000000000\r\n\r\n");
                while wire.try_send([b'x'; 65536]).is_ok() {}
            });
            let mut gateway = if tls {
                Gateway::tls(upstream.addr)
            } else {
                Gateway::all(upstream.addr)
            };
            let connect = || {
                if tls {
                    Wire::tls(gateway.addr, b"")
                } else {
                    Wire::plain(gateway.addr)
                }
            };
            // Waiting for the upstream, in the middle of an upload, and in a download nobody reads.
            let mut waiting = connect();
            waiting.send(get("/slow"));
            let mut uploading = connect();
            uploading.send("POST /slow HTTP/1.1\r\nHost: api.test\r\nContent-Length: 9\r\n\r\nabc");
            let mut downloading = connect();
            downloading.send(get("/big"));
            // Half a head, no byte at all, and half a TLS handshake.
            let mut half = connect();
            half.send("GET / HTTP/1.1\r\nHo");
            let idle = std::net::TcpStream::connect(gateway.addr).unwrap();
            let mut hello = std::net::TcpStream::connect(gateway.addr).unwrap();
            hello.write_all(b"\x16\x03\x01\x02\x00\x01").unwrap();
            upstream.wait_for(3);
            std::thread::sleep(Duration::from_millis(50));
            stop(&mut gateway, signal);
            drop((waiting, idle, hello));
        }
    }
}

#[test]
fn a_signal_ends_open_http2_streams() {
    let upstream = Upstream::raw(|mut wire, number, upstream| {
        if let Some(request) = Upstream::read_head(&mut wire, number) {
            upstream.record(request);
            std::thread::sleep(Duration::from_secs(20));
        }
    });
    let mut gateway = Gateway::tls(upstream.addr);
    let mut client = h2::Client::connect(gateway.addr);
    for _ in 0..10 {
        client.open(&h2::request("GET", "/"), true);
    }
    upstream.wait_for(10);
    stop(&mut gateway, "TERM");
}

#[test]
fn repeated_and_mixed_signals_still_exit_with_0() {
    let upstream = Upstream::ok();
    for _ in 0..20 {
        let mut gateway = Gateway::all(upstream.addr);
        gateway.process.signal("TERM");
        let pid = gateway.process.child.id().to_string();
        let _ = Command::new("kill").args(["-s", "INT", &pid]).output();
        let _ = Command::new("kill").args(["-s", "TERM", &pid]).output();
        assert_eq!(gateway.process.wait(TWO_SECONDS).code, Some(0));
    }
}

/// "listening on" is printed after the handlers are installed, so a signal at once is clean.
#[test]
fn a_signal_right_after_the_start_message_exits_with_0() {
    let upstream = Upstream::ok();
    for round in 0..30 {
        let mut gateway = Gateway::all(upstream.addr);
        stop(&mut gateway, if round % 2 == 0 { "TERM" } else { "INT" });
    }
}

#[test]
fn a_restart_on_the_same_port_works_with_old_connections() {
    let upstream = Upstream::ok();
    let addr = free_address();
    let text = config(addr, upstream.addr, ALL);
    let mut open = Vec::new();
    for _ in 0..5 {
        let mut gateway = Gateway::start(addr, &text, &[]);
        for _ in 0..5 {
            let mut client = gateway.connect();
            assert_eq!(client.ask(get("/")).status, 200);
            open.push(client);
        }
        stop(&mut gateway, "TERM");
    }
}

#[test]
fn a_second_gateway_on_the_port_fails_and_leaves_the_first_alone() {
    let upstream = Upstream::ok();
    let addr = free_address();
    let text = config(addr, upstream.addr, ALL);
    let gateway = Gateway::start(addr, &text, &[]);
    let exit = run_to_end(&["--config", write_config(&text).to_str().unwrap()]);
    assert_eq!(exit.code, Some(1));
    assert!(exit.took < TWO_SECONDS);
    for _ in 0..20 {
        assert_eq!(gateway.ask(get("/")).status, 200);
    }
}

#[test]
fn traffic_adds_nothing_to_the_output() {
    let upstream = Upstream::http(|request: &Request, wire| match request.target() {
        t if t.starts_with("/broken") => wire.try_send("secret-upstream nonsense\r\n\r\n").is_err(),
        t if t.starts_with("/cut") => {
            wire.send("HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\nsecret-body");
            false
        }
        _ => wire
            .try_send("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .is_ok(),
    });
    for level in ["trace", "pingora=trace,h2=trace", "debug"] {
        for tls in [false, true] {
            let addr = free_address();
            let mut text = config(addr, upstream.addr, ALL);
            if tls {
                let files = crate::support::certificates::shared();
                let table = format!(
                    "tls = {{ certificate = \"{}\", private_key = {{ file = \"{}\" }} }}\n",
                    files.chain.display(),
                    files.key.display()
                );
                text = text.replacen("plaintext = true\n", &table, 1);
            }
            let env = [("RUST_LOG", level), ("RUST_BACKTRACE", "1")];
            let mut gateway = Gateway::start(addr, &text, &env);
            let before = gateway.process.output();
            let connect = || {
                if tls {
                    Wire::tls(addr, b"")
                } else {
                    Wire::plain(addr)
                }
            };
            for target in ["/a", "/broken", "/cut", "/a%2fb", "http://api.test/"] {
                connect().ask(format!(
                    "GET {target}?token=secret-query HTTP/1.1\r\nHost: api.test\r\n\
                     Authorization: Bearer secret-token\r\n\r\n"
                ));
            }
            let mut bad = connect();
            bad.send(
                "GET /?secret-query HTTP/1.1\r\nAuthorization: secret-token\r\nBad\x01 : x\r\n\r\n",
            );
            let _ = bad.try_response("GET");
            let mut early = connect();
            early.send("POST /a HTTP/1.1\r\nHost: api.test\r\nContent-Length: 9\r\n\r\nsecret");
            drop(early);
            if tls {
                let mut client = h2::Client::connect(addr);
                let mut fields = h2::request("GET", "/broken?secret-query");
                fields.push(("authorization", "secret-token"));
                assert_eq!(client.ask(&fields).status(), Some(502));
                let _ = Wire::plain(addr).try_send("GET /secret HTTP/1.1\r\n\r\n");
            }
            std::thread::sleep(Duration::from_millis(100));
            stop(&mut gateway, "TERM");
            assert_eq!(gateway.process.output(), before, "{level}, TLS {tls}");
        }
    }
}

#[test]
fn the_gateway_survives_running_out_of_descriptors() {
    let upstream = Upstream::ok();
    let addr = free_address();
    let file = write_config(&config(addr, upstream.addr, ALL));
    let mut command = Command::new("prlimit");
    command
        .args(["--nofile=40:40", BINARY, "--config"])
        .arg(file);
    let mut gateway = Gateway::ready(addr, Process::spawn(command));
    let crowd: Vec<Wire> = (0..80).map(|_| gateway.connect()).collect();
    std::thread::sleep(Duration::from_millis(300));
    drop(crowd);
    let start = Instant::now();
    while !matches!(gateway.connect().try_ask(get("/")), Some(200)) {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "does not recover"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(gateway.ask(post("/", "x")).status, 200);
    stop(&mut gateway, "TERM");
}
