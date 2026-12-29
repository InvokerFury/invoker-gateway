//! Many clients at once: every answer belongs to its own request.
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use crate::connections::echo;
use crate::support::gateway::{get, post};
use crate::support::wire::text;
use crate::support::{End, Gateway, Upstream, Wire, h2};

#[test]
fn answers_never_reach_another_client() {
    let upstream = Upstream::http(|request, wire| {
        if request.target().ends_with("cut") {
            wire.send("HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\nsecret of another client");
            return false;
        }
        echo(request, wire)
    });
    let plain = Gateway::all(upstream.addr);
    let secure = Gateway::tls(upstream.addr);
    let done = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for client in 0..32 {
            let (plain, secure, done) = (&plain, &secure, &done);
            scope.spawn(move || {
                let connect = || match client % 2 {
                    0 => Wire::plain(plain.addr),
                    _ => Wire::tls(secure.addr, b""),
                };
                let mut wire = connect();
                for i in 0..120 {
                    let path = format!("/{client}/{i}");
                    let body = format!("{client}-{i};").repeat(i * 5);
                    match i % 10 {
                        // Leaves while its answer is on the way.
                        3 => {
                            wire.send(get(&path));
                            wire = connect();
                        }
                        // Leaves in the middle of its body.
                        5 => {
                            wire.send(format!("POST {path} HTTP/1.1\r\nHost: api.test\r\nContent-Length: 99\r\n\r\nleft"));
                            wire = connect();
                        }
                        7 => {
                            let cut = wire.ask(get(&format!("{path}cut")));
                            assert_eq!(cut.end, End::Cut);
                            wire = connect();
                        }
                        _ => {
                            let answer = wire.ask(post(&path, &body));
                            assert_eq!(answer.status, 200, "{path}");
                            let expected = format!("POST {path} HTTP/1.1|{body}");
                            assert!(answer.body == expected.as_bytes(), "{path}: {}", text(&answer.body));
                            done.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                }
            });
        }
    });
    assert_eq!(done.load(Ordering::SeqCst), 32 * 120 * 7 / 10);
}

/// Clients that come and go leave no socket behind.
#[test]
fn no_descriptor_is_left_after_many_clients() {
    let upstream = Upstream::http(echo);
    let gateway = Gateway::tls(upstream.addr);
    let before = gateway.open_files();
    std::thread::scope(|scope| {
        for client in 0..8 {
            let gateway = &gateway;
            scope.spawn(move || {
                for i in 0..40 {
                    match (client + i) % 4 {
                        0 => drop(Wire::tls(gateway.addr, b"")),
                        1 => drop(gateway.connect().try_send("nonsense")),
                        2 => {
                            let mut wire = h2::Client::connect(gateway.addr);
                            wire.open(&h2::request("GET", "/"), true);
                        }
                        _ => {
                            let mut wire = Wire::tls(gateway.addr, b"");
                            assert_eq!(wire.ask(get("/")).status, 200);
                        }
                    }
                }
            });
        }
    });
    // Idle upstream connections may stay in the pool, so close their count out.
    let start = Instant::now();
    loop {
        let now = gateway.open_files();
        let pooled = upstream.connections();
        if now <= before + pooled.min(16) {
            return;
        }
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "{before} before, {now} after"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}
