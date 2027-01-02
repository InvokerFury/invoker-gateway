//! Answers during an upload, bytes after a request, and clients that close (ADR-0006).
use std::net::{Shutdown, SocketAddr};
use std::sync::Mutex;
use std::sync::mpsc::channel;
use std::time::{Duration, Instant};

use crate::support::gateway::{free_address, get, post, route};
use crate::support::wire::Fill;
use crate::support::{End, Gateway, Upstream, Wire, h2};

const LARGE: usize = 24 * 1024 * 1024;

fn connect(addr: SocketAddr, tls: bool) -> Wire {
    if tls {
        Wire::tls(addr, b"")
    } else {
        Wire::plain(addr)
    }
}

fn gateway(upstream: SocketAddr, tls: bool) -> Gateway {
    let routes = route("one", "api.test", "prefix", "/one", "");
    if tls {
        Gateway::tls_routes(upstream, &routes)
    } else {
        Gateway::routes(upstream, &routes)
    }
}

/// Closes after the head of the first request on each connection.
fn closing_upstream() -> Upstream {
    Upstream::raw(|mut wire, number, upstream| {
        if let Some(request) = Upstream::read_head(&mut wire, number) {
            upstream.record(request);
        }
    })
}

#[test]
fn a_large_upload_ends_without_a_send_error_and_with_the_answer() {
    let body = vec![b'x'; LARGE];
    let mut chunked = format!("{LARGE:x}\r\n").into_bytes();
    chunked.extend(&body);
    chunked.extend(b"\r\n0\r\n\r\n");
    let length = format!("Content-Length: {LARGE}");
    for tls in [false, true] {
        let upstream = closing_upstream();
        let working = gateway(upstream.addr, tls);
        let refused = gateway(free_address(), tls);
        for (gateway, method, path, status) in [
            (&working, "PUT", "/none", 404),
            (&working, "PUT", "//", 400),
            (&working, "PROPFIND", "/one", 405),
            (&working, "PUT", "/one", 502),
            (&refused, "PUT", "/one", 502),
        ] {
            for (framing, body) in [
                (length.as_str(), &body),
                ("Transfer-Encoding: chunked", &chunked),
            ] {
                for _ in 0..3 {
                    let mut client = connect(gateway.addr, tls);
                    client.send(format!(
                        "{method} {path} HTTP/1.1\r\nHost: api.test\r\n{framing}\r\n\r\n"
                    ));
                    client.send(body);
                    client.response(method).assert_own_answer(status);
                    client.assert_closes();
                }
            }
        }
    }
}

#[test]
fn a_client_that_never_stops_is_closed_after_the_answer() {
    let upstream = closing_upstream();
    for tls in [false, true] {
        let gateway = gateway(upstream.addr, tls);
        for (path, status) in [("/none", 404), ("/one", 502)] {
            for pause in [0, 50] {
                let mut client = connect(gateway.addr, tls);
                client.send(format!(
                    "PUT {path} HTTP/1.1\r\nHost: api.test\r\nContent-Length: 99999999999\r\n\r\nx"
                ));
                client.response("PUT").assert_own_answer(status);
                let start = Instant::now();
                while client.try_send([b'x'; 1000]).is_ok() {
                    std::thread::sleep(Duration::from_millis(pause));
                    assert!(
                        start.elapsed() < Duration::from_secs(3),
                        "{path}, TLS {tls}"
                    );
                }
                // A client that only finishes its upload has this time.
                assert!(
                    start.elapsed() > Duration::from_millis(1500),
                    "{:?}",
                    start.elapsed()
                );
            }
        }
    }
}

#[test]
fn http2_uploads_get_the_answer_and_the_connection_goes_on() {
    let gateway = gateway(closing_upstream().addr, true);
    for (path, status) in [("/none", 404), ("/one", 502)] {
        let mut client = h2::Client::connect(gateway.addr);
        let stream = client.open(&h2::request("PUT", path), false);
        // Within the first window, so it can always be sent.
        client.data(stream, &[b'x'; 60_000], false);
        let answer = client.finish(stream);
        assert_eq!(
            (answer.status(), answer.data.len()),
            (Some(status), 0),
            "{answer:?}"
        );
        let next = client.open(&h2::request("GET", "/none"), true);
        let next = client.finish(next);
        assert_eq!(next.end(), End::Complete);
    }
}

#[test]
fn bytes_after_a_request_do_not_disturb_it_and_are_never_served() {
    let (arrived, wait) = channel();
    let arrived = Mutex::new(arrived);
    let (go, released) = channel::<()>();
    let released = Mutex::new(released);
    let upstream = Upstream::http(move |_, wire| {
        arrived.lock().unwrap().send(()).unwrap();
        let _ = released
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(10));
        wire.try_send("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .is_ok()
    });
    let mut count = 0;
    for tls in [false, true] {
        let gateway = gateway(upstream.addr, tls);
        for request in [get("/one"), post("/one", "body"), post("/one", "")] {
            for extra in [
                "\r\n".to_owned(),
                "\n".to_owned(),
                get("/one/hidden"),
                format!("\r\n{}", post("/one/hidden", "x")),
                "GET /one/hid".to_owned(),
                "y".repeat(200_000),
            ] {
                // In the same write as the request, or while the upstream works.
                for together in [true, false] {
                    let mut client = connect(gateway.addr, tls);
                    if together {
                        client.send(format!("{request}{extra}"));
                    } else {
                        client.send(&request);
                    }
                    wait.recv_timeout(Duration::from_secs(10)).unwrap();
                    if !together {
                        client.send(&extra);
                    }
                    std::thread::sleep(Duration::from_millis(20));
                    go.send(()).unwrap();
                    let answer = client.response("POST");
                    let what = &extra[..extra.len().min(20)];
                    assert_eq!(
                        (answer.status, &answer.body[..]),
                        (200, &b"ok"[..]),
                        "{what:?}"
                    );
                    assert_eq!(answer.end, End::Complete);
                    client.assert_closes();
                    count += 1;
                    let seen = upstream.requests();
                    assert_eq!(seen.len(), count, "{what:?}: {seen:?}");
                    assert_eq!(seen[count - 1].target(), "/one", "{what:?}");
                }
            }
        }
    }
}

/// The client has given up, so the work upstream is cancelled.
#[test]
fn a_client_that_closes_its_sending_side_gets_no_answer() {
    let (closed, wait) = channel();
    let closed = Mutex::new(closed);
    let upstream = Upstream::raw(move |mut wire, number, upstream| {
        if let Some(request) = Upstream::read_head(&mut wire, number) {
            upstream.record(request);
            wire.buf.clear();
            while wire.fill_for(Duration::from_secs(10)) == Fill::Data {}
            closed.lock().unwrap().send(Instant::now()).unwrap();
        }
    });
    let mut count = 0;
    for tls in [false, true] {
        let gateway = gateway(upstream.addr, tls);
        for request in [
            get("/one"),
            post("/one", "body"),
            "POST /one HTTP/1.1\r\nHost: api.test\r\nContent-Length: 9\r\n\r\nhalf".to_owned(),
            "GET /one HTTP/1.0\r\nHost: api.test\r\n\r\n".to_owned(),
        ] {
            let mut client = connect(gateway.addr, tls);
            client.send(&request);
            count += 1;
            upstream.wait_for(count);
            let start = Instant::now();
            client.tcp.shutdown(Shutdown::Write).unwrap();
            let end = wait
                .recv_timeout(Duration::from_secs(5))
                .expect("upstream stays open");
            assert!(end - start < Duration::from_secs(2), "{:?}", end - start);
            client.assert_closes();
        }
    }
}

/// A client that says nothing more and keeps its socket open must not hold the connection.
#[test]
fn a_silent_client_does_not_hold_the_connection() {
    let upstream = Upstream::http(|_, wire| {
        wire.send("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        false
    });
    for tls in [false, true] {
        let working = gateway(upstream.addr, tls);
        let refused = gateway(free_address(), tls);
        for (gateway, method, path, status) in [
            (&working, "POST", "//", 400),
            (&working, "POST", "/none", 404),
            (&working, "PROPFIND", "/one", 405),
            (&refused, "POST", "/one", 502),
        ] {
            let before = gateway.open_files();
            let mut silent = Vec::new();
            for framing in ["Content-Length: 6", "Transfer-Encoding: chunked"] {
                let body = if framing.starts_with('C') {
                    "abcdef"
                } else {
                    "6\r\nabcdef\r\n0\r\n\r\n"
                };
                // Nothing, a part, all of it after the answer, and all of it before.
                for (first, later) in [("", ""), (&body[..4], ""), ("", body), (body, "")] {
                    let mut client = connect(gateway.addr, tls);
                    client.send(format!(
                        "{method} {path} HTTP/1.1\r\nHost: api.test\r\n{framing}\r\n\r\n{first}"
                    ));
                    client.response(method).assert_own_answer(status);
                    client.send(later);
                    silent.push(client);
                }
            }
            assert_gone(gateway, before, &format!("{status}, TLS {tls}"));
            drop(silent);
        }
        // Answers after which nothing has to be discarded.
        let before = working.open_files();
        let silent: Vec<Wire> = [
            get("/none"),
            "GET /one HTTP/1.1\r\nHost: api.test\r\nConnection: close\r\n\r\n".to_owned(),
            "GET /one HTTP/1.0\r\nHost: api.test\r\n\r\n".to_owned(),
            "POST /one HTTP/1.1\r\nHost: api.test\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
                .to_owned(),
        ]
        .iter()
        .map(|request| {
            let mut client = connect(working.addr, tls);
            client.ask(request);
            client
        })
        .collect();
        assert_gone(&working, before, &format!("no discard, TLS {tls}"));
        drop(silent);
    }
}

#[track_caller]
fn assert_gone(gateway: &Gateway, before: usize, what: &str) {
    let start = Instant::now();
    while gateway.open_files() > before {
        let now = gateway.open_files();
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "{what}: {before} before, {now} now"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Over TLS a client can tell a complete end from a cut one by the closing message.
#[test]
fn tls_connections_end_cleanly_after_complete_answers() {
    let upstream = Upstream::http(|request, wire| {
        let length = if request.target() == "/one/large" {
            LARGE
        } else {
            2
        };
        wire.send(format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {length}\r\n\r\n"
        ));
        wire.try_send(vec![b'x'; length]).is_ok()
    });
    let gateway = gateway(upstream.addr, true);
    let chunked = "Transfer-Encoding: chunked\r\n\r\n2\r\nab\r\n0\r\n\r\n";
    for (request, status, length) in [
        (get("/none"), 404, 0),
        (post("/none", "body"), 404, 0),
        (post("/none", &"x".repeat(100_000)), 404, 0),
        (
            "POST /none HTTP/1.1\r\nHost: api.test\r\nContent-Length: 9\r\n\r\nx".to_owned(),
            404,
            0,
        ),
        (
            format!("POST /none HTTP/1.1\r\nHost: api.test\r\n{chunked}"),
            404,
            0,
        ),
        (
            format!("POST /one HTTP/1.1\r\nHost: api.test\r\n{chunked}"),
            200,
            2,
        ),
        (
            "GET /one HTTP/1.1\r\nHost: api.test\r\nConnection: close\r\n\r\n".to_owned(),
            200,
            2,
        ),
        (
            "GET /one/large HTTP/1.1\r\nHost: api.test\r\nConnection: close\r\n\r\n".to_owned(),
            200,
            LARGE,
        ),
        (
            "GET /one/large HTTP/1.0\r\nHost: api.test\r\n\r\n".to_owned(),
            200,
            LARGE,
        ),
    ] {
        for _ in 0..5 {
            let mut client = connect(gateway.addr, true);
            let what = request[..request.len().min(70)].to_owned();
            let answer = client.ask(&request);
            assert_eq!(
                (answer.status, answer.body.len()),
                (status, length),
                "{what}"
            );
            assert_eq!(answer.end, End::Complete, "{what}");
            client.assert_closes();
            // Without the closing message OpenSSL reports an error here.
            assert_eq!(client.ending, "end of stream", "{what}");
        }
    }
}
