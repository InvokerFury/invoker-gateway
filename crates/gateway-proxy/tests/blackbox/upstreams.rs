//! Upstreams that fail, lie, or say more than they should.
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use crate::support::gateway::{free_address, get, post};
use crate::support::wire::{Fill, text};
use crate::support::{End, Gateway, Upstream, Wire, h2};

/// Closes with RST instead of FIN: unread data is left in the socket.
fn reset(wire: &Wire) {
    let _ = wire.tcp.shutdown(std::net::Shutdown::Both);
}

#[test]
fn a_refused_connection_gives_502() {
    let gateway = Gateway::all(free_address());
    let mut client = gateway.connect();
    client.ask(get("/")).assert_own_answer(502);
    client.assert_closes();
    let mut client = gateway.connect();
    client.ask(post("/", "body")).assert_own_answer(502);
    client.assert_closes();
    let secure = Gateway::tls(free_address());
    let mut client = h2::Client::connect(secure.addr);
    assert_eq!(client.ask(&h2::request("GET", "/")).status(), Some(502));
}

#[test]
fn no_valid_response_head_gives_502() {
    let answers: [&[u8]; 14] = [
        b"",
        b"HTTP/1.1 200",
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n",
        b"hello\r\n\r\n",
        b"\x16\x03\x01\x00\x05hello\r\n\r\n",
        b"HTTP/1.1 abc OK\r\n\r\n",
        b"HTTP/1.1 99 Low\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nBad header\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nBad\x01: x\r\n\r\n",
        b"HTTP/2 200 OK\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: x\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nabc",
        b"HTTP/1.1 100 Continue\r\n\r\n",
    ];
    let mut wrong = Vec::new();
    for answer in answers {
        let upstream = Upstream::http(move |_, wire| {
            wire.send(answer);
            false
        });
        let gateway = Gateway::all(upstream.addr);
        for request in [get("/"), post("/", "body")] {
            let mut client = gateway.connect();
            client.send(request);
            let mut got = client.response("GET");
            while got.status == 100 {
                got = client.response("GET");
            }
            if got.status == 502 {
                got.assert_own_answer(502);
                client.assert_closes();
            } else {
                wrong.push((text(answer), got));
            }
        }
        assert_eq!(upstream.requests().len(), 2, "{:?}", text(answer));
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn a_cut_body_is_never_complete() {
    let upstream = Upstream::http(|request, wire| {
        wire.send(match request.target() {
            "/length" => "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhello",
            "/no-body" => "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n",
            "/chunk" => "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\na\r\nhello",
            "/chunks" => "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n",
            "/last" => "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n",
            _ => "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\nxyz\r\n",
        });
        false
    });
    let plain = Gateway::all(upstream.addr);
    let secure = Gateway::tls(upstream.addr);
    for target in [
        "/length", "/no-body", "/chunk", "/chunks", "/last", "/broken",
    ] {
        for tls in [false, true] {
            let mut client = if tls {
                Wire::tls(secure.addr, b"")
            } else {
                Wire::plain(plain.addr)
            };
            let answer = client.ask(get(target));
            assert_eq!(answer.end, End::Cut, "{target}, TLS {tls}: {answer:?}");
        }
        // HTTP/1.0 has no chunks, so only a length can show the cut.
        let old = plain.ask(format!("GET {target} HTTP/1.0\r\nHost: api.test\r\n\r\n"));
        if target == "/length" {
            assert_eq!(old.end, End::Cut, "{old:?}");
        }
        let mut client = h2::Client::connect(secure.addr);
        let answer = client.ask(&h2::request("GET", target));
        assert!(
            answer.reset.is_some() && !answer.ended,
            "{target}: {answer:?}"
        );
        assert_eq!(client.ask(&h2::request("GET", target)).status(), Some(200));
    }
}

/// Bytes after a response belong to nobody, so the next client must not see them.
#[test]
fn extra_bytes_do_not_reach_the_next_client() {
    const POISON: &str = "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nPOISON";
    static DELAY: AtomicUsize = AtomicUsize::new(0);
    let upstream = Upstream::http(|request, wire| {
        let clean = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nclean";
        let first = match request.target() {
            "/clean" => return wire.try_send(clean).is_ok(),
            "/204" => "HTTP/1.1 204 No Content\r\n\r\n",
            "/304" => "HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\n\r\n",
            "/chunked" => "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            "/empty" => "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
            _ => "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nclean",
        };
        // Together with the response, or a moment later on the idle connection.
        match DELAY.load(Ordering::SeqCst) {
            0 => wire.try_send(format!("{first}{POISON}")).is_ok(),
            delay => {
                wire.send(first);
                std::thread::sleep(Duration::from_millis(delay as u64));
                wire.try_send(POISON).is_ok()
            }
        }
    });
    let gateway = Gateway::all(upstream.addr);
    let secure = Gateway::tls(upstream.addr);
    for delay in [0, 20] {
        DELAY.store(delay, Ordering::SeqCst);
        for target in ["/204", "/304", "/chunked", "/empty", "/length"] {
            for method in ["GET", "HEAD"] {
                for http2 in [false, true] {
                    if http2 {
                        let mut client = h2::Client::connect(secure.addr);
                        let answer = client.ask(&h2::request(method, target));
                        assert!(!text(&answer.data).contains("POISON"), "{target}");
                    } else {
                        let request =
                            format!("{method} {target} HTTP/1.1\r\nHost: api.test\r\n\r\n");
                        let mut client = gateway.connect();
                        let answer = client.ask(request);
                        assert!(
                            !text(&answer.body).contains("POISON"),
                            "{target}: {answer:?}"
                        );
                        assert_ne!(client.fill_for(Duration::from_millis(30)), Fill::Data);
                    }
                    std::thread::sleep(Duration::from_millis(2 * delay as u64));
                    for _ in 0..3 {
                        let addr = if http2 { &secure } else { &gateway };
                        let next = if http2 {
                            Wire::tls(addr.addr, b"").ask(get("/clean"))
                        } else {
                            addr.ask(get("/clean"))
                        };
                        assert!(
                            next.status == 502 || text(&next.body) == "clean",
                            "after {method} {target}, delay {delay}: {next:?}"
                        );
                    }
                }
            }
        }
    }
}

/// A request goes out once, also when a reused connection breaks.
#[test]
fn a_broken_reused_connection_gives_502_and_no_second_attempt() {
    for how in ["close", "reset", "half"] {
        let upstream = Upstream::raw(move |mut wire, number, upstream| {
            let Some(_) = upstream.read(&mut wire, number) else {
                return;
            };
            wire.send("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            // The second request on this connection gets no answer.
            match how {
                "close" => drop(upstream.read(&mut wire, number)),
                "half" => {
                    upstream.read(&mut wire, number);
                    wire.send("HTTP/1.1 200 OK\r\n");
                }
                _ => {
                    if let Some(request) = Upstream::read_head(&mut wire, number) {
                        upstream.record(request);
                        reset(&wire);
                    }
                }
            }
        });
        for method in ["GET", "HEAD", "PUT", "POST", "DELETE", "OPTIONS"] {
            let gateway = Gateway::all(upstream.addr);
            let mut before = upstream.requests().len();
            assert_eq!(gateway.ask(get("/first")).status, 200);
            before += 1;
            // The answer can arrive before the gateway puts the connection back in its pool.
            std::thread::sleep(Duration::from_millis(100));
            let body = if matches!(method, "PUT" | "POST") {
                "body"
            } else {
                ""
            };
            let length = body.len();
            let answer = gateway.ask(format!(
                "{method} /second HTTP/1.1\r\nHost: api.test\r\nContent-Length: {length}\r\n\r\n{body}"
            ));
            std::thread::sleep(Duration::from_millis(50));
            let seen = upstream.requests();
            assert_eq!(answer.status, 502, "{how} {method} {before} {seen:#?}");
            assert_eq!(seen.len(), before + 1, "{how} {method}: {seen:?}");
            assert_eq!(
                seen[before].connection,
                seen[before - 1].connection,
                "not reused"
            );
            assert_eq!(gateway.ask(get("/first")).status, 200, "recovers");
        }
    }
}

/// A connection the upstream closed while idle, long before the next request.
#[test]
fn an_idle_connection_closed_earlier_is_not_used() {
    let upstream = Upstream::http(|_, wire| {
        wire.send("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        false
    });
    let gateway = Gateway::all(upstream.addr);
    let mut client = gateway.connect();
    for i in 0..20 {
        assert_eq!(client.ask(get("/")).status, 200, "{i}");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(upstream.requests().len(), 20);
}

#[test]
fn an_upstream_that_comes_back_is_used_again() {
    let addr = free_address();
    let gateway = Gateway::all(addr);
    assert_eq!(gateway.ask(get("/")).status, 502);
    let listener = std::net::TcpListener::bind(addr).unwrap();
    std::thread::spawn(move || {
        for tcp in listener.incoming() {
            let mut wire = Wire::from_tcp(tcp.unwrap());
            wire.head();
            wire.send("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        }
    });
    assert_eq!(gateway.ask(get("/")).status, 200);
}

/// The upstream answers and closes while the client still sends its body.
#[test]
fn an_early_answer_during_an_upload_does_not_break_the_gateway() {
    let upstream = Upstream::raw(|mut wire, number, upstream| {
        if let Some(request) = Upstream::read_head(&mut wire, number) {
            upstream.record(request);
            wire.send(
                "HTTP/1.1 413 Too Large\r\nContent-Length: 3\r\nConnection: close\r\n\r\nbig",
            );
            std::thread::sleep(Duration::from_millis(200));
        }
    });
    let gateway = Gateway::all(upstream.addr);
    for _ in 0..5 {
        let mut client = gateway.connect();
        client.send("POST / HTTP/1.1\r\nHost: api.test\r\nContent-Length: 100000\r\n\r\npart");
        let answer = client.response("POST");
        assert_eq!((answer.status, text(&answer.body)), (413, "big".to_owned()));
        let _ = client.try_send(get("/hidden"));
        let _ = client.fill_for(Duration::from_millis(300));
        assert!(client.buf.is_empty(), "{}", text(&client.buf));
    }
    assert!(upstream.requests().iter().all(|r| r.target() == "/"));
}

#[test]
fn informational_answers_and_trailers_do_not_confuse_the_client() {
    let upstream = Upstream::fixed(
        "HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 200 OK\r\n\
         Transfer-Encoding: chunked\r\n\r\n5;x=y\r\nhello\r\n0\r\nX-Sum: 1\r\n\r\n",
    );
    let gateway = Gateway::all(upstream.addr);
    let mut client = gateway.connect();
    for _ in 0..3 {
        client.send(get("/"));
        let mut answer = client.response("GET");
        while answer.status < 200 {
            answer = client.response("GET");
        }
        assert_eq!(
            (text(&answer.body).as_str(), answer.end),
            ("hello", End::Complete)
        );
    }
    let secure = Gateway::tls(upstream.addr);
    let mut client = h2::Client::connect(secure.addr);
    let answer = client.ask(&h2::request("GET", "/"));
    assert_eq!(
        (text(&answer.data).as_str(), answer.end()),
        ("hello", End::Complete)
    );
}
