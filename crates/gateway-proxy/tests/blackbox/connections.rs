//! What stays open, what closes, and what a client can send at odd times.
use std::time::Duration;

use crate::support::gateway::{ALL, get, post, route};
use crate::support::wire::{Fill, text};
use crate::support::{End, Gateway, Request, Upstream, Wire, h2};

/// Answers with method, target and body of the request.
pub fn echo(request: &Request, wire: &mut Wire) -> bool {
    let body = [request.line.as_bytes(), b"|", &request.body].concat();
    let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
    let head_only = request.method() == "HEAD";
    let bytes = if head_only {
        head.into_bytes()
    } else {
        [head.as_bytes(), &body].concat()
    };
    wire.try_send(bytes).is_ok()
}

#[test]
fn requests_in_single_bytes() {
    let upstream = Upstream::http(echo);
    let gateway = Gateway::all(upstream.addr);
    let mut client = gateway.connect();
    for request in [get("/a?b"), post("/p", "hello")] {
        for byte in request.as_bytes() {
            client.send([*byte]);
            std::thread::sleep(Duration::from_micros(300));
        }
        let answer = client.response("GET");
        assert_eq!(answer.status, 200);
    }
    let seen = upstream.requests();
    assert_eq!(seen[0].line, "GET /a?b HTTP/1.1");
    assert_eq!(
        (seen[1].line.as_str(), &seen[1].body[..]),
        ("POST /p HTTP/1.1", &b"hello"[..])
    );
}

#[test]
fn chunked_requests_in_pieces_arrive_whole() {
    let upstream = Upstream::http(echo);
    let gateway = Gateway::all(upstream.addr);
    let head = "POST /c HTTP/1.1\r\nHost: api.test\r\nTransfer-Encoding: chunked\r\n\r\n";
    for size in [1, 2, 3, 7, 1000] {
        let mut client = gateway.connect();
        client.send(head);
        for part in b"5\r\nhello\r\nA\r\n0123456789\r\n0\r\n\r\n".chunks(size) {
            client.send(part);
            std::thread::sleep(Duration::from_millis(1));
        }
        let answer = client.response("POST");
        assert_eq!(
            text(&answer.body),
            "POST /c HTTP/1.1|hello0123456789",
            "{size}"
        );
        assert_eq!(answer.all("connection"), ["close"]);
        client.assert_closes();
    }
}

#[test]
fn a_chunked_request_ends_the_connection_for_every_kind_of_answer() {
    let upstream = Upstream::http(|request, wire| {
        let answer = match request.target() {
            "/204" => "HTTP/1.1 204 No Content\r\n\r\n",
            "/304" => "HTTP/1.1 304 Not Modified\r\n\r\n",
            "/keep" => "HTTP/1.1 200 OK\r\nConnection: keep-alive\r\nContent-Length: 0\r\n\r\n",
            "/chunked" => {
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n"
            }
            _ => "HTTP/1.1 500 Oops\r\nContent-Length: 2\r\n\r\nno",
        };
        wire.try_send(answer).is_ok()
    });
    let gateway = Gateway::all(upstream.addr);
    for (count, target) in ["/204", "/304", "/keep", "/chunked", "/500"]
        .iter()
        .enumerate()
    {
        for name in ["Transfer-Encoding: chunked", "transfer-encoding:CHUNKED"] {
            let mut client = gateway.connect();
            // The second request is in the same write, so only the gateway decides what happens.
            client.send(format!(
                "POST {target} HTTP/1.1\r\nHost: api.test\r\n{name}\r\nConnection: keep-alive\r\n\r\n\
                 1\r\nx\r\n0\r\n\r\n{}",
                get("/hidden")
            ));
            let answer = client.response("POST");
            assert_eq!(answer.end, End::Complete);
            assert_eq!(answer.all("connection"), ["close"], "{target} {answer:?}");
            client.assert_closes();
        }
        let seen = upstream.wait_for(2 * count + 2);
        assert!(seen.iter().all(|r| r.target() != "/hidden"), "{seen:?}");
    }
}

#[test]
fn many_requests_on_one_connection_stay_in_step() {
    let upstream = Upstream::http(echo);
    for tls in [false, true] {
        let gateway = if tls {
            Gateway::tls(upstream.addr)
        } else {
            Gateway::all(upstream.addr)
        };
        let mut client = if tls {
            Wire::tls(gateway.addr, b"")
        } else {
            gateway.connect()
        };
        for i in 0..200 {
            let answer = match i % 4 {
                0 => client.ask(get(&format!("/{i}"))),
                1 => client.ask(post(&format!("/{i}"), &"x".repeat(i * 37))),
                2 => client.ask(format!("HEAD /{i} HTTP/1.1\r\nHost: api.test\r\n\r\n")),
                _ => client.ask(post(&format!("/{i}"), "")),
            };
            assert_eq!(answer.status, 200);
            assert_ne!(answer.all("connection"), ["close"], "{i}");
            if i % 4 != 2 {
                let method = if i % 4 == 0 { "GET" } else { "POST" };
                let line = format!("{method} /{i} HTTP/1.1|");
                assert!(
                    text(&answer.body).starts_with(&line),
                    "{i}: {}",
                    text(&answer.body)
                );
            }
        }
        assert!(client.buf.is_empty());
    }
}

/// Pipelining is off. The second request may stay unanswered, but it must not mix anything up.
#[test]
fn a_pipelined_request_gets_its_own_answer_or_none() {
    let upstream = Upstream::http(echo);
    let gateway = Gateway::all(upstream.addr);
    for first in [get("/one"), post("/one", "body")] {
        let mut client = gateway.connect();
        client.send(format!("{first}{}", get("/two")));
        let answer = client.response("GET");
        assert!(text(&answer.body).contains(" /one "), "{answer:?}");
        if let Some(second) = client.try_response("GET") {
            assert!(text(&second.body).contains(" /two "), "{second:?}");
        }
    }
}

#[test]
fn bytes_after_an_own_answer_are_never_a_request() {
    let routes = route("one", "api.test", "exact", "/one", "methods = [\"GET\"]");
    let upstream = Upstream::ok();
    let gateway = Gateway::routes(upstream.addr, &routes);
    let long = "x".repeat(100_000);
    let hidden = get("/one");
    let length = hidden.len();
    for (status, path, host) in [
        (404, "/none", "api.test"),
        (405, "/one", "api.test"),
        (400, "/a//b", "api.test"),
    ] {
        let head = format!("POST {path} HTTP/1.1\r\nHost: {host}\r\n");
        for (now, later) in [
            (format!("Content-Length: {length}\r\n\r\n"), hidden.clone()),
            (
                format!("Content-Length: {length}\r\n\r\n{hidden}"),
                hidden.clone(),
            ),
            (
                "Content-Length: 3\r\n\r\nab".to_owned(),
                format!("c{hidden}"),
            ),
            (
                "Transfer-Encoding: chunked\r\n\r\n".to_owned(),
                format!("0\r\n\r\n{hidden}"),
            ),
            (
                format!("Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n{hidden}"),
                hidden.clone(),
            ),
            (
                format!("Expect: 100-continue\r\nContent-Length: {length}\r\n\r\n"),
                hidden.clone(),
            ),
            (format!("Content-Length: 0\r\n\r\n{hidden}"), hidden.clone()),
            (
                format!("Content-Length: 100000\r\n\r\n{long}"),
                hidden.clone(),
            ),
        ] {
            let mut client = gateway.connect();
            client.send(format!("{head}{now}"));
            client.response("POST").assert_own_answer(status);
            let _ = client.try_send(&later);
            client.assert_closes();
        }
    }
    upstream.assert_untouched();
}

#[test]
fn http10_clients_get_answers_with_a_length() {
    let upstream = Upstream::http(|request, wire| {
        let answer = match request.target() {
            "/length" => "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
            _ => "HTTP/1.1 304 Not Modified\r\n\r\n",
        };
        wire.try_send(answer).is_ok()
    });
    let gateway = Gateway::all(upstream.addr);
    for (target, body) in [("/length", "hello"), ("/304", "")] {
        for extra in ["", "Connection: close\r\n"] {
            let mut client = gateway.connect();
            client.send(format!(
                "GET {target} HTTP/1.0\r\nHost: api.test\r\n{extra}\r\n"
            ));
            let answer = client.response("GET");
            assert_eq!(
                (text(&answer.body).as_str(), answer.end),
                (body, End::Complete)
            );
            client.assert_closes();
        }
    }
    let mut client = gateway.connect();
    for _ in 0..2 {
        let answer =
            client.ask("GET /length HTTP/1.0\r\nHost: api.test\r\nConnection: keep-alive\r\n\r\n");
        assert_eq!(text(&answer.body), "hello");
        if answer
            .header("connection")
            .is_none_or(|v| !v.eq_ignore_ascii_case("keep-alive"))
        {
            client.assert_closes();
            break;
        }
    }
}

#[test]
fn a_client_that_asks_to_close_gets_a_close() {
    let upstream = Upstream::ok();
    let gateway = Gateway::all(upstream.addr);
    let mut client = gateway.connect();
    let answer = client.ask("GET / HTTP/1.1\r\nHost: api.test\r\nConnection: close\r\n\r\n");
    assert_eq!(
        (answer.status, answer.all("connection")),
        (200, vec!["close"])
    );
    client.assert_closes();
}

#[test]
fn the_http2_preface_without_tls_gives_400() {
    let upstream = Upstream::ok();
    let gateway = Gateway::all(upstream.addr);
    let preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    let settings = h2::frame(4, 0, 0, &[]);
    for bytes in [preface.to_vec(), [&preface[..], &settings].concat()] {
        for size in [bytes.len(), 5] {
            let mut client = gateway.connect();
            for part in bytes.chunks(size) {
                let _ = client.try_send(part);
                std::thread::sleep(Duration::from_millis(1));
            }
            assert_eq!(client.response("PRI").status, 400);
            client.assert_closes();
        }
    }
    upstream.assert_untouched();
}

#[test]
fn no_form_of_upgrade_reaches_the_upstream() {
    let upstream = Upstream::ok();
    let gateway = Gateway::all(upstream.addr);
    let forms = [
        "Connection: Upgrade, HTTP2-Settings\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n",
        "Connection: upgrade\r\nUpgrade: websocket\r\n",
        "Connection: Upgrade\r\nUPGRADE: WebSocket\r\nUpgrade: h2c\r\n",
        "Upgrade: websocket\r\n",
        "Upgrade: h2c\r\nHTTP2-Settings: AAMAAABk\r\n",
        "Connection: keep-alive\r\nUpgrade: websocket\r\n",
        "Connection: close, Upgrade\r\nUpgrade: TLS/1.0, foo/2\r\n",
        "Connection: Upgrade\r\nUpgrade:\r\n",
        "Connection: Upgrade\r\n",
    ];
    let mut count = 0;
    for form in forms {
        for (request, version) in [("GET", "1.1"), ("GET", "1.0"), ("POST", "1.1")] {
            let body = if request == "POST" {
                "Content-Length: 1\r\n\r\nx"
            } else {
                "\r\n"
            };
            let head = format!("{request} / HTTP/{version}\r\nHost: api.test\r\n{form}{body}");
            assert_eq!(gateway.ask(head).status, 200, "{form:?} {version}");
            count += 1;
            let seen = upstream.wait_for(count).pop().unwrap();
            assert!(
                seen.all("upgrade").is_empty(),
                "{form:?} {version}: {seen:?}"
            );
            assert!(
                seen.all("http2-settings").is_empty(),
                "{form:?} {version}: {seen:?}"
            );
        }
    }
}

#[test]
fn a_101_always_gives_502() {
    let upstream = Upstream::http(|_, wire| {
        wire.send("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nTUNNEL");
        wire.fill_for(Duration::from_millis(300)) != Fill::Closed
    });
    let gateway = Gateway::all(upstream.addr);
    for extra in [
        "",
        "Connection: Upgrade\r\nUpgrade: websocket\r\n",
        "Upgrade: websocket\r\n",
    ] {
        for version in ["1.1", "1.0"] {
            let mut client = gateway.connect();
            client
                .ask(format!(
                    "GET / HTTP/{version}\r\nHost: api.test\r\n{extra}\r\n"
                ))
                .assert_own_answer(502);
            client.assert_closes();
        }
    }
    let gateway = Gateway::tls_routes(upstream.addr, ALL);
    let mut client = h2::Client::connect(gateway.addr);
    let answer = client.ask(&h2::request("GET", "/"));
    assert_eq!((answer.status(), answer.data.len()), (Some(502), 0));
}

#[test]
fn a_silent_or_leaving_client_does_not_disturb_others() {
    let upstream = Upstream::http(echo);
    let gateway = Gateway::all(upstream.addr);
    let mut held = Vec::new();
    for i in 0..60 {
        let mut client = gateway.connect();
        match i % 4 {
            0 => client.send("GET / HTT"),
            1 => {
                client.send("POST /cut HTTP/1.1\r\nHost: api.test\r\nContent-Length: 50\r\n\r\nabc")
            }
            2 => client.send(get("/gone")),
            _ => {}
        }
        if i % 3 == 0 {
            held.push(client);
        }
    }
    for i in 0..50 {
        let answer = gateway.ask(post(&format!("/{i}"), "body"));
        assert_eq!(text(&answer.body), format!("POST /{i} HTTP/1.1|body"));
    }
}
