//! Cookies, headers for one connection, and HTTP/1.0 framing.
use crate::support::gateway::{ALL, get};
use crate::support::wire::text;
use crate::support::{End, Gateway, Upstream, Wire, h2};

#[test]
fn several_cookies_reach_the_upstream_as_one() {
    let upstream = Upstream::ok();
    let plain = Gateway::all(upstream.addr);
    let secure = Gateway::tls(upstream.addr);
    for (sent, joined) in [
        (&["a=1"][..], "a=1"),
        (&["a=1", "b=2"], "a=1; b=2"),
        (&["b=2; c=3", "a=1", "b=4"], "b=2; c=3; a=1; b=4"),
        (&["z=\"x, y\"", "a="], "z=\"x, y\"; a="),
    ] {
        let names = ["Cookie", "cookie", "COOKIE"];
        let lines: String = sent
            .iter()
            .zip(names)
            .map(|(value, name)| format!("{name}: {value}\r\n"))
            .collect();
        let request =
            format!("GET / HTTP/1.1\r\nX-A: 1\r\n{lines}Host: api.test\r\nX-A: 2\r\n\r\n");
        assert_eq!(plain.ask(request).status, 200);
        let mut fields = h2::request("GET", "/");
        fields.extend(sent.iter().map(|value| ("cookie", *value)));
        fields.extend([("x-a", "1"), ("x-a", "2")]);
        let mut client = h2::Client::connect(secure.addr);
        assert_eq!(client.ask(&fields).status(), Some(200));
        for seen in upstream.requests().iter().rev().take(2) {
            assert_eq!(seen.all("cookie"), [joined], "{seen:?}");
            assert_eq!(seen.all("x-a"), ["1", "2"], "only cookies are joined");
        }
    }
    assert_eq!(plain.ask(get("/")).status, 200);
    assert!(upstream.requests().last().unwrap().all("cookie").is_empty());
}

const CONNECTION_LINES: [&str; 8] = [
    "Connection: X-Hop\r\nX-Hop: 1\r\n",
    "connection: x-hop , close,,X-OTHER\r\nX-Hop: 1\r\nx-hop: 2\r\nX-Other: 3\r\n",
    "Connection: X-Hop\r\nConnection: X-Other\r\nX-Hop: 1\r\nX-Other: 3\r\n",
    "X-Hop: 1\r\nConnection: keep-alive, X-Hop\r\nKeep-Alive: timeout=5\r\n",
    "Keep-Alive: timeout=5\r\nProxy-Connection: keep-alive\r\n",
    "Proxy-Authenticate: Basic\r\nUpgrade: h2c, websocket\r\n",
    "Connection: Content-Length, X-Hop\r\nX-Hop: 1\r\n",
    "Connection: Transfer-Encoding, X-Hop\r\nX-Hop: 1\r\n",
];

#[test]
fn headers_for_one_connection_do_not_reach_the_client() {
    let upstream = Upstream::http(|request, wire| {
        let (_, query) = request.target().split_once('?').unwrap();
        let (number, framing) = query.split_once('-').unwrap();
        let lines = number
            .parse::<usize>()
            .map_or("", |number| CONNECTION_LINES[number]);
        let body = match framing {
            "length" => "Content-Length: 5\r\n\r\nhello",
            _ => "Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
        };
        let closes = lines.contains("close");
        wire.try_send(format!("HTTP/1.1 200 OK\r\nX-Keep: 1\r\n{lines}{body}"))
            .is_ok()
            && !closes
    });
    let plain = Gateway::all(upstream.addr);
    let secure = Gateway::tls(upstream.addr);
    let over_http2 = |target: &str| {
        let mut client = h2::Client::connect(secure.addr);
        let answer = client.ask(&h2::request("GET", target));
        assert_eq!(
            (text(&answer.data).as_str(), answer.end()),
            ("hello", End::Complete)
        );
        answer.blocks[0].clone()
    };
    for framing in ["length", "chunked"] {
        for number in 0..CONNECTION_LINES.len() {
            let target = format!("/?{number}-{framing}");
            let answer = plain.ask(get(&target));
            assert_eq!(
                (text(&answer.body).as_str(), answer.end),
                ("hello", End::Complete)
            );
            let mut names: Vec<String> = answer
                .headers
                .iter()
                .map(|(name, _)| name.to_ascii_lowercase())
                .collect();
            names.sort();
            let size = if framing == "length" {
                "content-length"
            } else {
                "transfer-encoding"
            };
            let mut expected = ["connection", "date", "x-keep", size];
            expected.sort_unstable();
            assert_eq!(names, expected, "{target}: {answer:?}");
            let connection = answer.header("connection").unwrap().to_ascii_lowercase();
            assert!(
                matches!(connection.as_str(), "keep-alive" | "close"),
                "{connection}"
            );
            // The header block must be the same as without any of these headers. The date can
            // change in between, so a second attempt is allowed.
            let clean = format!("/?none-{framing}");
            let same = (0..5).any(|_| over_http2(&target) == over_http2(&clean));
            assert!(same, "{target} over HTTP/2");
        }
    }
}

#[test]
fn http10_clients_get_no_chunks() {
    let upstream = Upstream::http(|request, wire| {
        let long = "x".repeat(100_000);
        let sent = match request.target() {
            "/length" => wire.try_send("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"),
            "/chunked" if request.method() == "HEAD" => {
                wire.try_send("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
            }
            "/chunked" => wire.try_send(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
                 2\r\nhe\r\n3\r\nllo\r\n0\r\nX-Sum: 1\r\n\r\n",
            ),
            "/long" => wire.try_send(format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n186a0\r\n{long}\r\n0\r\n\r\n"
            )),
            "/204" => wire.try_send("HTTP/1.1 204 No Content\r\n\r\n"),
            _ => {
                wire.send("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nhello");
                return false;
            }
        };
        sent.is_ok()
    });
    let gateway = Gateway::routes(upstream.addr, ALL);
    for (method, target, length) in [
        ("GET", "/length", 5),
        ("GET", "/chunked", 5),
        ("GET", "/long", 100_000),
        ("GET", "/close", 5),
        ("GET", "/204", 0),
        ("HEAD", "/chunked", 0),
        ("POST", "/chunked", 5),
    ] {
        for extra in ["", "Connection: keep-alive\r\n", "Connection: close\r\n"] {
            let mut client = gateway.connect();
            let answer = client.ask(format!(
                "{method} {target} HTTP/1.0\r\nHost: api.test\r\n{extra}Content-Length: 0\r\n\r\n"
            ));
            let what = format!("{method} {target} {extra:?}: {:?}", answer.headers);
            assert_eq!(
                (answer.status / 100, answer.body.len()),
                (2, length),
                "{what}"
            );
            assert!(answer.all("transfer-encoding").is_empty(), "{what}");
            if answer.all("content-length").is_empty() {
                assert_eq!(answer.all("connection"), ["close"], "{what}");
                client.assert_closes();
            }
        }
    }
}

/// HTTP/1.0 knows no interim responses, so such a client would take a 100 for the answer.
#[test]
fn only_http11_clients_get_interim_responses() {
    let upstream = Upstream::http(|_, wire| {
        wire.try_send(
            "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n\
             HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        )
        .is_ok()
    });
    let plain = Gateway::all(upstream.addr);
    let secure = Gateway::tls(upstream.addr);
    for tls in [false, true] {
        let connect = || {
            if tls {
                Wire::tls(secure.addr, b"")
            } else {
                plain.connect()
            }
        };
        for expect in ["", "Expect: 100-continue\r\n"] {
            for connection in ["", "Connection: keep-alive\r\n"] {
                let request = |version: &str| {
                    format!(
                        "POST / HTTP/{version}\r\nHost: api.test\r\n{expect}{connection}\
                         Content-Length: 2\r\n\r\nhi"
                    )
                };
                let mut old = connect();
                let answer = old.ask(request("1.0"));
                assert_eq!(
                    (answer.status, &answer.body[..]),
                    (200, &b"ok"[..]),
                    "{expect:?}"
                );
                // The rule is for the request, not for the rest of the connection.
                let stays = answer.header("connection") == Some("keep-alive");
                let mut new = if stays { old } else { connect() };
                new.send(request("1.1"));
                let statuses = [(); 3].map(|()| new.response("POST").status);
                assert_eq!(statuses, [100, 103, 200], "{expect:?}");
            }
        }
    }
}
