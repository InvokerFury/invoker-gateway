//! Headers that the gateway changes in requests and responses.

use http::Request;

use crate::client::{Client, exchange, get, request};
use crate::gateway::Gateway;
use crate::http2;
use crate::upstream::Upstream;

#[test]
fn several_cookies_reach_the_upstream_as_one() {
    let upstream = Upstream::start();
    let plaintext = Gateway::plaintext(upstream.address);
    let host = "Host: api.example.com\r\n";
    for cookies in [
        "Cookie: a=1\r\nX-A: 1\r\ncookie: b=2; c=3\r\nCookie: a=4\r\n",
        "Cookie: a=1\r\n",
        "",
    ] {
        let bytes = request(b"GET", b"/a", &format!("{host}{cookies}"));
        assert_eq!(exchange(plaintext.address, &bytes).status, 200);
    }
    let tls = Gateway::tls(upstream.address);
    let request = Request::get("https://api.example.com/a")
        .header("cookie", "a=1")
        .header("x-a", "1")
        .header("cookie", "b=2; c=3")
        .header("cookie", "a=4")
        .body(())
        .unwrap();
    assert_eq!(http2::exchange(tls.address, request).status, 200);
    let requests = upstream.requests();
    let cookies: Vec<_> = requests
        .iter()
        .map(|request| request.header("cookie"))
        .collect();
    let joined = vec!["a=1; b=2; c=3; a=4"];
    assert_eq!(cookies, [joined.clone(), vec!["a=1"], vec![], joined]);
}

#[test]
fn response_headers_for_one_connection_are_removed() {
    let upstream = Upstream::start();
    let removed = [
        "keep-alive",
        "proxy-connection",
        "proxy-authenticate",
        "upgrade",
        "x-one",
        "x-two",
    ];
    let plaintext = Gateway::plaintext(upstream.address);
    let tls = Gateway::tls(upstream.address);
    // The upstream names the header that frames the body in `Connection` too.
    for target in ["/hop-length", "/hop-chunked"] {
        let mut client = Client::plaintext(plaintext.address);
        client.send(&get(target.as_bytes()));
        let response = client.response();
        assert!(response.complete, "{target}: {response:?}");
        let body = match target {
            "/hop-length" => &b"ok"[..],
            _ => b"2\r\nok\r\n0\r\n\r\n",
        };
        assert_eq!(response.body, body, "{target}");
        assert_eq!(response.header("connection"), Some("keep-alive"));
        assert_eq!(response.header("x-kept"), Some("1"));
        for name in removed {
            assert_eq!(response.header(name), None, "{target}");
        }

        let uri = format!("https://api.example.com{target}");
        let response = http2::exchange(tls.address, http2::get(&uri));
        assert_eq!(response.body.unwrap(), b"ok", "{target}");
        assert_eq!(response.headers["x-kept"], "1");
        for name in removed
            .into_iter()
            .chain(["connection", "transfer-encoding"])
        {
            assert!(!response.headers.contains_key(name), "{target}: {name}");
        }
    }
}

#[test]
fn an_http10_client_gets_no_chunks() {
    let upstream = Upstream::start();
    let gateway = Gateway::plaintext(upstream.address);
    for keep in ["", "Connection: keep-alive\r\n"] {
        // With and without chunks from the upstream.
        for target in ["/hop-chunked", "/until-close"] {
            let mut client = Client::plaintext(gateway.address);
            let head = format!("GET {target} HTTP/1.0\r\nHost: api.example.com\r\n{keep}\r\n");
            client.send(head.as_bytes());
            let response = String::from_utf8(client.rest()).unwrap();
            let (head, body) = response.split_once("\r\n\r\n").unwrap();
            let head = head.to_ascii_lowercase();
            assert!(head.contains(" 200 "), "{head}");
            assert!(!head.contains("transfer-encoding"), "{head}");
            assert!(head.contains("\r\nconnection: close"), "{head}");
            assert_eq!(body, "ok", "{target}");
        }
    }
    // With a length the connection can go on.
    let mut client = Client::plaintext(gateway.address);
    for _ in 0..2 {
        client.send(b"GET /a HTTP/1.0\r\nHost: api.example.com\r\nConnection: keep-alive\r\n\r\n");
        let response = client.response();
        assert_eq!((response.status, &response.body[..]), (200, &b"ok"[..]));
    }
}

#[test]
fn an_http10_client_gets_no_interim_response() {
    let upstream = Upstream::start();
    let gateway = Gateway::plaintext(upstream.address);
    for expect in ["", "Expect: 100-continue\r\n"] {
        for (version, interim) in [("1.0", false), ("1.1", true)] {
            let mut client = Client::plaintext(gateway.address);
            let head = format!(
                "GET /interim HTTP/{version}\r\nHost: api.example.com\r\n\
                 Connection: close\r\n{expect}\r\n"
            );
            client.send(head.as_bytes());
            let received = String::from_utf8(client.rest()).unwrap();
            let statuses: Vec<_> = received
                .lines()
                .filter_map(|line| line.strip_prefix("HTTP/1.1 "))
                .map(|line| &line[..3])
                .collect();
            let expected: &[_] = if interim {
                &["100", "103", "200"]
            } else {
                &["200"]
            };
            assert_eq!(statuses, expected, "{version} {expect}: {received}");
            assert!(received.ends_with("\r\n\r\nok"), "{received}");
        }
    }
}
