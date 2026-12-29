//! What happens to the client connection, and protocol upgrades.

use crate::client::{Client, Response, exchange, get, request};
use crate::gateway::Gateway;
use crate::http2;
use crate::upstream::Upstream;

const HOST: &str = "Host: api.example.com\r\n";

#[test]
fn the_rest_of_a_rejected_request_is_not_read_as_a_request() {
    let upstream = Upstream::start();
    let gateway = Gateway::plaintext(upstream.address);
    for body in [
        "Content-Length: 5\r\n\r\nhello",
        "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
    ] {
        let mut client = Client::plaintext(gateway.address);
        let post = format!("POST /a HTTP/1.1\r\nHost: other.example.com\r\n{body}");
        client.send(&[post.into_bytes(), get(b"/second")].concat());
        assert_eq!(client.response().status, 404);
        assert_eq!(client.rest(), b"");

        // The second request comes only after the answer.
        let mut client = Client::plaintext(gateway.address);
        client.send(b"POST /a HTTP/1.1\r\nHost: other.example.com\r\nContent-Length: 5\r\n\r\n");
        assert_eq!(client.response().status, 404);
        client.send(&[b"hello".to_vec(), get(b"/second")].concat());
        assert_eq!(client.rest(), b"");
    }
    assert_eq!(exchange(gateway.address, &get(b"/first")).status, 200);
    assert_eq!(upstream.request_lines(), ["GET /first HTTP/1.1"]);
}

#[test]
fn a_chunked_request_closes_the_connection() {
    let upstream = Upstream::start();
    let gateway = Gateway::plaintext(upstream.address);
    let mut client = Client::plaintext(gateway.address);
    let headers = format!("{HOST}Transfer-Encoding: chunked\r\n");
    let post = request(b"POST", b"/chunked", &headers);
    client.send(&[post, b"5\r\nhello\r\n0\r\n\r\n".to_vec()].concat());
    let response = client.response();
    assert_eq!((response.status, &response.body[..]), (200, &b"ok"[..]));
    assert_eq!(response.header("connection"), Some("close"));
    client.send(&get(b"/second"));
    assert_eq!(client.rest(), b"");
    assert_eq!(upstream.request_lines(), ["POST /chunked HTTP/1.1"]);
    assert_eq!(upstream.requests()[0].body, b"5\r\nhello\r\n0\r\n\r\n");
}

#[test]
fn a_request_with_a_length_leaves_the_connection_open() {
    let upstream = Upstream::start();
    let gateway = Gateway::plaintext(upstream.address);
    let mut client = Client::plaintext(gateway.address);
    let post = request(b"POST", b"/a", &format!("{HOST}Content-Length: 5\r\n"));
    for _ in 0..2 {
        client.send(&[&post, &b"hello"[..]].concat());
        let response = client.response();
        assert_eq!((response.status, &response.body[..]), (200, &b"ok"[..]));
        assert_ne!(response.header("connection"), Some("close"));
    }
    let bodies: Vec<_> = upstream.requests().into_iter().map(|r| r.body).collect();
    assert_eq!(bodies, [b"hello", b"hello"]);
}

#[test]
fn http2_without_tls_is_off() {
    let upstream = Upstream::start();
    let gateway = Gateway::plaintext(upstream.address);
    let mut client = Client::plaintext(gateway.address);
    client.send(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\0\0\0\x04\0\0\0\0\0");
    assert_eq!(client.response().status, 400);
    assert_eq!(client.rest(), b"");

    // With and without the names in `Connection`.
    for connection in ["Connection: Upgrade, HTTP2-Settings\r\n", ""] {
        let upgrade = "Upgrade: h2c\r\nHTTP2-Settings: AAMAAABkAAQAAP__\r\n";
        let bytes = request(b"GET", b"/a", &format!("{HOST}{connection}{upgrade}"));
        let response = exchange(gateway.address, &bytes);
        assert_eq!((response.status, &response.body[..]), (200, &b"ok"[..]));
    }
    let requests = upstream.requests();
    assert_eq!(requests.len(), 2);
    for request in requests {
        assert!(request.header("upgrade").is_empty(), "{request:?}");
        assert!(request.header("http2-settings").is_empty(), "{request:?}");
    }
}

const WEBSOCKET: &str = "Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
                         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";

#[test]
fn no_upgrade_reaches_the_upstream() {
    let upstream = Upstream::start();
    let gateway = Gateway::plaintext(upstream.address);
    for headers in [
        WEBSOCKET,
        "Upgrade: websocket\r\n",
        "Connection: upgrade\r\nUpgrade: a, b\r\n",
    ] {
        let bytes = request(b"GET", b"/a", &format!("{HOST}{headers}"));
        assert_eq!(exchange(gateway.address, &bytes).status, 200, "{headers}");
    }
    let requests = upstream.requests();
    assert_eq!(requests.len(), 3);
    for request in requests {
        assert!(request.header("upgrade").is_empty(), "{request:?}");
    }
}

#[test]
fn an_upgraded_response_gives_502() {
    let upstream = Upstream::start();
    let plaintext = Gateway::plaintext(upstream.address);
    for headers in ["", WEBSOCKET] {
        let bytes = request(b"GET", b"/switch", &format!("{HOST}{headers}"));
        let mut client = Client::plaintext(plaintext.address);
        client.send(&bytes);
        let response: Response = client.response();
        assert_eq!(response.status, 502, "{headers}");
        assert_eq!(client.rest(), b"");
    }
    let tls = Gateway::tls(upstream.address);
    let response = http2::exchange(tls.address, http2::get("https://api.example.com/switch"));
    assert_eq!(response.status, 502);
}
