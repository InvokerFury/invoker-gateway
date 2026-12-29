//! Upstreams that fail.

use std::net::TcpStream;

use crate::client::{Client, get, last_exchange, request};
use crate::gateway::Gateway;
use crate::http2;
use crate::upstream::Upstream;

#[test]
fn a_refused_connection_gives_502() {
    // The client side of an open connection has a port that nobody else gets and that refuses
    // connections.
    let peer = Upstream::start();
    let connection = TcpStream::connect(peer.address).unwrap();
    let gateway = Gateway::plaintext(connection.local_addr().unwrap());
    assert_eq!(last_exchange(gateway.address, &get(b"/a")).status, 502);
}

#[test]
fn no_valid_response_header_gives_502() {
    let upstream = Upstream::start();
    let plaintext = Gateway::plaintext(upstream.address);
    let tls = Gateway::tls(upstream.address);
    for target in ["/close", "/broken"] {
        let response = last_exchange(plaintext.address, &get(target.as_bytes()));
        assert_eq!(response.status, 502, "{target}");
        assert_eq!(response.header("content-length"), Some("0"));
        assert_eq!(response.header("cache-control"), Some("no-store"));
        assert_eq!(response.header("connection"), Some("close"));
        assert_eq!(response.header("server"), None);
        let uri = format!("https://api.example.com{target}");
        let response = http2::exchange(tls.address, http2::get(&uri));
        assert_eq!(response.status, 502, "{target}");
    }
    assert_eq!(upstream.requests().len(), 4);
}

#[test]
fn a_cut_response_is_not_complete_for_the_client() {
    let upstream = Upstream::start();
    let plaintext = Gateway::plaintext(upstream.address);
    let tls = Gateway::tls(upstream.address);
    for target in ["/cut-length", "/cut-chunked"] {
        let response = last_exchange(plaintext.address, &get(target.as_bytes()));
        assert_eq!(response.status, 200, "{target}");
        assert!(!response.complete, "{target}: {response:?}");
        let uri = format!("https://api.example.com{target}");
        let response = http2::exchange(tls.address, http2::get(&uri));
        assert_eq!(response.status, 200, "{target}");
        let error = response.body.unwrap_err();
        assert!(error.is_reset(), "{target}: {error:?}");
    }
}

#[test]
fn a_request_is_never_sent_twice() {
    for method in ["GET", "PUT", "POST"] {
        let upstream = Upstream::start();
        let gateway = Gateway::plaintext(upstream.address);
        let mut client = Client::plaintext(gateway.address);
        client.send(&get(b"/first"));
        assert_eq!(client.response().status, 200);
        let headers = "Host: api.example.com\r\nContent-Length: 0\r\n";
        client.send(&request(method.as_bytes(), b"/close", headers));
        assert_eq!(client.response().status, 502, "{method}");
        assert_eq!(client.rest(), b"");

        // A later request shows that nothing was still on its way.
        assert_eq!(last_status(&gateway), 200);
        let requests = upstream.requests();
        let close = format!("{method} /close HTTP/1.1");
        assert_eq!(
            upstream.request_lines(),
            ["GET /first HTTP/1.1", &close, "GET /last HTTP/1.1"]
        );
        // Otherwise the test shows nothing about reused connections.
        assert_eq!(requests[0].connection, requests[1].connection, "{method}");
    }
}

fn last_status(gateway: &Gateway) -> u16 {
    crate::client::exchange(gateway.address, &get(b"/last")).status
}
