//! Many streams on one connection.
use std::time::Duration;

use crate::connections::echo;
use crate::support::gateway::get;
use crate::support::wire::text;
use crate::support::{End, Gateway, Upstream, h2};

#[test]
fn streams_do_not_mix() {
    let upstream = Upstream::http(|request, wire| {
        std::thread::sleep(Duration::from_millis(request.body.len() as u64 % 7));
        echo(request, wire)
    });
    let gateway = Gateway::tls(upstream.addr);
    let mut client = h2::Client::connect(gateway.addr);
    for round in 0..5 {
        let paths: Vec<String> = (0..60).map(|i| format!("/{round}/{i}")).collect();
        let streams: Vec<u32> = paths
            .iter()
            .map(|p| client.open(&h2::request("POST", p), false))
            .collect();
        // The bodies are sent in two parts each, interleaved.
        for last in [false, true] {
            for (i, stream) in streams.iter().enumerate() {
                client.data(*stream, format!("{i};").repeat(i + 1).as_bytes(), last);
            }
        }
        for (i, stream) in streams.iter().enumerate() {
            let answer = client.finish(*stream);
            let body = format!("{i};").repeat(2 * (i + 1));
            assert_eq!(answer.end(), End::Complete);
            assert_eq!(
                text(&answer.data),
                text(format!("POST {} HTTP/1.1|{body}", paths[i]).as_bytes())
            );
        }
    }
}

#[test]
fn a_broken_stream_leaves_the_others_alone() {
    let upstream = Upstream::http(|request, wire| {
        if request.target() == "/cut" {
            wire.send("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhello");
            return false;
        }
        std::thread::sleep(Duration::from_millis(100));
        echo(request, wire)
    });
    let gateway = Gateway::tls(upstream.addr);
    let mut client = h2::Client::connect(gateway.addr);
    let good = client.open(&h2::request("GET", "/good"), true);
    let cut = client.open(&h2::request("GET", "/cut"), true);
    let gone = client.open(&h2::request("GET", "/gone"), true);
    client.reset(gone);
    let last = client.open(&h2::request("GET", "/last"), true);
    assert!(client.finish(cut).reset.is_some());
    assert_eq!(text(&client.finish(good).data), "GET /good HTTP/1.1|");
    assert_eq!(text(&client.finish(last).data), "GET /last HTTP/1.1|");
}

/// Fields that HTTP/2 forbids never become HTTP/1.1 framing or an upgrade upstream.
#[test]
fn forbidden_http2_fields_do_not_reach_the_upstream() {
    let upstream = Upstream::http(echo);
    let gateway = Gateway::tls(upstream.addr);
    for (name, value) in [
        ("transfer-encoding", "chunked"),
        ("connection", "upgrade"),
        ("upgrade", "websocket"),
        ("x-a", "b\r\nX-Injected: 1"),
        ("x-a: 1\r\nx-injected", "1"),
        ("X-Upper", "1"),
        ("content-length", "5"),
        (":path", "/other"),
    ] {
        let mut client = h2::Client::connect(gateway.addr);
        let mut fields = h2::request("GET", "/");
        fields.push((name, value));
        let answer = client.ask(&fields);
        let refused = answer.status().is_none_or(|s| s == 400);
        assert!(refused, "{name:?}: {:?}", answer.status());
    }
    assert!(upstream.requests().is_empty(), "{:?}", upstream.requests());
    assert_eq!(
        crate::support::Wire::tls(gateway.addr, b"")
            .ask(get("/"))
            .status,
        200
    );
}

#[test]
fn an_http2_body_that_does_not_match_its_length_is_never_whole() {
    let upstream = Upstream::http(echo);
    let gateway = Gateway::tls(upstream.addr);
    for (length, body) in [("3", "hello"), ("9", "hello")] {
        let mut client = h2::Client::connect(gateway.addr);
        let mut fields = h2::request("POST", "/");
        fields.push(("content-length", length));
        let stream = client.open(&fields, false);
        client.data(stream, body.as_bytes(), true);
        let answer = client.finish(stream);
        assert_ne!(answer.status(), Some(200), "{length}: {answer:?}");
    }
    std::thread::sleep(Duration::from_millis(100));
    let seen = upstream.requests();
    assert!(seen.iter().all(|r| r.end == End::Cut), "{seen:?}");
}
