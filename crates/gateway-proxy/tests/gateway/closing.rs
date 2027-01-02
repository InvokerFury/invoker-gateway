//! How HTTP/1.1 client connections end, see ADR-0006.

use std::fs;
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

use crate::client::{Client, exchange, get, request, tcp, tls};
use crate::gateway::{Gateway, PATIENCE};
use crate::upstream::Upstream;

const LARGE: usize = 24 * 1024 * 1024;

/// A client, and its socket for what TLS hides.
fn connect(address: SocketAddr, secure: bool) -> (Client, TcpStream) {
    if secure {
        let stream = tls(address, b"");
        let socket = stream.get_ref().0.try_clone().unwrap();
        (Client::new(stream), socket)
    } else {
        let stream = tcp(address);
        let socket = stream.0.try_clone().unwrap();
        (Client::new(stream), socket)
    }
}

fn gateways(upstream: &Upstream) -> [(Gateway, bool); 2] {
    [
        (Gateway::plaintext(upstream.address), false),
        (Gateway::tls(upstream.address), true),
    ]
}

fn upload(host: &str, target: &str, length: usize) -> Vec<u8> {
    let headers = format!("Host: {host}\r\nContent-Length: {length}\r\n");
    request(b"PUT", target.as_bytes(), &headers)
}

#[test]
fn a_large_upload_is_sent_whole_and_gets_the_early_answer() {
    let upstream = Upstream::start();
    let body = vec![b'x'; LARGE];
    for (gateway, secure) in gateways(&upstream) {
        for (host, target, status) in [
            ("other.example.com", "/a", 404),
            ("api.example.com", "/close-early", 502),
        ] {
            for _ in 0..3 {
                let (mut client, _) = connect(gateway.address, secure);
                let head = upload(host, target, LARGE);
                client.try_send(&head).unwrap();
                client.try_send(&body).unwrap();
                let response = client.response();
                assert_eq!(response.status, status, "{target}, TLS: {secure}");
                assert_eq!(client.rest(), b"");
            }
        }
    }
}

/// The upstream connection was used before, and the upstream gives up at different times.
#[test]
fn an_upload_over_a_reused_connection_that_breaks_gets_502() {
    let body = vec![b'x'; LARGE];
    for (target, read) in [
        ("/close-early", "only the head"),
        ("/close-half", "half of the body"),
        ("/close", "everything"),
    ] {
        let upstream = Upstream::start();
        for (gateway, secure) in gateways(&upstream) {
            let (mut client, _) = connect(gateway.address, secure);
            client.send(&get(b"/first"));
            assert_eq!(client.response().status, 200);
            client
                .try_send(&upload("api.example.com", target, LARGE))
                .unwrap();
            client.try_send(&body).unwrap();
            assert_eq!(client.response().status, 502, "{read}, TLS: {secure}");
            assert_eq!(client.rest(), b"");
            let requests = upstream.requests();
            let [.., first, second] = &requests[..] else {
                panic!("{requests:?}");
            };
            assert_eq!(first.connection, second.connection);
        }
    }
}

#[test]
fn a_client_that_never_stops_sending_is_closed() {
    let upstream = Upstream::start();
    for (gateway, secure) in gateways(&upstream) {
        let (mut client, _) = connect(gateway.address, secure);
        client.send(&upload("other.example.com", "/a", 1 << 40));
        assert_eq!(client.response().status, 404, "TLS: {secure}");
        let begin = Instant::now();
        // The gateway stops sending at once, and reads on.
        assert_eq!(client.rest(), b"");
        assert!(begin.elapsed() < Duration::from_secs(1), "TLS: {secure}");
        while client.try_send(&[b'x'; 65536]).is_ok() {
            assert!(begin.elapsed() < PATIENCE, "TLS: {secure}");
        }
        let time = begin.elapsed();
        assert!(time > Duration::from_secs(1), "TLS: {secure}: {time:?}");
        assert!(time < Duration::from_secs(3), "TLS: {secure}: {time:?}");
    }
}

/// The client keeps its socket open and does not even answer the end of the TLS session.
#[test]
fn a_silent_client_does_not_keep_its_connection() {
    const BODY: &[u8] = b"12345";
    let upstream = Upstream::start();
    for (gateway, secure) in gateways(&upstream) {
        let mut open = Vec::new();
        for (host, target, status) in [
            ("api.example.com", "/%", 400),
            ("other.example.com", "/a", 404),
            ("small.example.com", "/orders", 405),
            ("api.example.com", "/close-early", 502),
        ] {
            for (before, after) in [(0, 0), (2, 0), (0, BODY.len())] {
                let (mut client, socket) = connect(gateway.address, secure);
                let inode = accepted(&gateway, &socket);
                let mut bytes = upload(host, target, BODY.len());
                bytes.extend(&BODY[..before]);
                client.send(&bytes);
                assert_eq!(client.response().status, status, "{target}");
                let begin = Instant::now();
                client.send(&BODY[..after]);
                open.push((client, inode, begin, (status, before, after)));
            }
        }
        while !open.is_empty() {
            open.retain(|(_client, inode, begin, case)| {
                let time = begin.elapsed();
                let is_open = gateway.has_open(*inode);
                assert!(
                    !is_open || time < Duration::from_secs(3),
                    "{case:?}, TLS: {secure}"
                );
                is_open
            });
            thread::sleep(Duration::from_millis(10));
        }
    }
}

/// Waits until the gateway has the connection. Returns the number of its socket.
fn accepted(gateway: &Gateway, client: &TcpStream) -> u64 {
    let begin = Instant::now();
    let here = client.local_addr().unwrap().port();
    loop {
        // Zero until then.
        let inode = row(gateway.address.port(), here)[9].parse().unwrap();
        if inode != 0 && gateway.has_open(inode) {
            return inode;
        }
        assert!(begin.elapsed() < PATIENCE, "not accepted");
        thread::sleep(Duration::from_millis(2));
    }
}

/// The most data in a TLS 1.3 record, and what the record adds to it.
const RECORD: usize = 16_384;
const RECORD_EXTRA: usize = 22;

#[test]
fn bytes_after_a_request_neither_disturb_it_nor_are_served() {
    for extra in [b"\r\n".to_vec(), get(b"/second"), vec![b'x'; 200_000]] {
        let upstream = Upstream::start();
        for (count, (gateway, secure)) in gateways(&upstream).into_iter().enumerate() {
            let (mut client, socket) = connect(gateway.address, secure);
            client.send(&get(b"/gate"));
            upstream.wait_for_requests(count + 1);
            client.send(&extra);
            // The gateway reads once. Of much data that is a part, with TLS at least one record.
            let left = match (extra.len(), secure) {
                (..1000, _) => 0,
                (sent, false) => sent - 1,
                (sent, true) => sent + sent.div_ceil(RECORD) * RECORD_EXTRA - RECORD - RECORD_EXTRA,
            };
            wait_until_read(&socket, left);
            upstream.open_gate();
            let response = client.response();
            assert_eq!((response.status, &response.body[..]), (200, &b"ok"[..]));
            assert_eq!(client.rest(), b"", "TLS: {secure}");
            assert_eq!(upstream.requests().len(), count + 1, "TLS: {secure}");
        }
    }
}

/// Waits until the gateway has taken the bytes of the client from the system, except `left`.
fn wait_until_read(client: &TcpStream, left: usize) {
    let begin = Instant::now();
    let here = client.local_addr().unwrap().port();
    let gateway = client.peer_addr().unwrap().port();
    loop {
        // In this order: what is unread in the end was in one of the two queues.
        let (sending, _) = queues(here, gateway);
        let (_, received) = queues(gateway, here);
        if sending + received <= left {
            return;
        }
        assert!(
            begin.elapsed() < PATIENCE,
            "unread: {sending} + {received}, expected {left}"
        );
        thread::sleep(Duration::from_millis(2));
    }
}

/// Bytes that the socket has sent without confirmation, and received but not read.
fn queues(local: u16, remote: u16) -> (usize, usize) {
    let row = row(local, remote);
    let (sending, received) = row[4].split_once(':').unwrap();
    let number = |text| usize::from_str_radix(text, 16).unwrap();
    (number(sending), number(received))
}

/// What the system says about one end of a connection.
fn row(local: u16, remote: u16) -> Vec<String> {
    let table = fs::read_to_string("/proc/net/tcp").unwrap();
    let ends = |address: &str, port: u16| address.ends_with(&format!(":{port:04X}"));
    table
        .lines()
        .map(|line| line.split_whitespace().map(str::to_owned).collect())
        .find(|row: &Vec<_>| ends(&row[1], local) && ends(&row[2], remote))
        .expect("the connection is closed")
}

/// The same when everything arrives at once.
#[test]
fn a_second_request_in_the_same_packet_is_not_served() {
    let upstream = Upstream::start();
    let gateway = Gateway::plaintext(upstream.address);
    let mut client = Client::plaintext(gateway.address);
    client.send(&[get(b"/first"), get(b"/second")].concat());
    assert_eq!(client.response().status, 200);
    assert_eq!(client.rest(), b"");
    assert_eq!(exchange(gateway.address, &get(b"/last")).status, 200);
    let expected = ["GET /first HTTP/1.1", "GET /last HTTP/1.1"];
    assert_eq!(upstream.request_lines(), expected);
}

#[test]
fn a_client_that_closes_its_sending_side_cancels_the_request() {
    let upstream = Upstream::start();
    for (count, (gateway, secure)) in gateways(&upstream).into_iter().enumerate() {
        let (mut client, socket) = connect(gateway.address, secure);
        client.send(&get(b"/hold"));
        upstream.wait_for_requests(count + 1);
        let begin = Instant::now();
        socket.shutdown(Shutdown::Write).unwrap();
        upstream.wait_for_ends(count + 1);
        assert!(begin.elapsed() < Duration::from_secs(2), "TLS: {secure}");
        assert_eq!(client.rest(), b"", "TLS: {secure}");
    }
}
