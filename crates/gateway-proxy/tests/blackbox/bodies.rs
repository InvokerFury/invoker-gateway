//! Bodies: empty, large, slow, and answers before the body is read.
use std::time::{Duration, Instant};

use crate::connections::echo;
use crate::support::gateway::{get, post};
use crate::support::wire::{Fill, text};
use crate::support::{End, Gateway, Upstream, Wire, h2};

const LARGE: usize = 24 * 1024 * 1024;

/// Bytes that show a lost, repeated or moved part.
fn pattern(length: usize) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(length + 8);
    let mut number = 0_u64;
    while bytes.len() < length {
        number += 1;
        bytes.extend(number.wrapping_mul(0x9e37_79b9_7f4a_7c15).to_le_bytes());
    }
    bytes.truncate(length);
    bytes
}

#[track_caller]
fn assert_same(got: &[u8], expected: &[u8]) {
    assert_eq!(got.len(), expected.len());
    assert!(got == expected, "content differs");
}

fn chunked(body: &[u8], size: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + body.len() / size * 8 + 16);
    for part in body.chunks(size) {
        out.extend(format!("{:x}\r\n", part.len()).as_bytes());
        out.extend(part);
        out.extend(b"\r\n");
    }
    out.extend(b"0\r\n\r\n");
    out
}

#[test]
fn large_uploads_and_downloads_arrive_unchanged() {
    let download = pattern(LARGE);
    let upstream = Upstream::http(move |request, wire| match request.target() {
        "/length" => {
            wire.send(format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {LARGE}\r\n\r\n"
            ));
            wire.try_send(&download).is_ok()
        }
        "/chunked" => {
            wire.send("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
            wire.try_send(chunked(&download, 10_007)).is_ok()
        }
        "/close" => {
            wire.send("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n");
            wire.send(&download);
            false
        }
        _ => wire
            .try_send("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .is_ok(),
    });
    let body = pattern(LARGE);
    let plain = Gateway::all(upstream.addr);
    let secure = Gateway::tls(upstream.addr);
    let mut uploads = 0;
    for tls in [false, true] {
        let connect = || {
            if tls {
                Wire::tls(secure.addr, b"")
            } else {
                Wire::plain(plain.addr)
            }
        };
        for target in ["/length", "/chunked", "/close"] {
            let answer = connect().ask(get(target));
            assert_eq!(answer.end, End::Complete, "{target}");
            assert_same(&answer.body, &body);
        }
        let mut client = connect();
        client.send(format!(
            "PUT /u HTTP/1.1\r\nHost: api.test\r\nContent-Length: {LARGE}\r\n\r\n"
        ));
        client.send(&body);
        assert_eq!(client.response("PUT").status, 200);
        assert_eq!(
            client.ask(get("/u")).status,
            200,
            "the connection stays usable"
        );
        let mut client = connect();
        client.send("PUT /u HTTP/1.1\r\nHost: api.test\r\nTransfer-Encoding: chunked\r\n\r\n");
        client.send(chunked(&body, 4_099));
        assert_eq!(client.response("PUT").status, 200);
        uploads += 2;
    }
    let mut client = h2::Client::connect(secure.addr);
    for target in ["/length", "/chunked", "/close"] {
        let answer = client.ask(&h2::request("GET", target));
        assert_eq!(
            (answer.status(), answer.end()),
            (Some(200), End::Complete),
            "{target}"
        );
        assert_same(&answer.data, &body);
    }
    let stream = client.open(&h2::request("PUT", "/u"), false);
    client.data(stream, &body, true);
    assert_eq!(client.finish(stream).status(), Some(200));
    let seen: Vec<_> = upstream
        .requests()
        .into_iter()
        .filter(|r| r.method() == "PUT")
        .collect();
    assert_eq!(seen.len(), uploads + 1);
    for request in seen {
        assert_eq!(request.end, End::Complete);
        assert_same(&request.body, &body);
    }
}

/// The gateway must not read ahead without bound when one side is slow.
#[test]
fn memory_stays_small_when_a_peer_does_not_read() {
    let upstream = Upstream::raw(|mut wire, number, upstream| {
        let Some(request) = Upstream::read_head(&mut wire, number) else {
            return;
        };
        let upload = request.method() == "POST";
        upstream.record(request);
        if upload {
            std::thread::sleep(Duration::from_secs(20)); // reads nothing
        } else {
            wire.send("HTTP/1.1 200 OK\r\nContent-Length: 10000000000\r\n\r\n");
            while wire.try_send([b'x'; 1 << 20]).is_ok() {}
        }
    });
    let gateway = Gateway::tls(upstream.addr);
    let before = gateway.memory().0;
    let mut held = Vec::new();
    for _ in 0..4 {
        let mut download = Wire::tls(gateway.addr, b"");
        download.send(get("/"));
        let mut upload = Wire::tls(gateway.addr, b"");
        upload.send("POST / HTTP/1.1\r\nHost: api.test\r\nContent-Length: 10000000000\r\n\r\n");
        upload
            .tcp
            .set_write_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        while upload.try_send([b'x'; 1 << 16]).is_ok() {}
        held.push((download, upload));
    }
    std::thread::sleep(Duration::from_secs(1));
    let after = gateway.memory().1;
    assert!(after < before + 64 * 1024, "{before} KiB, then {after} KiB");
}

#[test]
fn parts_of_a_slow_response_arrive_at_once() {
    // The upstream sends the next part only after the client has the one before.
    let (arrived, wait) = std::sync::mpsc::channel::<()>();
    let wait = std::sync::Mutex::new(wait);
    let upstream = Upstream::http(move |_, wire| {
        wire.send("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
        for part in ["ab", "cd", "ef"] {
            wire.send(format!("2\r\n{part}\r\n"));
            wait.lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(10))
                .unwrap();
        }
        wire.try_send("0\r\n\r\n").is_ok()
    });
    let gateway = Gateway::all(upstream.addr);
    let mut client = gateway.connect();
    client.send(get("/"));
    for part in ["ab", "cd", "ef"] {
        while !text(&client.buf).contains(part) {
            assert_eq!(
                client.fill_for(Duration::from_secs(5)),
                Fill::Data,
                "{part}"
            );
        }
        arrived.send(()).unwrap();
    }
    let answer = client.response("GET");
    assert_eq!(
        (text(&answer.body).as_str(), answer.end),
        ("abcdef", End::Complete)
    );
}

/// `HEAD`, 204 and 304 have no body, whatever their headers say, and the connection goes on.
#[test]
fn answers_without_a_body() {
    let upstream = Upstream::http(|request, wire| {
        let answer = match request.target() {
            "/204" => "HTTP/1.1 204 No Content\r\nX-A: 1\r\n\r\n",
            "/304" => "HTTP/1.1 304 Not Modified\r\nETag: \"a\"\r\n\r\n",
            "/304-length" => "HTTP/1.1 304 Not Modified\r\nContent-Length: 1234\r\n\r\n",
            "/head" => "HTTP/1.1 200 OK\r\nContent-Length: 1234\r\n\r\n",
            "/head-chunked" => "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
            "/head-none" => "HTTP/1.1 200 OK\r\nX-A: 1\r\n\r\n",
            "/empty" => "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
            _ => "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nnext",
        };
        wire.try_send(answer).is_ok()
    });
    let gateway = Gateway::all(upstream.addr);
    let secure = Gateway::tls(upstream.addr);
    for (method, target, status) in [
        ("GET", "/204", 204),
        ("DELETE", "/204", 204),
        ("GET", "/304", 304),
        ("GET", "/304-length", 304),
        ("HEAD", "/head", 200),
        ("HEAD", "/head-chunked", 200),
        ("HEAD", "/head-none", 200),
        ("GET", "/empty", 200),
    ] {
        let mut client = gateway.connect();
        let start = Instant::now();
        let answer = client.ask(format!(
            "{method} {target} HTTP/1.1\r\nHost: api.test\r\n\r\n"
        ));
        assert_eq!((answer.status, answer.body.len()), (status, 0), "{target}");
        if status == 204 {
            assert!(answer.all("content-length").is_empty(), "{answer:?}");
            assert!(answer.all("transfer-encoding").is_empty(), "{answer:?}");
        }
        if target.ends_with("-length") || target == "/head" {
            assert_eq!(answer.all("content-length"), ["1234"], "{target}");
        }
        if answer.header("connection") == Some("close") {
            client.assert_closes();
        } else {
            let next = client.ask(get("/next"));
            assert_eq!(text(&next.body), "next", "after {method} {target}");
        }
        let took = start.elapsed();
        assert!(
            took < Duration::from_secs(2),
            "{method} {target} took {took:?}"
        );

        let mut client = h2::Client::connect(secure.addr);
        let answer = client.ask(&h2::request(method, target));
        assert_eq!(
            (answer.status(), answer.data.len()),
            (Some(status), 0),
            "{target}"
        );
        assert_eq!(answer.end(), End::Complete, "{method} {target}: {answer:?}");
    }
}

#[test]
fn expect_100_continue() {
    let upstream = Upstream::raw(|mut wire, number, upstream| {
        while let Some(mut request) = Upstream::read_head(&mut wire, number) {
            if request.target() == "/no" {
                upstream.record(request);
                wire.send("HTTP/1.1 417 Expectation Failed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                return;
            }
            if request.target() == "/yes" {
                wire.send("HTTP/1.1 100 Continue\r\n\r\n");
            }
            (request.body, request.end) = wire.body(&request.headers, false);
            upstream.record(request);
            wire.send("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        }
    });
    let gateway = Gateway::all(upstream.addr);
    let head = |path: &str| {
        format!(
            "POST {path} HTTP/1.1\r\nHost: api.test\r\nExpect: 100-continue\r\n\
             Content-Length: 5\r\n\r\n"
        )
    };
    let mut client = gateway.connect();
    client.send(head("/yes"));
    assert_eq!(client.response("POST").status, 100);
    client.send("hello");
    let mut answer = client.response("POST");
    while answer.status == 100 {
        answer = client.response("POST");
    }
    assert_eq!((answer.status, text(&answer.body)), (200, "ok".to_owned()));

    // An upstream that never says 100: the client sends after a while.
    let mut client = gateway.connect();
    client.send(head("/quiet"));
    std::thread::sleep(Duration::from_millis(200));
    client.send("hello");
    let mut answer = client.response("POST");
    while answer.status == 100 {
        answer = client.response("POST");
    }
    assert_eq!(answer.status, 200);

    let mut client = gateway.connect();
    client.send(head("/no"));
    let mut answer = client.response("POST");
    while answer.status == 100 {
        answer = client.response("POST");
    }
    assert_eq!(answer.status, 417);
    let bodies: Vec<_> = upstream
        .requests()
        .into_iter()
        .map(|r| text(&r.body))
        .collect();
    assert_eq!(bodies, ["hello", "hello", ""]);
}

#[test]
fn an_upload_cut_by_the_client_is_not_complete_for_the_upstream() {
    let upstream = Upstream::http(echo);
    let gateway = Gateway::all(upstream.addr);
    for framing in [
        "Content-Length: 10\r\n\r\nhello",
        "Transfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n",
    ] {
        let count = upstream.requests().len();
        let mut client = gateway.connect();
        client.send(format!("POST /cut HTTP/1.1\r\nHost: api.test\r\n{framing}"));
        std::thread::sleep(Duration::from_millis(100));
        drop(client);
        let seen = upstream.wait_for(count + 1);
        assert_eq!(seen[count].end, End::Cut, "{:?}", seen[count]);
        // The broken upstream connection is not used again.
        let next = gateway.ask(post("/next", "whole"));
        assert_eq!(text(&next.body), "POST /next HTTP/1.1|whole");
    }
    let secure = Gateway::tls(upstream.addr);
    for reset in [true, false] {
        let count = upstream.requests().len();
        let mut client = h2::Client::connect(secure.addr);
        let stream = client.open(&h2::request("POST", "/cut"), false);
        client.data(stream, b"hello", false);
        std::thread::sleep(Duration::from_millis(100));
        if reset {
            client.reset(stream);
        } else {
            drop(client);
        }
        assert_eq!(upstream.wait_for(count + 1)[count].end, End::Cut);
    }
}
