//! Host, path and method: which requests reach the upstream, and how.

use http::Request;

use crate::client::{Response, exchange, get, last_exchange, request};
use crate::gateway::Gateway;
use crate::http2::{self, RawAnswer};
use crate::upstream::Upstream;

/// An answer written by the gateway's own code.
fn assert_own_answer(response: &Response, status: u16) {
    assert_eq!(response.status, status, "{response:?}");
    assert_eq!(response.header("content-length"), Some("0"), "{response:?}");
    assert_eq!(
        response.header("cache-control"),
        Some("no-store"),
        "{response:?}"
    );
    assert_eq!(response.header("connection"), Some("close"), "{response:?}");
    assert_eq!(response.header("server"), None, "{response:?}");
    assert!(response.header("date").is_some(), "{response:?}");
}

/// Must be the only request that reached the upstream so far.
fn assert_first_contact(gateway: &Gateway, upstream: &Upstream) {
    assert_eq!(exchange(gateway.address, &get(b"/first")).status, 200);
    assert_eq!(upstream.request_lines(), ["GET /first HTTP/1.1"]);
    assert_eq!(upstream.connections(), 1);
}

#[test]
fn unknown_routes_all_give_the_same_404() {
    let upstream = Upstream::start();
    let gateway = Gateway::plaintext(upstream.address);
    let small = "Host: small.example.com\r\n";
    let mut answers = Vec::new();
    for (target, headers) in [
        ("/orders", "Host: other.example.com\r\n"),
        ("/other", small),
        ("/", small),
        ("/orders/1", small),
        // Near matches.
        ("/orders/", small),
        ("/Orders", small),
        ("/orders.json", small),
    ] {
        let response = last_exchange(
            gateway.address,
            &request(b"GET", target.as_bytes(), headers),
        );
        assert_own_answer(&response, 404);
        assert_eq!(response.header("allow"), None);
        answers.push(response.without_date());
    }
    assert!(
        answers.iter().all(|answer| *answer == answers[0]),
        "{answers:?}"
    );
    assert_first_contact(&gateway, &upstream);
}

#[test]
fn another_method_gives_405_with_the_methods_of_the_route() {
    let upstream = Upstream::start();
    let gateway = Gateway::plaintext(upstream.address);
    for method in ["DELETE", "get", "Get", "HEAD", "TRACE", "X"] {
        let bytes = request(method.as_bytes(), b"/orders", "Host: small.example.com\r\n");
        let response = last_exchange(gateway.address, &bytes);
        assert_own_answer(&response, 405);
        assert_eq!(response.header("allow"), Some("GET, POST"), "{method}");
    }
    // Pingora answers this one itself.
    let connect = request(
        b"CONNECT",
        b"small.example.com:443",
        "Host: small.example.com:443\r\n",
    );
    assert_eq!(last_exchange(gateway.address, &connect).status, 405);
    assert_first_contact(&gateway, &upstream);
}

#[test]
fn a_missing_or_invalid_host_gives_400() {
    let upstream = Upstream::start();
    let gateway = Gateway::plaintext(upstream.address);
    let head = |headers: &str| request(b"GET", b"/a", headers);
    let cases = [
        head(""),
        b"GET /a HTTP/1.0\r\n\r\n".to_vec(),
        head("Host:\r\n"),
        head("Host: \r\n"),
        head("Host: :80\r\n"),
        head("Host: api..example.com\r\n"),
        head("Host: api.example.com:99999\r\n"),
        head("Host: api.example.com, api.example.com\r\n"),
        head("Host: user@api.example.com\r\n"),
        head("Host: user:password@api.example.com\r\n"),
        head("Host: api.example.com\r\nHost: api.example.com\r\n"),
        head("Host: api.example.com\r\nHost: small.example.com\r\n"),
        head("Host: api.example.com\r\nhost: api.example.com\r\n"),
    ];
    for bytes in cases {
        let response = last_exchange(gateway.address, &bytes);
        assert_eq!(response.status, 400, "{}", String::from_utf8_lossy(&bytes));
    }
    assert_first_contact(&gateway, &upstream);
}

#[test]
fn over_http2_two_hosts_give_400() {
    let upstream = Upstream::start();
    let gateway = Gateway::tls(upstream.address);
    let differing = Request::get("https://api.example.com/a")
        .header("host", "small.example.com")
        .body(())
        .unwrap();
    assert_eq!(http2::exchange(gateway.address, differing).status, 400);
    let unknown = http2::exchange(gateway.address, http2::get("https://other.example.com/a"));
    assert_eq!(unknown.status, 404);
    assert_eq!(unknown.headers["content-length"], "0");
    assert_eq!(unknown.headers["cache-control"], "no-store");
    assert!(!unknown.headers.contains_key("server"));
    assert!(!unknown.headers.contains_key("connection"));
    assert_eq!(unknown.body.unwrap(), b"");
    let first = http2::exchange(gateway.address, http2::get("https://api.example.com/first"));
    assert_eq!(first.status, 200);
    assert_eq!(upstream.request_lines(), ["GET /first HTTP/1.1"]);
    assert_eq!(upstream.connections(), 1);
}

/// The examples of the path contract that it rejects and that Pingora does not change.
const REJECTED: &[&[u8]] = &[
    b"admin",
    b"*",
    b"http://h/a",
    b"h:443",
    b"?x",
    b"/a%",
    b"/a%2",
    b"/a%zz",
    b"/a\0",
    b"/a\x01",
    b"/a\x7f",
    b"/a%00",
    b"/a%0d%0a",
    b"/a%7F",
    b"/%C2%85",
    b"/%C2%80%80",
    b"/%C2%85%FF",
    b"/a%2Fb",
    b"/..%2fadmin",
    b"/a\\b",
    b"/a%5cb",
    b"/a%252Fb",
    b"/a%25%32%46b",
    b"/100%25",
    b"/a;v=1",
    b"/..;/a",
    b"/a%3Bb",
    b"/a[1]",
    b"/\xc3\xa9",
    b"/a\"b",
    b"/a{b}",
    b"/a|b",
    b"/a^b",
    b"/a`b",
    b"/a<b>",
    b"/%FF",
    b"/%C0%AF",
    b"/%ED%A0%80",
    b"/%C3/%A9",
    b"/%FF%C2%85",
    b"/%C3%zz",
    b"//a",
    b"/a//b",
    b"/a//",
    b"/a/../b",
    b"/a/./b",
    b"/a/..",
    b"/%2e%2E/a",
    b"/.%2e",
    b"/admin%3Fx",
    b"/a%3f",
    b"/admin%23x",
    b"/admin%20",
    b"/%20admin",
    b"/%20/a",
    b"/..%20/a",
    b"/a%C2%A0",
    b"/%EF%BB%BFa",
    b"/a/%EF%BC%8E%EF%BC%8E/b",
    b"/a/%E2%80%A5/b",
    b"/a%EF%BC%8Fadmin",
    b"/a%E2%81%84b",
    b"/a%E2%A7%B8b",
    b"/a%C2%BC",
    b"/a/.%E2%80%8B./b",
    b"/a/.%CC%81./b",
    b"/a/%C2%B7%C2%B7/b",
    b"/.%C3%A9",
    b"/..%C2%A0",
];

fn too_long() -> Vec<u8> {
    [&b"/"[..], &[b'a'; 8192]].concat()
}

#[test]
fn rejected_paths_give_400() {
    let upstream = Upstream::start();
    let gateway = Gateway::plaintext(upstream.address);
    let mut requests: Vec<_> = REJECTED.iter().map(|target| get(target)).collect();
    requests.push(get(&too_long()));
    requests.push(get(b""));
    requests.push(request(b"GET", b"http://h/a", "Host: h\r\n"));
    requests.push(get(b"http://api.example.com/a"));
    requests.push(request(b"OPTIONS", b"*", "Host: api.example.com\r\n"));
    for bytes in requests {
        let response = last_exchange(gateway.address, &bytes);
        let sent = String::from_utf8_lossy(&bytes[..bytes.len().min(80)]);
        assert_eq!(response.status, 400, "{sent}");
    }
    assert_first_contact(&gateway, &upstream);
}

#[test]
fn over_http2_rejected_paths_give_400_or_a_reset() {
    let upstream = Upstream::start();
    let gateway = Gateway::tls(upstream.address);
    let too_long = too_long();
    for path in REJECTED.iter().copied().chain([&too_long[..], b""]) {
        let answer = http2::raw_get(gateway.address, path);
        let rejected = matches!(answer, RawAnswer::Headers(0x8c) | RawAnswer::Reset);
        assert!(rejected, "{:?}: {answer:?}", String::from_utf8_lossy(path));
    }
    assert_eq!(
        http2::raw_get(gateway.address, b"/first"),
        RawAnswer::Headers(0x88)
    );
    assert_eq!(upstream.request_lines(), ["GET /first HTTP/1.1"]);
    assert_eq!(upstream.connections(), 1);
}

/// The table "Pingora 0.9.1 changes some HTTP/1 targets" of the path contract, then the
/// canonical form.
#[test]
fn accepted_targets_reach_the_upstream_in_canonical_form() {
    let upstream = Upstream::start();
    let gateway = Gateway::plaintext(upstream.address);
    let cases: [(&[u8], &str); 11] = [
        (b"/admin#x", "/admin"),
        (b"/a?q#f", "/a?q"),
        (b"#x", "/"),
        (b"/a b", "/a%20b"),
        (b"/a\"b c", "/a%22b%20c"),
        (b"/\xc3\xa9 b", "/%C3%A9%20b"),
        (b"/%61dmin?x=%2e", "/admin?x=%2e"),
        (b"/a?", "/a?"),
        (b"/a??b?", "/a??b?"),
        (b"/a%5b1%5d/", "/a%5B1%5D/"),
        (b"/", "/"),
    ];
    for (sent, _) in cases {
        let response = exchange(gateway.address, &get(sent));
        assert_eq!(response.status, 200, "{}", String::from_utf8_lossy(sent));
    }
    let expected = cases.map(|(_, target)| format!("GET {target} HTTP/1.1"));
    assert_eq!(upstream.request_lines(), expected);
}

#[test]
fn over_http2_the_target_and_host_are_the_same() {
    let upstream = Upstream::start();
    let gateway = Gateway::tls(upstream.address);
    for uri in [
        "https://api.example.com/%61dmin?x=%2e",
        "https://api.example.com/a?",
        "https://API.Example.com:8443/b",
    ] {
        let response = http2::exchange(gateway.address, http2::get(uri));
        assert_eq!(response.status, 200, "{uri}");
        assert_eq!(response.body.unwrap(), b"ok");
    }
    let expected = [
        "GET /admin?x=%2e HTTP/1.1",
        "GET /a? HTTP/1.1",
        "GET /b HTTP/1.1",
    ];
    assert_eq!(upstream.request_lines(), expected);
    let requests = upstream.requests();
    let hosts: Vec<_> = requests
        .iter()
        .map(|request| request.header("host").join("|"))
        .collect();
    assert_eq!(
        hosts,
        ["api.example.com", "api.example.com", "API.Example.com:8443"]
    );
}

#[test]
fn case_and_port_of_the_host_do_not_matter() {
    let upstream = Upstream::start();
    let gateway = Gateway::plaintext(upstream.address);
    for host in [
        "API.Example.com:8443",
        "api.example.com.",
        "api.example.com",
    ] {
        let bytes = request(b"GET", b"/a", &format!("Host: {host}\r\n"));
        assert_eq!(exchange(gateway.address, &bytes).status, 200, "{host}");
    }
}

/// The HTTP/2 library drops a fragment before the gateway sees the path, as Pingora does for
/// HTTP/1.
#[test]
fn over_http2_a_fragment_is_dropped() {
    let upstream = Upstream::start();
    let gateway = Gateway::tls(upstream.address);
    for path in [&b"/admin#x"[..], b"/a?q#f"] {
        assert_eq!(
            http2::raw_get(gateway.address, path),
            RawAnswer::Headers(0x88)
        );
    }
    let expected = ["GET /admin HTTP/1.1", "GET /a?q HTTP/1.1"];
    assert_eq!(upstream.request_lines(), expected);
}
