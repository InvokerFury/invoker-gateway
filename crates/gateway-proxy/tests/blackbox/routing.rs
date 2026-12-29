//! Hosts, paths, methods and the target the upstream sees.
use crate::support::gateway::{ALL, route};
use crate::support::{Gateway, Upstream, Wire, h2};

/// Examples of the path contract that every client form must see rejected.
fn rejected_paths() -> Vec<Vec<u8>> {
    let mut paths: Vec<Vec<u8>> = [
        "admin",
        "*",
        "http://h/a",
        "h:443",
        "/a%",
        "/a%2",
        "/a%zz",
        "/a%00",
        "/a%0d%0a",
        "/a%7F",
        "/%C2%85",
        "/a%2Fb",
        "/..%2fadmin",
        "/a\\b",
        "/a%5cb",
        "/a%252Fb",
        "/a%25%32%46b",
        "/100%25",
        "/a;v=1",
        "/..;/a",
        "/a%3Bb",
        "/a[1]",
        "/%FF",
        "/%C0%AF",
        "/%ED%A0%80",
        "/%C3/%A9",
        "/é",
        "//a",
        "/a//b",
        "/a//",
        "/a/../b",
        "/a/./b",
        "/a/..",
        "/%2e%2E/a",
        "/.%2e",
        "/admin%3Fx",
        "/a%3f",
        "/admin%23x",
        "/admin%20",
        "/%20admin",
        "/%20/a",
        "/..%20/a",
        "/a%C2%A0",
        "/%EF%BB%BFa",
        "/a/%EF%BC%8E%EF%BC%8E/b",
        "/a/%E2%80%A5/b",
        "/a%EF%BC%8Fadmin",
        "/a%E2%81%84b",
        "/a%E2%A7%B8b",
        "/a%C2%BC",
        "/a/.%E2%80%8B./b",
        "/a/.%CC%81./b",
        "/a/%C2%B7%C2%B7/b",
        "/.%C3%A9",
        "/..%C2%A0",
        "/%C2%80%80",
        "/%C2%85%FF",
        "/%FF%C2%85",
        "/%C3%zz",
        "/a\u{1}b",
        "/a\u{7f}",
        "?x",
        "",
    ]
    .iter()
    .map(|p| p.as_bytes().to_vec())
    .collect();
    paths.push([b"/", &[b'a'; 8192][..]].concat());
    paths.push(b"/a\0b".to_vec());
    paths
}

const ACCEPTED: [(&str, &str); 27] = [
    ("/", "/"),
    ("/v1/orders", "/v1/orders"),
    ("/v1/orders/", "/v1/orders/"),
    ("/Admin", "/Admin"),
    ("/%61dmin", "/admin"),
    ("/%61dmin?x=%2e", "/admin?x=%2e"),
    ("/v1%2e0", "/v1.0"),
    ("/%7Euser", "/~user"),
    ("/u/a%40b.com", "/u/a@b.com"),
    ("/x%3Acancel", "/x:cancel"),
    ("/%2B62", "/+62"),
    ("/a%20b", "/a%20b"),
    ("/a%5b1%5d", "/a%5B1%5D"),
    ("/%c3%a9", "/%C3%A9"),
    ("/...", "/..."),
    ("/.well-known/x", "/.well-known/x"),
    ("/col%C2%B7legi", "/col%C2%B7legi"),
    ("/%E6%97%A5.pdf", "/%E6%97%A5.pdf"),
    ("/%E2%9D%A4%EF%B8%8F", "/%E2%9D%A4%EF%B8%8F"),
    ("/a?", "/a?"),
    ("/a??", "/a??"),
    ("/a?b?c", "/a?b?c"),
    ("/a?/../b//%2f;%zz", "/a?/../b//%2f;%zz"),
    ("/?", "/?"),
    ("/%61?%61", "/a?%61"),
    ("/a?u=http://x/", "/a?u=http://x/"),
    ("/a?b=c+d&e=%C3%A9", "/a?b=c+d&e=%C3%A9"),
];

#[test]
fn rejected_paths_give_400_and_close() {
    let upstream = Upstream::ok();
    let gateway = Gateway::all(upstream.addr);
    for path in rejected_paths() {
        let mut client = gateway.connect();
        client.send([b"GET ", &path[..], b" HTTP/1.1\r\nHost: api.test\r\n\r\n"].concat());
        let answer = client.response("GET");
        let name = String::from_utf8_lossy(&path[..path.len().min(40)]).into_owned();
        assert_eq!(answer.status, 400, "{name:?}");
        assert!(answer.body.is_empty(), "{name:?} {answer:?}");
        client.assert_closes();
    }
    for host in ["h", "other"] {
        let request = format!("GET http://h/a HTTP/1.1\r\nHost: {host}\r\n\r\n");
        assert_eq!(gateway.ask(request).status, 400);
    }
    let options = "OPTIONS * HTTP/1.1\r\nHost: api.test\r\n\r\n";
    assert_eq!(gateway.ask(options).status, 400);
    upstream.assert_untouched();
}

#[test]
fn accepted_targets_reach_the_upstream_in_one_form() {
    let upstream = Upstream::ok();
    let gateway = Gateway::all(upstream.addr);
    let longest = format!("/{}", "a".repeat(8191));
    let changed = [
        ("/admin#x", "/admin"),
        ("/a?q#f", "/a?q"),
        ("#x", "/"),
        ("/a b", "/a%20b"),
        ("/a\"b c", "/a%22b%20c"),
        ("/é b", "/%C3%A9%20b"),
        (&longest, &longest),
    ];
    let mut expected = Vec::new();
    for (sent, seen) in ACCEPTED.iter().chain(&changed) {
        let request = format!("GET {sent} HTTP/1.1\r\nHost: api.test\r\n\r\n");
        assert_eq!(gateway.ask(request).status, 200, "{sent}");
        expected.push(*seen);
    }
    let seen = upstream.requests();
    assert_eq!(
        seen.iter().map(|r| r.target()).collect::<Vec<_>>(),
        expected
    );
}

#[test]
fn http2_follows_the_same_path_rules() {
    let upstream = Upstream::ok();
    let gateway = Gateway::tls(upstream.addr);
    for path in rejected_paths() {
        let mut client = h2::Client::connect(gateway.addr);
        // The block is binary, so the path is put in as raw bytes.
        let fields = [
            (":method", "GET"),
            (":scheme", "https"),
            (":authority", "api.test"),
        ];
        let mut block = h2::block(&fields);
        let filler = "x".repeat(path.len());
        let last = h2::block(&[(":path", &filler)]);
        block.extend(&last[..last.len() - path.len()]);
        block.extend(&path);
        client.wire.send(h2::frame(h2::HEADERS, 5, 1, &block));
        let answer = client.finish(1);
        let good = answer.status() == Some(400) || answer.reset.is_some() || client.goaway;
        assert!(
            good,
            "{:?}: {answer:?}",
            String::from_utf8_lossy(&path[..path.len().min(40)])
        );
    }
    upstream.assert_untouched();

    let mut client = h2::Client::connect(gateway.addr);
    for (sent, _) in ACCEPTED {
        assert_eq!(
            client.ask(&h2::request("GET", sent)).status(),
            Some(200),
            "{sent}"
        );
    }
    let seen = upstream.requests();
    let targets: Vec<&str> = seen.iter().map(|r| r.target()).collect();
    assert_eq!(targets, ACCEPTED.map(|(_, seen)| seen));
    assert!(
        seen.iter().all(|r| r.all("host") == ["api.test"]),
        "{seen:?}"
    );
}

#[test]
fn bad_hosts_give_400() {
    let upstream = Upstream::ok();
    let gateway = Gateway::all(upstream.addr);
    let hosts = [
        "",
        "Host:\r\n",
        "Host: \r\n",
        "Host: a b\r\n",
        "Host: user@api.test\r\n",
        "Host: api.test@evil\r\n",
        "Host: api.test:\r\n",
        "Host: api.test:x\r\n",
        "Host: api.test:65536\r\n",
        "Host: api.test:123456\r\n",
        "Host: api.test..\r\n",
        "Host: .api.test\r\n",
        "Host: api%2etest\r\n",
        "Host: api.test/\r\n",
        "Host: http://api.test\r\n",
        "Host: api.test,api.test\r\n",
        "Host: api.test?\r\n",
        "Host: api.test#\r\n",
        "Host: \u{e9}.test\r\n",
        "Host: 127.1\r\n",
        "Host: [::1\r\n",
        "Host: api.test\r\nHost: api.test\r\n",
        "Host: api.test\r\nHost: other\r\n",
        "Host: api.test\r\nhost: \r\n",
        "Host: api.test\0\r\n",
    ];
    for version in ["1.1", "1.0"] {
        for host in hosts {
            let mut client = gateway.connect();
            let answer = client.ask(format!("GET / HTTP/{version}\r\n{host}\r\n"));
            assert_eq!(answer.status, 400, "{version} {host:?}");
            client.assert_closes();
        }
    }
    upstream.assert_untouched();
}

#[test]
fn http2_hosts() {
    let upstream = Upstream::ok();
    let gateway = Gateway::tls(upstream.addr);
    let base = [(":method", "GET"), (":scheme", "https"), (":path", "/")];
    let rejected: [&[(&str, &str)]; 6] = [
        &[],
        &[(":authority", "api.test"), ("host", "other.test")],
        &[(":authority", "")],
        &[(":authority", "user@api.test")],
        &[("host", "api.test"), ("host", "other.test")],
        &[(":authority", "api.test:x")],
    ];
    for hosts in rejected {
        // Pseudo headers come first.
        let (first, last): (Vec<_>, Vec<_>) = hosts.iter().partition(|(n, _)| n.starts_with(':'));
        let fields = [&base[..], &first, &last].concat();
        let mut client = h2::Client::connect(gateway.addr);
        let answer = client.ask(&fields);
        assert!(
            answer.status() == Some(400) || answer.reset.is_some(),
            "{hosts:?}: {answer:?}"
        );
        if hosts.len() == 2 && hosts[0].0 == ":authority" {
            assert_eq!(answer.status(), Some(400));
        }
    }
    upstream.assert_untouched();
    for host in ["api.test", "API.Test:8443", "api.test."] {
        let mut fields = base.to_vec();
        fields.insert(2, (":authority", host));
        let mut client = h2::Client::connect(gateway.addr);
        assert_eq!(client.ask(&fields).status(), Some(200), "{host}");
    }
}

#[test]
fn spelling_and_port_of_the_host_do_not_matter() {
    let upstream = Upstream::ok();
    let gateway = Gateway::all(upstream.addr);
    for host in [
        "api.test",
        "API.Test:8443",
        "api.test:1",
        "api.test.",
        "Api.Test.:443",
    ] {
        for version in ["1.1", "1.0"] {
            let answer = gateway.ask(format!("GET / HTTP/{version}\r\nHost: {host}\r\n\r\n"));
            assert_eq!(answer.status, 200, "{host} {version}");
        }
    }
}

fn routes() -> String {
    [
        route(
            "orders",
            "api.test",
            "exact",
            "/orders",
            "methods = [\"GET\", \"POST\"]",
        ),
        route(
            "items",
            "api.test",
            "prefix",
            "/items",
            "methods = [\"DELETE\"]",
        ),
        route("wide", "api.test", "prefix", "/w", ""),
        route(
            "deep",
            "api.test",
            "prefix",
            "/w/deep",
            "methods = [\"GET\"]",
        ),
    ]
    .concat()
}

/// Everything after the status except the date.
fn without_date(head: &[u8]) -> String {
    let head = String::from_utf8_lossy(head).into_owned();
    let lines = head
        .split("\r\n")
        .filter(|l| !l.to_ascii_lowercase().starts_with("date:"));
    lines.collect::<Vec<_>>().join("\n")
}

#[test]
fn all_unknown_routes_look_the_same() {
    let upstream = Upstream::ok();
    let gateway = Gateway::routes(upstream.addr, &routes());
    let mut seen = Vec::new();
    for (host, path) in [
        ("other.test", "/orders"),
        ("127.0.0.1", "/orders"),
        ("[::1]", "/orders"),
        ("sub.api.test", "/orders"),
        ("api.test", "/"),
        ("api.test", "/nothing"),
        ("api.test", "/orders/"),
        ("api.test", "/Orders"),
        ("api.test", "/orders.json"),
        ("api.test", "/orders/1"),
        ("api.test", "/ordersx"),
        ("api.test", "/ITEMS/1"),
        ("api.test", "/items.json"),
        ("api.test", "/w/Deep/x"),
        ("api.test", "/w/deep.json"),
        ("api.test", "/%6frders/"),
    ] {
        for method in ["GET", "PATCH", "get"] {
            let mut client = gateway.connect();
            client.send(format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\n\r\n"));
            let head = client.head().unwrap();
            client.assert_closes();
            seen.push(without_date(&head));
        }
    }
    assert!(seen[0].starts_with("HTTP/1.1 404 "), "{}", seen[0]);
    assert!(seen.iter().all(|s| *s == seen[0]), "{seen:#?}");
    gateway
        .ask("GET /none HTTP/1.1\r\nHost: api.test\r\n\r\n")
        .assert_own_answer(404);
    gateway
        .ask("HEAD /none HTTP/1.1\r\nHost: api.test\r\n\r\n")
        .assert_own_answer(404);
    upstream.assert_untouched();
}

#[test]
fn another_method_gives_405_with_the_route_methods() {
    let upstream = Upstream::ok();
    let gateway = Gateway::routes(upstream.addr, &routes());
    let every = "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS";
    for (method, path, allow) in [
        ("DELETE", "/orders", "GET, POST"),
        ("HEAD", "/orders", "GET, POST"),
        ("OPTIONS", "/orders", "GET, POST"),
        ("get", "/orders", "GET, POST"),
        ("Get", "/orders", "GET, POST"),
        ("GETT", "/orders", "GET, POST"),
        ("TRACE", "/orders", "GET, POST"),
        ("GET", "/items/7", "DELETE"),
        ("POST", "/w/deep/x", "GET"),
        ("PROPFIND", "/w/x", every),
        ("PRI", "/w/x", every),
    ] {
        let mut client = gateway.connect();
        let answer = client.ask(format!(
            "{method} {path} HTTP/1.1\r\nHost: api.test\r\n\r\n"
        ));
        answer.assert_own_answer(405);
        assert_eq!(
            sorted(&answer.all("allow")),
            sorted(&[allow]),
            "{method} {path}"
        );
        client.assert_closes();
    }
    // Pingora answers CONNECT itself.
    let connect = gateway.ask("CONNECT api.test:443 HTTP/1.1\r\nHost: api.test:443\r\n\r\n");
    assert_eq!(connect.status, 405);
    upstream.assert_untouched();
}

fn sorted(values: &[&str]) -> Vec<String> {
    let mut all: Vec<String> = values
        .iter()
        .flat_map(|v| v.split(','))
        .map(|v| v.trim().to_owned())
        .collect();
    all.sort();
    all
}

#[test]
fn http2_gateway_answers() {
    let upstream = Upstream::ok();
    let gateway = Gateway::tls_routes(upstream.addr, &routes());
    for (method, path, status) in [
        ("GET", "/none", 404),
        ("GET", "/Orders", 404),
        ("DELETE", "/orders", 405),
        ("get", "/orders", 405),
        ("GET", "/a//b", 400),
    ] {
        let contacts = upstream.connections();
        let mut client = h2::Client::connect(gateway.addr);
        let answer = client.ask(&h2::request(method, path));
        assert_eq!(answer.status(), Some(status), "{method} {path}");
        assert!(
            answer.data.is_empty() && answer.reset.is_none(),
            "{answer:?}"
        );
        assert_eq!(upstream.connections(), contacts);
        // Only the stream ends, the connection still works.
        assert_eq!(
            client.ask(&h2::request("GET", "/orders")).status(),
            Some(200)
        );
    }
}

#[test]
fn http1_over_tls_routes_too() {
    let upstream = Upstream::ok();
    let gateway = Gateway::tls_routes(upstream.addr, ALL);
    let mut client = Wire::tls(gateway.addr, b"\x08http/1.1");
    for _ in 0..3 {
        let answer = client.ask("GET /%61?x HTTP/1.1\r\nHost: api.test\r\n\r\n");
        assert_eq!((answer.status, &answer.body[..]), (200, &b"ok"[..]));
    }
    assert!(upstream.requests().iter().all(|r| r.target() == "/a?x"));
}
