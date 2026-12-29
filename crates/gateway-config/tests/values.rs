//! Every value: defaults, bounds and rejections.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code: a panic is a failed test"
)]

mod common;

use std::time::Duration;

use common::{ROUTE, UPSTREAM, invalid, rejects, replaced, valid, with, with_routes};
use gateway_config::{Limits, Lookup, Protocol, Snapshot, Timeouts, Transport};
use gateway_core::{CanonicalHost, CanonicalPath};

/// Upstream lines after the name in place of the usual ones.
fn with_upstream(lines: &str) -> String {
    replaced("address = '10.0.0.1:80'\nplaintext = true", lines)
}

fn upstream_of(snapshot: &Snapshot) -> &gateway_config::Upstream {
    let host = CanonicalHost::parse(b"h").unwrap();
    match snapshot.route(&host, "GET", &CanonicalPath::parse(b"/").unwrap()) {
        Lookup::Route(route) => &route.upstream,
        other => panic!("{other:?}"),
    }
}

#[test]
fn defaults() {
    let snapshot = valid(&with(""));
    let limits = snapshot.limits();
    assert_eq!(limits.max_header_bytes, 32_768);
    assert_eq!(limits.max_header_count, 100);
    assert_eq!(limits.max_body_bytes, 10_485_760);
    let timeouts = snapshot.timeouts();
    let seconds = Duration::from_secs;
    assert_eq!(timeouts.client_read, seconds(30));
    assert_eq!(timeouts.client_write, seconds(30));
    assert_eq!(timeouts.client_keepalive, seconds(60));
    assert_eq!(timeouts.upstream_connect, seconds(5));
    assert_eq!(timeouts.upstream_read, seconds(60));
    assert_eq!(timeouts.upstream_write, seconds(60));
    assert_eq!(timeouts.upstream_idle, seconds(60));
    assert_eq!(timeouts.request_total, seconds(300));
    assert_eq!(timeouts.upgrade_idle, seconds(3600));
    assert_eq!(timeouts.shutdown, seconds(30));
    assert_eq!(upstream_of(&snapshot).protocol, Protocol::Http1);
    let snapshot = valid(&with_upstream(
        "address = '10.0.0.1:443'\ntls = { server_name = 'n' }",
    ));
    let Transport::Tls(tls) = &upstream_of(&snapshot).transport else {
        panic!("no TLS");
    };
    assert_eq!(tls.ca_file, None);
}

#[test]
fn numbers_have_bounds() {
    type Read = fn(&Snapshot) -> u128;
    let rows: [(&str, &str, u64, u64, Read); 13] = [
        ("limits", "max_header_bytes", 1024, 262_144, |s| {
            s.limits().max_header_bytes as u128
        }),
        ("limits", "max_header_count", 1, 256, |s| {
            s.limits().max_header_count as u128
        }),
        ("limits", "max_body_bytes", 1, 1_099_511_627_776, |s| {
            s.limits().max_body_bytes.into()
        }),
        ("timeouts", "client_read_ms", 100, 600_000, |s| {
            s.timeouts().client_read.as_millis()
        }),
        ("timeouts", "client_write_ms", 100, 600_000, |s| {
            s.timeouts().client_write.as_millis()
        }),
        ("timeouts", "client_keepalive_s", 1, 3600, |s| {
            s.timeouts().client_keepalive.as_secs().into()
        }),
        ("timeouts", "upstream_connect_ms", 100, 60_000, |s| {
            s.timeouts().upstream_connect.as_millis()
        }),
        ("timeouts", "upstream_read_ms", 100, 3_600_000, |s| {
            s.timeouts().upstream_read.as_millis()
        }),
        ("timeouts", "upstream_write_ms", 100, 3_600_000, |s| {
            s.timeouts().upstream_write.as_millis()
        }),
        ("timeouts", "upstream_idle_ms", 100, 3_600_000, |s| {
            s.timeouts().upstream_idle.as_millis()
        }),
        ("timeouts", "request_total_ms", 1000, 86_400_000, |s| {
            s.timeouts().request_total.as_millis()
        }),
        ("timeouts", "upgrade_idle_ms", 1000, 86_400_000, |s| {
            s.timeouts().upgrade_idle.as_millis()
        }),
        ("timeouts", "shutdown_s", 1, 3600, |s| {
            s.timeouts().shutdown.as_secs().into()
        }),
    ];
    for (table, field, min, max, read) in rows {
        // The lowest `upgrade_idle_ms` is below the default `client_read_ms`.
        let other = if field == "upgrade_idle_ms" {
            "client_read_ms = 100\n"
        } else {
            ""
        };
        for value in [min, max] {
            let snapshot = valid(&with(&format!("[{table}]\n{other}{field} = {value}\n")));
            assert_eq!(read(&snapshot), value.into(), "{field}");
        }
        let expected = format!("expected a number from {min} to {max}");
        for value in [min - 1, max + 1] {
            rejects(
                &with(&format!("[{table}]\n{other}{field} = §{value}\n")),
                &[&expected],
            );
        }
        rejects(
            &with(&format!("[{table}]\n{other}{field} = §-1\n")),
            &[&expected],
        );
    }
}

#[test]
fn request_total_may_be_below_other_timeouts() {
    let source =
        "[timeouts]\nrequest_total_ms = 1000\nclient_read_ms = 2000\nupstream_read_ms = 2000\n";
    valid(&with(source));
}

#[test]
fn every_spelling_of_an_integer_is_accepted() {
    for value in ["1024", "0x400", "1_024", "0o2000", "0b100_0000_0000"] {
        let snapshot = valid(&with(&format!("[limits]\nmax_header_bytes = {value}\n")));
        assert_eq!(snapshot.limits().max_header_bytes, 1024, "{value}");
    }
}

#[test]
fn multicast_and_reserved_addresses_cannot_listen() {
    for address in [
        "223.255.255.255:80",
        "0.0.0.0:80",
        "[::]:80",
        "[feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:80",
        "[::ffff:223.255.255.255]:80",
    ] {
        valid(&replaced("0.0.0.0:80", address));
    }
    for address in [
        "224.0.0.0:80",
        "224.0.0.1:80",
        "239.255.255.255:80",
        "240.0.0.1:80",
        "255.255.255.255:80",
        "[ff00::]:80",
        "[ff02::1]:80",
        "[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:80",
        "[::ffff:224.0.0.1]:80",
    ] {
        rejects(
            &replaced("'0.0.0.0:80'", &format!("§'{address}'")),
            &["cannot be a listener"],
        );
    }
}

#[test]
fn upgrade_idle_is_not_below_client_read() {
    let timeouts = |read, idle| {
        with(&format!(
            "[timeouts]\nclient_read_ms = {read}\nupgrade_idle_ms = {idle}\n"
        ))
    };
    valid(&timeouts(2000, "2000"));
    rejects(&timeouts(2000, "§1999"), &["must not be below"]);
}

#[test]
fn listeners() {
    for address in ["0.0.0.0:1", "127.0.0.1:65535", "[::]:443", "[fe80::1]:443"] {
        valid(&replaced("0.0.0.0:80", address));
    }
    for address in [
        "0.0.0.0:0",
        "[::]:0",
        "0.0.0.0",
        "0.0.0.0:",
        "0.0.0.0:65536",
        "0.0.0.0:080",
        "::1:80",
        "[fe80::1%2]:80",
        "[fe80::1%0]:80",
        "localhost:80",
        "127.1:80",
        "0177.0.0.1:80",
        " 1.2.3.4:80",
        "",
    ] {
        rejects(
            &replaced("'0.0.0.0:80'", &format!("§'{address}'")),
            &["expected an IP address"],
        );
    }
    rejects(
        &format!("version = 1\nlisteners = §[]\n{UPSTREAM}{ROUTE}"),
        &["exactly 1 listener"],
    );
    rejects(
        &with("§[[listeners]]\naddress = '0.0.0.0:81'\nplaintext = true\n"),
        &["exactly 1 listener"],
    );
}

#[test]
fn either_tls_or_plaintext_is_required() {
    let listener_tls = "tls = { certificate = '/c', private_key = { file = '/k' } }";
    let upstream_tls = "tls = { server_name = 'n' }";
    for (table, address, tls) in [
        ("[[listeners]]", "'0.0.0.0:80'", listener_tls),
        ("[[upstreams]]", "'10.0.0.1:80'", upstream_tls),
    ] {
        let source = |lines: &str| {
            replaced(
                &format!("{address}\nplaintext = true"),
                &format!("{address}\n{lines}"),
            )
        };
        valid(&source("plaintext = true"));
        valid(&source(tls));
        rejects(
            &source("").replacen(table, &format!("§{table}"), 1),
            &["either `tls` or"],
        );
        rejects(
            &source(&format!("{tls}\nplaintext = §true")),
            &["exclude each other"],
        );
        rejects(&source("plaintext = §false"), &["can only be `true`"]);
        rejects(
            &source(&format!("{tls}\nplaintext = §false")),
            &["can only be `true`"],
        );
    }
}

#[test]
fn file_paths() {
    let long = |len: usize| format!("/{}", "a".repeat(len - 1));
    type Source = fn(&str) -> String;
    let places: [Source; 3] = [
        |path| {
            replaced(
                "plaintext = true",
                &format!("tls = {{ certificate = {path}, private_key = {{ file = '/k' }} }}"),
            )
        },
        |path| {
            replaced(
                "plaintext = true",
                &format!("tls = {{ certificate = '/c', private_key = {{ file = {path} }} }}"),
            )
        },
        |path| {
            with_upstream(&format!(
                "address = '10.0.0.1:80'\ntls = {{ server_name = 'n', ca_file = {path} }}"
            ))
        },
    ];
    for source in places {
        for path in ["/", "/a b/é.pem", &long(4096)] {
            valid(&source(&format!("'{path}'")));
        }
        for path in [
            "",
            "a",
            "./a",
            "C:\\\\a",
            "/a\\nb",
            "/a\\u0000",
            "/a\\u0085",
            &long(4097),
        ] {
            rejects(
                &source(&format!("§\"{path}\"")),
                &["expected an absolute file path"],
            );
        }
    }
}

#[test]
fn names() {
    let longest = "a".repeat(63);
    let too_long = "a".repeat(64);
    for name in ["a", "0", "a-", "a-0", &longest] {
        valid(
            &with("")
                .replace("'u'", &format!("'{name}'"))
                .replace("'r'", &format!("'{name}'")),
        );
    }
    for name in ["", "-a", "A", "a_b", "a.b", "é", "a b", &too_long] {
        rejects(
            &replaced("name = 'r'", &format!("name = §'{name}'")),
            &["expected a name"],
        );
        rejects(
            &with("").replace("'u'", &format!("§'{name}'")),
            &["expected a name"; 2],
        );
    }
    rejects(
        &with(&UPSTREAM.replace("'u'", "§'u'")),
        &["upstream `u` is already defined on line 6"],
    );
    let second = ROUTE.replace("'r'", "§'r'").replace("'h'", "'i'");
    rejects(&with(&second), &["route `r` is already defined on line 10"]);
    rejects(
        &replaced("upstream = 'u'", "upstream = §'v'"),
        &["there is no upstream `v`"],
    );
}

/// Unused upstreams are allowed.
#[test]
fn number_of_upstreams() {
    let upstreams = |count: usize| -> String {
        (0..count)
            .map(|index| UPSTREAM.replace("'u'", &format!("'u{index}'")))
            .collect()
    };
    valid(&with(&upstreams(999)));
    let errors = invalid(&with(&upstreams(1000)));
    assert_eq!(errors.as_slice().len(), 1);
    assert_eq!(
        errors.as_slice()[0].message(),
        "expected 1 to 1000 upstreams"
    );
    let source = with("")
        .replace(UPSTREAM, "")
        .replace("version = 1", "version = 1\nupstreams = §[]");
    rejects(
        &source.replace("'u'", "§'u'"),
        &["expected 1 to 1000 upstreams", "no upstream"],
    );
}

/// Address and the class it needs. `Err` for an address that is never accepted.
#[test]
fn every_row_of_the_address_table() {
    const FREE: Result<Option<&str>, &str> = Ok(None);
    const LOOPBACK: Result<Option<&str>, &str> = Ok(Some("loopback"));
    const LINK_LOCAL: Result<Option<&str>, &str> = Ok(Some("link-local"));
    const METADATA: Result<Option<&str>, &str> = Ok(Some("metadata"));
    const NEVER: Result<Option<&str>, &str> = Err("cannot be an upstream");
    const EMBEDDED: Result<Option<&str>, &str> = Err("write the IPv4 address");
    let rows = [
        ("0.0.0.0", NEVER),
        ("0.255.255.255", NEVER),
        ("1.0.0.0", FREE),
        ("10.0.0.1", FREE),
        ("172.16.0.1", FREE),
        ("192.168.0.1", FREE),
        ("100.100.100.199", FREE),
        ("100.100.100.200", METADATA),
        ("100.100.100.201", FREE),
        ("126.255.255.255", FREE),
        ("127.0.0.0", LOOPBACK),
        ("127.255.255.255", LOOPBACK),
        ("128.0.0.0", FREE),
        ("168.63.129.15", FREE),
        ("168.63.129.16", METADATA),
        ("168.63.129.17", FREE),
        ("169.253.255.255", FREE),
        ("169.254.0.0", LINK_LOCAL),
        ("169.254.42.41", LINK_LOCAL),
        ("169.254.42.42", METADATA),
        ("169.254.42.43", LINK_LOCAL),
        ("169.254.169.251", LINK_LOCAL),
        ("169.254.169.252", METADATA),
        ("169.254.169.253", LINK_LOCAL),
        ("169.254.169.254", METADATA),
        ("169.254.169.255", LINK_LOCAL),
        ("169.254.170.1", LINK_LOCAL),
        ("169.254.170.2", METADATA),
        ("169.254.170.3", LINK_LOCAL),
        ("169.254.170.22", LINK_LOCAL),
        ("169.254.170.23", METADATA),
        ("169.254.170.24", LINK_LOCAL),
        ("169.254.255.255", LINK_LOCAL),
        ("169.255.0.0", FREE),
        ("192.0.0.191", FREE),
        ("192.0.0.192", METADATA),
        ("192.0.0.193", FREE),
        ("223.255.255.255", FREE),
        ("224.0.0.0", NEVER),
        ("239.255.255.255", NEVER),
        ("240.0.0.0", NEVER),
        ("255.255.255.255", NEVER),
        ("::", NEVER),
        ("::1", LOOPBACK),
        ("::2", EMBEDDED),
        ("::ffff:ffff", EMBEDDED),
        ("::1:0:0", FREE),
        ("::fffe:ffff:ffff", FREE),
        ("::ffff:0:0", EMBEDDED),
        ("::ffff:127.0.0.1", EMBEDDED),
        ("::ffff:ffff:ffff", EMBEDDED),
        ("::1:0:0:0", FREE),
        ("::fffe:ffff:ffff:ffff", FREE),
        ("::ffff:0:0:0", EMBEDDED),
        ("::ffff:0:7f00:1", EMBEDDED),
        ("::ffff:0:169.254.169.254", EMBEDDED),
        ("::ffff:0:ffff:ffff", EMBEDDED),
        ("::ffff:1:0:0", FREE),
        ("fd00::5efd:ffff:ffff", FREE),
        ("fd00::5efe:0:0", EMBEDDED),
        ("fd00::5efe:169.254.169.254", EMBEDDED),
        ("fd00::5efe:ffff:ffff", EMBEDDED),
        ("fd00::5eff:0:0", FREE),
        ("fd00::1:5efe:7f00:1", FREE),
        ("fd00::1ff:5efe:7f00:1", FREE),
        ("fd00::200:5efd:ffff:ffff", FREE),
        ("fd00::200:5efe:0:0", EMBEDDED),
        ("2003:1:2:3:200:5efe:127.0.0.1", EMBEDDED),
        ("fd00::200:5efe:ffff:ffff", EMBEDDED),
        ("fd00::200:5eff:0:0", FREE),
        ("fd00::201:5efe:7f00:1", FREE),
        ("64:ff9a:ffff:ffff:ffff:ffff:ffff:ffff", FREE),
        ("64:ff9b::", EMBEDDED),
        ("64:ff9b::ffff:ffff", EMBEDDED),
        ("64:ff9b::1:0:0", FREE),
        ("64:ff9b:0:ffff:ffff:ffff:ffff:ffff", FREE),
        ("64:ff9b:1::", EMBEDDED),
        ("64:ff9b:1:ffff:ffff:ffff:ffff:ffff", EMBEDDED),
        ("64:ff9b:2::", FREE),
        ("2000:ffff:ffff:ffff:ffff:ffff:ffff:ffff", FREE),
        ("2001::", EMBEDDED),
        ("2001:0:ffff:ffff:ffff:ffff:ffff:ffff", EMBEDDED),
        ("2001:1::", FREE),
        ("2001:ffff:ffff:ffff:ffff:ffff:ffff:ffff", FREE),
        ("2002::", EMBEDDED),
        ("2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff", EMBEDDED),
        ("2003::", FREE),
        ("fd00:42::41", FREE),
        ("fd00:42::42", METADATA),
        ("fd00:42::43", FREE),
        ("fd00:c1::a9fe:a9fd", FREE),
        ("fd00:c1::a9fe:a9fe", METADATA),
        ("fd00:c1::a9fe:a9ff", FREE),
        ("fd00:ec2::22", FREE),
        ("fd00:ec2::23", METADATA),
        ("fd00:ec2::24", FREE),
        ("fd00:ec2::253", FREE),
        ("fd00:ec2::254", METADATA),
        ("fd00:ec2::255", FREE),
        ("fd20:ce::253", FREE),
        ("fd20:ce::254", METADATA),
        ("fd20:ce::255", FREE),
        ("fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff", FREE),
        ("fe80::", NEVER),
        ("febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff", NEVER),
        ("fec0::", FREE),
        ("feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", FREE),
        ("ff00::", NEVER),
        ("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", NEVER),
    ];
    for (address, expected) in rows {
        let address = if address.contains(':') {
            format!("[{address}]:80")
        } else {
            format!("{address}:80")
        };
        let source = |classes: &str, mark: &str| {
            with_upstream(&format!(
                "address = {mark}'{address}'\nplaintext = true\nallow_address_classes = [{classes}]"
            ))
        };
        match expected {
            Err(message) => {
                rejects(&source("", "§"), &[message]);
                rejects(
                    &source("'loopback', 'link-local', 'metadata'", "§"),
                    &[message],
                );
            }
            Ok(needed) => {
                match needed {
                    None => drop(valid(&source("", ""))),
                    Some(_) => rejects(&source("", "§"), &["this address needs"]),
                }
                for class in ["loopback", "link-local", "metadata"] {
                    if needed == Some(class) {
                        valid(&source(&format!("'{class}'"), ""));
                    } else {
                        let errors = invalid(&source(&format!("'{class}'"), "")).to_string();
                        assert!(errors.contains("not in this class"), "{address} {errors}");
                    }
                }
            }
        }
    }
}

#[test]
fn address_classes_and_formats() {
    let source = |address: &str, classes: &str| {
        with_upstream(&format!(
            "address = {address}\nplaintext = true\nallow_address_classes = [{classes}]"
        ))
    };
    rejects(
        &source("'127.0.0.1:80'", "'loopback', §'loopback'"),
        &["listed twice"],
    );
    rejects(
        &source("'127.0.0.1:80'", "'loopback', §'metadata'"),
        &["not in this class"],
    );
    rejects(
        &source("'10.0.0.1:80'", "§'private'"),
        &["not in this class"],
    );
    for address in [
        "localhost:80",
        "example.com:80",
        "127.1:80",
        "0177.0.0.1:80",
        "2130706433:80",
        "0x7f000001:80",
        "10.0.0.1:0",
        "10.0.0.1:00",
        "10.0.0.1",
        "10.0.0.1:65536",
        "[fe80::1%2]:80",
        "[2003::1%0]:80",
        "[2003::1]:0",
        "2003::1:80",
    ] {
        rejects(
            &source(&format!("§'{address}'"), ""),
            &["expected an IP address"],
        );
    }
}

#[test]
fn upstream_tls_and_protocol() {
    let tls = |name: &str| {
        with_upstream(&format!(
            "address = '10.0.0.1:80'\ntls = {{ server_name = {name} }}"
        ))
    };
    valid(&tls("'orders.internal.example'"));
    for name in [
        "",
        "10.0.0.1",
        "[2001:db8::1]",
        "Orders.example",
        "orders.example.",
        "orders:443",
        "a_b.example.com",
        "a.b_c.example.com",
        "example.co_m",
        "a..b",
        "é",
    ] {
        rejects(&tls(&format!("§'{name}'")), &["expected a DNS name"]);
    }

    let http2 = valid(&with_upstream(
        "address = '10.0.0.1:80'\nprotocol = 'http2'\ntls = { server_name = 'n' }",
    ));
    assert_eq!(upstream_of(&http2).protocol, Protocol::Http2);
    rejects(
        &with_upstream("address = '10.0.0.1:80'\nprotocol = §'http2'\nplaintext = true"),
        &["`http2` needs `tls`"],
    );
    rejects(
        &with_upstream("address = '10.0.0.1:80'\nprotocol = §'h2c'\nplaintext = true"),
        &["expected `http1` or `http2`"],
    );
}

#[test]
fn hosts_must_be_canonical() {
    for (host, form) in [
        ("API.Example.com", "api.example.com"),
        ("api.example.com.", "api.example.com"),
        ("api.example.com:8443", "api.example.com"),
        ("[2001:DB8:0:0::1]", "[2001:db8::1]"),
    ] {
        let expected = format!("host must be written as `{form}`");
        rejects(&replaced("['h']", &format!("[§'{host}']")), &[&expected]);
        valid(&replaced("'h'", &format!("'{form}'")));
    }
    for host in ["", "*", "*.example.com", "a..b", "127.1", "é.com", "[::1"] {
        rejects(&replaced("['h']", &format!("[§'{host}']")), &["host "]);
    }
}

#[test]
fn number_of_hosts() {
    let hosts =
        |count: usize| -> Vec<String> { (0..count).map(|index| format!("'h{index}'")).collect() };
    valid(&replaced("['h']", &format!("[{}]", hosts(16).join(", "))));
    let list = format!("[{}, §'h16']", hosts(16).join(", "));
    rejects(&replaced("['h']", &list), &["expected 1 to 16 hosts"]);
    rejects(&replaced("['h']", "§[]"), &["expected 1 to 16 hosts"]);
    rejects(
        &replaced("['h']", "['h', §'h']"),
        &["host `h` is listed twice"],
    );
}

#[test]
fn route_paths() {
    let path = |path: &str| replaced("path = '/'", &format!("path = {path}"));
    valid(&path("'/%C3%A9'"));
    valid(&path(&format!("'/{}'", "a".repeat(1023))));
    rejects(
        &path(&format!("§'/{}'", "a".repeat(1024))),
        &["longer than 1024 bytes"],
    );
    for (text, message) in [
        ("/%61dmin", "path must be written as `/admin`"),
        ("/%c3%a9", "path must be written as `/%C3%A9`"),
        ("", "path is empty"),
        ("admin", "does not start with a slash"),
        ("/a//b", "empty segment"),
        ("/a/../b", "dot segment"),
        ("/é", "must be percent-encoded"),
        ("/admin/", "must not end with a slash"),
    ] {
        rejects(&path(&format!("§'{text}'")), &[message]);
    }
    valid(&path("'/admin/'").replace("'prefix'", "'exact'"));
    rejects(
        &replaced("'prefix'", "§'Exact'"),
        &["expected `exact` or `prefix`"],
    );
}

#[test]
fn methods_and_upgrade() {
    let letters: Vec<_> = ('A'..='P').map(|letter| format!("'{letter}'")).collect();
    valid(&with(&format!("methods = [{}]\n", letters.join(", "))));
    let list = format!("methods = [{}, §'Q']\n", letters.join(", "));
    rejects(&with(&list), &["expected 1 to 16 methods"]);
    rejects(&with("methods = §[]\n"), &["expected 1 to 16 methods"]);
    valid(&with(&format!(
        "methods = ['{}', 'M-SEARCH']\n",
        "A".repeat(32)
    )));
    let long = "A".repeat(33);
    for (method, message) in [
        ("get", "expected a method"),
        ("", "expected a method"),
        ("G T", "expected a method"),
        (&long, "expected a method"),
        ("CONNECT", "not supported"),
        ("TRACE", "not supported"),
        ("GET", "listed twice"),
    ] {
        rejects(
            &with(&format!("methods = ['GET', §'{method}']\n")),
            &[message],
        );
    }

    valid(&with("upgrade = true\n"));
    valid(&with("upgrade = false\nmethods = ['POST']\n"));
    rejects(
        &with("upgrade = §true\nmethods = ['POST']\n"),
        &["needs `GET`"],
    );
    let http2 =
        with_upstream("address = '10.0.0.1:80'\nprotocol = 'http2'\ntls = { server_name = 'n' }");
    valid(&http2);
    rejects(
        &format!("{http2}upgrade = §true\n"),
        &["needs an `http1` upstream"],
    );
}

#[test]
fn number_of_routes() {
    let routes = |count: usize, per_host: usize| -> String {
        let route = |index| {
            let host = index / per_host;
            format!(
                "{{name='r{index}',hosts=['h{host}'],match='exact',path='/{index}',upstream='u'}},"
            )
        };
        (0..count).map(route).collect()
    };
    // Upstreams come first because `routes` is not a table header here.
    let source = |routes: &str| {
        let (version, tables) = with_routes("")
            .split_once('\n')
            .map(|(a, b)| (a.to_owned(), b.to_owned()))
            .unwrap();
        format!("{version}\nroutes = [{routes}]\n{tables}")
    };
    valid(&source(&routes(10_000, 1000)));
    let errors = invalid(&source(&routes(10_001, 1000)));
    assert_eq!(errors.as_slice().len(), 1);
    assert_eq!(errors.as_slice()[0].message(), "expected 1 to 10000 routes");
    let errors = invalid(&source(&routes(1005, 2000)));
    assert_eq!(errors.as_slice().len(), 1);
    assert_eq!(
        errors.as_slice()[0].message(),
        "this host has more than 1000 routes"
    );
    rejects(
        &source("").replace("[]", "§[]"),
        &["expected 1 to 10000 routes"],
    );
}

#[test]
fn default_values_are_those_of_a_file_without_the_tables() {
    let snapshot = valid(&with(""));
    assert_eq!(snapshot.limits(), &Limits::default());
    assert_eq!(snapshot.timeouts(), &Timeouts::default());
}

#[test]
fn routes_are_listed_once_for_each_host() {
    let route = |name: &str, hosts: &str, path: &str| {
        format!(
            "[[routes]]\nname = '{name}'\nhosts = [{hosts}]\nmatch = 'exact'\npath = '{path}'\nupstream = 'u'\n"
        )
    };
    let routes =
        route("one", "'b.example'", "/one") + &route("two", "'b.example', 'a.example'", "/2");
    let snapshot = valid(&with_routes(&routes));
    let names: Vec<_> = snapshot.routes().map(|route| route.name.as_str()).collect();
    assert_eq!(names, ["two", "one", "two"]);
}

#[test]
fn configured_headers_are_noticed_in_each_list() {
    for (extra, expected) in [
        ("", false),
        ("[headers]\nreject = []\nremove = []\nallow = []\n", false),
        ("[headers]\nreject = ['X-A']\n", true),
        ("[headers]\nremove = ['X-A']\n", true),
        ("[headers]\nallow = ['x_a']\n", true),
    ] {
        assert_eq!(
            valid(&with(extra)).has_configured_headers(),
            expected,
            "{extra}"
        );
    }
}
