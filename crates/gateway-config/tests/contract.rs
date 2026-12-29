//! QA checks for IGW-005, written from `docs/architecture/configuration.md` and
//! `docs/architecture/path-normalisation.md`, not from the implementation. The oracles for hosts,
//! addresses, routing and headers are separate versions of the documents' rules.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::string_slice,
    clippy::panic,
    reason = "test code: a panic is a failed test"
)]

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use gateway_config::{
    ConfigErrors, HeaderAction, Lookup, NoRoute, Protocol, Snapshot, compile, load,
};
use gateway_core::{CanonicalHost, CanonicalPath};
use proptest::prelude::*;

const LISTENER: &str = "[[listeners]]\naddress = '0.0.0.0:80'\nplaintext = true\n";
const UPSTREAM: &str = "[[upstreams]]\nname = 'u'\naddress = '10.0.0.1:80'\nplaintext = true\n";
const ROUTE: &str =
    "[[routes]]\nname = 'r'\nhosts = ['h']\nmatch = 'prefix'\npath = '/'\nupstream = 'u'\n";

fn file(listener: &str, upstreams: &str, routes: &str, rest: &str) -> String {
    format!("version = 1\n{listener}{upstreams}{routes}{rest}")
}

fn with(rest: &str) -> String {
    file(LISTENER, UPSTREAM, ROUTE, rest)
}

fn route(name: &str, host: &str, kind: &str, path: &str, rest: &str) -> String {
    format!(
        "[[routes]]\nname = '{name}'\nhosts = ['{host}']\nmatch = '{kind}'\npath = '{path}'\nupstream = 'u'\n{rest}\n"
    )
}

fn ok(source: &str) -> Snapshot {
    compile(source.as_bytes()).unwrap_or_else(|e| panic!("{e}\n---\n{source}"))
}

fn err(source: &str) -> ConfigErrors {
    match compile(source.as_bytes()) {
        Ok(_) => panic!("accepted:\n{source}"),
        Err(errors) => errors,
    }
}

/// Line and column in characters, from 1, of the only occurrence of `needle`.
fn position(source: &str, needle: &str) -> (usize, usize) {
    assert_eq!(source.matches(needle).count(), 1, "{needle}");
    let source = source.strip_prefix('\u{FEFF}').unwrap_or(source);
    let before = &source[..source.find(needle).unwrap()];
    let line = before.matches('\n').count() + 1;
    let column = before.rsplit('\n').next().unwrap().chars().count() + 1;
    (line, column)
}

fn places(errors: &ConfigErrors) -> Vec<(usize, usize)> {
    let all = errors.as_slice();
    all.iter().map(|e| (e.line(), e.column())).collect()
}

/// Exactly one error, at `needle`.
fn err_at(source: &str, needle: &str) -> String {
    let errors = err(source);
    assert_eq!(
        places(&errors),
        [position(source, needle)],
        "{errors}\n---\n{source}"
    );
    errors.to_string()
}

fn seen<'s>(snapshot: &'s Snapshot, host: &str, method: &str, path: &str) -> Lookup<'s> {
    let host = CanonicalHost::parse(host.as_bytes()).unwrap();
    let path = CanonicalPath::parse(path.as_bytes()).unwrap();
    snapshot.route(&host, method, &path)
}

fn name_of(lookup: Lookup<'_>) -> Result<String, NoRoute> {
    match lookup {
        Lookup::Route(route) => Ok(route.name.clone()),
        Lookup::MethodNotAllowed(route) => Ok(format!("405 {}", route.name)),
        Lookup::NoRoute(reason) => Err(reason),
    }
}

// ---------------------------------------------------------------- numbers

type Number = (
    &'static str,
    &'static str,
    u64,
    u64,
    u64,
    fn(&Snapshot) -> u64,
);

const NUMBERS: &[Number] = &[
    ("limits", "max_header_bytes", 32768, 1024, 262_144, |s| {
        s.limits().max_header_bytes as u64
    }),
    ("limits", "max_header_count", 100, 1, 256, |s| {
        s.limits().max_header_count as u64
    }),
    (
        "limits",
        "max_body_bytes",
        10_485_760,
        1,
        1_099_511_627_776,
        |s| s.limits().max_body_bytes,
    ),
    ("timeouts", "client_read_ms", 30_000, 100, 600_000, |s| {
        ms(s.timeouts().client_read)
    }),
    ("timeouts", "client_write_ms", 30_000, 100, 600_000, |s| {
        ms(s.timeouts().client_write)
    }),
    ("timeouts", "client_keepalive_s", 60, 1, 3600, |s| {
        s.timeouts().client_keepalive.as_secs()
    }),
    ("timeouts", "upstream_connect_ms", 5000, 100, 60_000, |s| {
        ms(s.timeouts().upstream_connect)
    }),
    (
        "timeouts",
        "upstream_read_ms",
        60_000,
        100,
        3_600_000,
        |s| ms(s.timeouts().upstream_read),
    ),
    (
        "timeouts",
        "upstream_write_ms",
        60_000,
        100,
        3_600_000,
        |s| ms(s.timeouts().upstream_write),
    ),
    (
        "timeouts",
        "upstream_idle_ms",
        60_000,
        100,
        3_600_000,
        |s| ms(s.timeouts().upstream_idle),
    ),
    (
        "timeouts",
        "upgrade_idle_ms",
        3_600_000,
        1000,
        86_400_000,
        |s| ms(s.timeouts().upgrade_idle),
    ),
    (
        "timeouts",
        "request_total_ms",
        300_000,
        1000,
        86_400_000,
        |s| ms(s.timeouts().request_total),
    ),
    ("timeouts", "shutdown_s", 30, 1, 3600, |s| {
        s.timeouts().shutdown.as_secs()
    }),
];

fn ms(duration: Duration) -> u64 {
    duration.as_millis() as u64
}

#[test]
fn numbers_default_and_bounds() {
    for (table, key, default, low, high, get) in NUMBERS {
        // The lowest upgrade_idle_ms needs a client_read_ms that is not above it.
        let extra = if *key == "upgrade_idle_ms" {
            "client_read_ms = 100\n"
        } else {
            ""
        };
        let source = |value: &str| with(&format!("[{table}]\n{extra}{key} = {value}\n"));
        for text in [with(""), with(&format!("[{table}]\n"))] {
            assert_eq!(get(&ok(&text)), *default, "{key}");
        }
        for value in [*low, *low + 1, *high - 1, *high] {
            assert_eq!(get(&ok(&source(&value.to_string()))), value, "{key}");
        }
        let outside = [
            (low - 1).to_string(),
            (high + 1).to_string(),
            "-1".into(),
            i64::MIN.to_string(),
            i64::MAX.to_string(),
            // Would wrap to a valid number in 32 or 64 bits.
            (u64::from(u32::MAX) + 1 + low).to_string(),
            (u128::from(u64::MAX) + 1 + u128::from(*low)).to_string(),
            format!("{low}.0"),
            format!("'{low}'"),
            "true".into(),
            "1979-05-27".into(),
        ];
        for value in outside {
            if value.parse::<u64>().is_ok_and(|v| v <= *high && v >= *low) {
                continue;
            }
            let text = source(&value);
            // Found by its key, because the value can also be elsewhere in the file.
            let (line, column) = position(&text, &format!("{key} = {value}\n"));
            let errors = err(&text);
            let expected = [(line, column + key.len() + 3)];
            assert_eq!(places(&errors), expected, "{key} = {value}: {errors}");
        }
    }
}

#[test]
fn upgrade_idle_is_compared_with_the_effective_client_read() {
    // The default client_read_ms of 30000 counts too.
    err(&with("[timeouts]\nupgrade_idle_ms = 29999\n"));
    ok(&with("[timeouts]\nupgrade_idle_ms = 30000\n"));
    err(&with(
        "[timeouts]\nclient_read_ms = 600000\nupgrade_idle_ms = 599999\n",
    ));
    err(&with(
        "[timeouts]\nupgrade_idle_ms = 599999\nclient_read_ms = 600000\n",
    ));
    ok(&with(
        "[timeouts]\nclient_read_ms = 600000\nupgrade_idle_ms = 600000\n",
    ));
}

// ---------------------------------------------------------------- positions

#[test]
fn positions_with_crlf_bom_and_non_ascii() {
    let fields = [
        ("version = 1", "version = 1\nodd = 1"),
        ("plaintext = true\n[[up", "plaintext = true\nodd = 1\n[[up"),
        ("name = 'u'", "name = 'u'\nodd = 1"),
        ("name = 'r'", "name = 'r'\nodd = 1"),
    ];
    let mut sources: Vec<String> = fields
        .iter()
        .map(|(from, to)| with("").replacen(from, to, 1))
        .collect();
    for table in ["limits", "timeouts", "headers"] {
        sources.push(with(&format!("[{table}]\nodd = 1\n")));
    }
    let tls = |t: &str| {
        with("").replacen(
            "plaintext = true",
            &format!("# żółć 🦀\ntls = {{ {t} }}"),
            1,
        )
    };
    sources.push(tls(
        "certificate = '/é🦀', private_key = { file = '/k' }, odd = 1",
    ));
    sources.push(tls(
        "certificate = '/é🦀', private_key = { file = '/k', odd = 1 }",
    ));
    sources.push(file(
        LISTENER,
        &UPSTREAM.replace(
            "plaintext = true",
            "tls = { server_name = 's', ca_file = '/é🦀', odd = 1 }",
        ),
        ROUTE,
        "",
    ));
    for source in &sources {
        for bom in ["", "\u{FEFF}"] {
            for source in [
                source.clone(),
                source.replace('\n', "\r\n"),
                source.replacen("version", "# é 🦀 日本\nversion", 1),
            ] {
                let source = format!("{bom}{source}");
                let text = err_at(&source, "odd");
                assert!(text.contains("odd"), "{text}");
            }
        }
    }
}

#[test]
fn a_bom_and_the_first_line() {
    for bom in ["", "\u{FEFF}"] {
        ok(&format!("{bom}{}", with("")));
        err_at(&format!("{bom}{}", with("").replace("= 1", "= 2")), "2");
        err_at(&format!("{bom}é = 1\n"), "é");
    }
    // Only the first BOM is one.
    let errors = err(&format!("\u{FEFF}\u{FEFF}{}", with("")));
    assert_eq!(places(&errors), [(1, 1)]);
}

#[test]
fn validation_errors_point_to_the_value() {
    let cases = [
        ("'0.0.0.0:80'", "'0.0.0.0:0'"),
        ("'10.0.0.1:80'", "'0.1.2.3:80'"),
        ("'r'", "'R'"),
        ("'h'", "'H'"),
        ("'/'", "'/%61'"),
        ("upstream = 'u'", "upstream = 'nobody'"),
        ("'prefix'", "'regex'"),
    ];
    for (from, to) in cases {
        let source = with("").replacen(from, to, 1).replace('\n', "\r\n");
        let source = source.replace("version", "# é\r\nversion");
        let value = to.trim_start_matches("upstream = ").split('\n').next();
        err_at(&source, value.unwrap());
    }
    // The second host in a list, after characters of several bytes in a comment above.
    let source = with("").replace("['h']", "['a', 'b', 'C']");
    assert!(err_at(&source, "'C'").contains("c"));
}

#[test]
fn errors_are_sorted_whatever_the_order_of_the_tables() {
    // Tables in an order that differs from the design's: routes, upstreams, then listeners.
    let source = format!(
        "version = 1\n[timeouts]\nshutdown_s = 0\n{}{}{}[limits]\nmax_header_count = 257\n",
        ROUTE.replace("'h'", "'H'"),
        UPSTREAM.replace("10.0.0.1:80", "10.0.0.1:0"),
        LISTENER.replace("0.0.0.0:80", "x"),
    );
    let errors = err(&source);
    let expected = ["0\n[[routes", "'H'", "'10.0.0.1:0'", "'x'", "257"];
    let expected: Vec<_> = expected.iter().map(|n| position(&source, n)).collect();
    assert_eq!(places(&errors), expected, "{errors}");
}

#[test]
fn table_order_does_not_change_the_snapshot() {
    let a = ok(&with("[headers]\nremove = ['X-A', 'X-B']\n"));
    let b = ok(&format!(
        "version = 1\n[headers]\nremove = ['X-A', 'X-B']\n{ROUTE}{UPSTREAM}{LISTENER}"
    ));
    assert_eq!(a, b);
    assert_eq!(format!("{a:?}"), format!("{b:?}"));
}

#[test]
fn version_comes_first() {
    for (version, expected) in [("2", "version"), ("0", "version"), ("-1", "version")] {
        for source in [
            format!("version = {version}\nodd = 1\n"),
            format!("odd = 1\nversion = {version}\n"),
            format!("limits = 3\nversion = {version}\n"),
            with("[limits]\nmax_body_bytes = 'x'\n")
                .replace("version = 1", &format!("version = {version}")),
        ] {
            let errors = err(&source);
            let line = source.lines().position(|l| l.starts_with("version"));
            assert_eq!(places(&errors), [(line.unwrap() + 1, 11)], "{errors}");
            assert!(errors.to_string().contains(expected), "{errors}");
            assert!(!errors.to_string().contains("odd"), "{errors}");
        }
    }
    for source in ["", "\n", "# x", "odd = 1\n"] {
        let errors = err(source).to_string();
        assert!(errors.contains("version"), "{source}: {errors}");
    }
    let without = with("").replace("version = 1\n", "");
    assert!(err(&without).to_string().contains("version"));
    for value in ["'1'", "1.0", "true", "[1]", "{ a = 1 }"] {
        let errors = err(&with("").replace("version = 1", &format!("version = {value}")));
        assert_eq!(places(&errors), [(1, 11)], "{value}: {errors}");
    }
}

#[test]
fn duplicates_and_missing_fields() {
    err(&with("[limits]\n[limits]\n"));
    err(&with(
        "[limits]\nmax_header_count = 5\nmax_header_count = 5\n",
    ));
    err(&with(
        "[limits]\nmax_header_count = 5\n'max_header_count' = 5\n",
    ));
    err(&with(
        "limits.max_header_count = 5\nlimits.max_header_count = 5\n",
    ));
    err(&with("").replace("version = 1", "version = 1\nversion = 1"));
    for line in with("").lines().filter(|l| l.contains(" = ")) {
        let field = line.split(' ').next().unwrap();
        if field == "version" {
            continue;
        }
        let source = with("").replacen(&format!("{line}\n"), "", 1);
        let errors = err(&source);
        assert_eq!(errors.as_slice().len(), 1, "{errors}");
        assert!(errors.to_string().contains(field), "{field}: {errors}");
    }
    for table in [LISTENER, UPSTREAM, ROUTE] {
        err(&with("").replace(table, ""));
        let key = table.trim_start_matches("[[").split(']').next().unwrap();
        let empty = with("")
            .replace(table, "")
            .replace("version = 1", &format!("version = 1\n{key} = []"));
        err(&empty);
    }
}

#[test]
fn transport_is_exactly_one() {
    let server = "tls = { certificate = '/c', private_key = { file = '/k' } }";
    let client = "tls = { server_name = 's' }";
    for (table, tls) in [(LISTENER, server), (UPSTREAM, client)] {
        let swap = |to: &str| with("").replace(table, &table.replace("plaintext = true", to));
        ok(&swap(tls));
        for bad in [
            String::new(),
            "plaintext = false".into(),
            format!("{tls}\nplaintext = true"),
            format!("{tls}\nplaintext = false"),
            "tls = {}".into(),
            "tls = true".into(),
        ] {
            err(&swap(&bad));
        }
    }
}

// ---------------------------------------------------------------- counts and lengths

#[test]
fn counts_and_lengths() {
    let list = |n: usize, f: &dyn Fn(usize) -> String| {
        (0..n)
            .map(|i| format!("'{}'", f(i)))
            .collect::<Vec<_>>()
            .join(", ")
    };
    // Hosts per route
    let hosts = |n| with("").replace("'h'", &list(n, &|i| format!("h{i}")));
    ok(&hosts(16));
    err(&hosts(17));
    err(&hosts(0));
    err(&with("").replace("'h'", "'h', 'h'"));
    // Methods
    let methods = |n| {
        with(&format!(
            "methods = [{}]\n",
            list(n, &|i| { format!("M{}", char::from(b'A' + i as u8)) })
        ))
    };
    ok(&methods(16));
    err(&methods(17));
    err(&methods(0));
    for (n, good) in [(1, true), (32, true), (33, false)] {
        let source = with(&format!("methods = ['{}']\n", "A".repeat(n)));
        assert_eq!(compile(source.as_bytes()).is_ok(), good, "method of {n}");
    }
    // Header names, 64 per list, each 1 to 64 characters
    for key in ["reject", "remove", "allow"] {
        let mark = if key == "allow" { "_" } else { "-" };
        let names = |n| {
            with(&format!(
                "[headers]\n{key} = [{}]\n",
                list(n, &|i| { format!("x{mark}{i}") })
            ))
        };
        ok(&names(64));
        err(&names(65));
        for (n, good) in [(64, true), (65, false)] {
            let name = format!("x{mark}{}", "a".repeat(n - 2));
            let source = with(&format!("[headers]\n{key} = ['{name}']\n"));
            assert_eq!(compile(source.as_bytes()).is_ok(), good, "{key} of {n}");
        }
        for bad in ["", "a b", "a:b", "é", "a\\nb", "a/b"] {
            err(&with(&format!("[headers]\n{key} = [\"{bad}\"]\n")));
        }
    }
    // Names
    for (name, good) in [
        ("a".repeat(63), true),
        ("a".repeat(64), false),
        ("0".into(), true),
        ("a-".into(), true),
        (String::new(), false),
        ("-a".into(), false),
        ("A".into(), false),
        ("a_b".into(), false),
        ("é".into(), false),
    ] {
        let source = with("").replace("'u'", &format!("'{name}'"));
        assert_eq!(compile(source.as_bytes()).is_ok(), good, "upstream {name}");
        let source = with("").replace("'r'", &format!("'{name}'"));
        assert_eq!(compile(source.as_bytes()).is_ok(), good, "route {name}");
    }
    // Route path in bytes
    for (n, good) in [(1024, true), (1025, false)] {
        let source = with("").replace("'/'", &format!("'/{}'", "a".repeat(n - 1)));
        assert_eq!(compile(source.as_bytes()).is_ok(), good, "path of {n}");
    }
    // File paths in bytes, not characters
    let key = |p: &str| {
        with("").replacen(
            "plaintext = true",
            &format!("tls = {{ certificate = \"{p}\", private_key = {{ file = \"{p}\" }} }}"),
            1,
        )
    };
    ok(&key(&format!("/{}", "a".repeat(4095))));
    ok(&key("/"));
    for bad in [
        format!("/{}", "a".repeat(4096)),
        format!("/{}", "é".repeat(2048)),
        String::new(),
        "a".into(),
        "./a".into(),
        "/a\\nb".into(),
        "/a\\u0000".into(),
        "/a\\u007F".into(),
        "/a\\u0085".into(),
    ] {
        assert_eq!(err(&key(&bad)).as_slice().len(), 2, "{bad:?}");
    }
}

#[test]
fn many_routes_and_upstreams() {
    let upstreams = |n: usize| {
        (0..n).fold(String::new(), |mut out, i| {
            let name = if i == 0 { "u".into() } else { format!("u{i}") };
            out += &UPSTREAM.replace("'u'", &format!("'{name}'"));
            out
        })
    };
    ok(&file(LISTENER, &upstreams(1000), ROUTE, ""));
    err(&file(LISTENER, &upstreams(1001), ROUTE, ""));
    // `hosts` hosts with `per_host` routes each; inline tables keep the file below 1 MiB.
    let routes = |hosts: usize, per_host: usize| {
        let mut out = String::from("routes = [\n");
        for i in 0..hosts * per_host {
            writeln!(
                out,
                "{{name='r{i}',hosts=['h{}'],match='exact',path='/{i}',upstream='u'}},",
                i % hosts
            )
            .unwrap();
        }
        out + "]\n"
    };
    let source = |r: String| format!("version = 1\n{r}{LISTENER}{UPSTREAM}");
    ok(&source(routes(10, 1000)));
    ok(&source(routes(1, 1000)));
    err(&source(routes(1, 1001)));
    err(&source(routes(73, 137))); // 10001
}

// ---------------------------------------------------------------- addresses

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Class {
    Never,
    Needs(&'static str),
    Free,
}

fn v4(text: &str) -> u128 {
    u128::from(u32::from(text.parse::<Ipv4Addr>().unwrap()))
}

fn v6(text: &str) -> u128 {
    u128::from(text.parse::<Ipv6Addr>().unwrap())
}

/// First address, prefix length and class, in the order in which the design checks them.
const V4: &[(&str, u32, Class)] = &[
    ("169.254.169.254", 32, Class::Needs("metadata")),
    ("169.254.169.252", 32, Class::Needs("metadata")),
    ("169.254.170.2", 32, Class::Needs("metadata")),
    ("169.254.170.23", 32, Class::Needs("metadata")),
    ("169.254.42.42", 32, Class::Needs("metadata")),
    ("100.100.100.200", 32, Class::Needs("metadata")),
    ("168.63.129.16", 32, Class::Needs("metadata")),
    ("192.0.0.192", 32, Class::Needs("metadata")),
    ("0.0.0.0", 8, Class::Never),
    ("224.0.0.0", 4, Class::Never),
    ("240.0.0.0", 4, Class::Never),
    ("127.0.0.0", 8, Class::Needs("loopback")),
    ("169.254.0.0", 16, Class::Needs("link-local")),
];
const V6: &[(&str, u32, Class)] = &[
    ("fd00:ec2::254", 128, Class::Needs("metadata")),
    ("fd00:ec2::23", 128, Class::Needs("metadata")),
    ("fd20:ce::254", 128, Class::Needs("metadata")),
    ("fd00:c1::a9fe:a9fe", 128, Class::Needs("metadata")),
    ("fd00:42::42", 128, Class::Needs("metadata")),
    ("::1", 128, Class::Needs("loopback")),
    ("::", 96, Class::Never),
    ("ff00::", 8, Class::Never),
    ("fe80::", 10, Class::Never),
    ("::ffff:0:0", 96, Class::Never),
    ("::ffff:0:0:0", 96, Class::Never),
    ("64:ff9b::", 96, Class::Never),
    ("64:ff9b:1::", 48, Class::Never),
    ("2002::", 16, Class::Never),
    ("2001::", 32, Class::Never),
];

/// "Any address whose fifth and sixth groups are `0:5efe` or `200:5efe`."
fn is_isatap(ip: Ipv6Addr) -> bool {
    let text: Vec<String> = ip.segments().iter().map(|s| format!("{s:x}")).collect();
    let groups = text[4..6].join(":");
    groups == "0:5efe" || groups == "200:5efe"
}

fn class(ip: IpAddr) -> Class {
    let (value, bits, table) = match ip {
        IpAddr::V4(ip) => (u128::from(u32::from(ip)), 32, V4),
        IpAddr::V6(ip) => (u128::from(ip), 128, V6),
    };
    if matches!(ip, IpAddr::V6(ip) if is_isatap(ip)) {
        return Class::Never;
    }
    let parse = if bits == 32 { v4 } else { v6 };
    let shift = |v: u128, len: u32| v.checked_shr(bits - len).unwrap_or(0);
    table
        .iter()
        .find(|(first, len, _)| shift(value, *len) == shift(parse(first), *len))
        .map_or(Class::Free, |row| row.2)
}

fn upstream_accepts(address: &str, classes: &[&str]) -> bool {
    let list: Vec<String> = classes.iter().map(|c| format!("'{c}'")).collect();
    let upstream = UPSTREAM.replace("10.0.0.1:80", address)
        + &format!("allow_address_classes = [{}]\n", list.join(", "));
    compile(file(LISTENER, &upstream, ROUTE, "").as_bytes()).is_ok()
}

/// All eight sets of allowed classes. Only the one that fits exactly is accepted.
fn check_address(ip: IpAddr) {
    let class = class(ip);
    let address = match ip {
        IpAddr::V4(ip) => format!("{ip}:80"),
        IpAddr::V6(ip) => format!("[{ip}]:80"),
    };
    for set in 0..8 {
        let names = ["loopback", "link-local", "metadata"];
        let allowed: Vec<_> = (0..3)
            .filter(|i| set >> i & 1 == 1)
            .map(|i| names[i])
            .collect();
        let expected = match class {
            Class::Never => false,
            Class::Needs(needed) => allowed == [needed],
            Class::Free => allowed.is_empty(),
        };
        let result = upstream_accepts(&address, &allowed);
        assert_eq!(result, expected, "{address} with {allowed:?} is {class:?}");
    }
}

#[test]
fn address_table() {
    for (table, bits) in [(V4, 32), (V6, 128)] {
        for (first, len, _) in table {
            let max = if bits == 32 {
                u128::from(u32::MAX)
            } else {
                u128::MAX
            };
            let start = if bits == 32 { v4(first) } else { v6(first) };
            let last = start + (max.checked_shr(*len).unwrap_or(0));
            let around = [
                start.checked_sub(1),
                Some(start),
                start.checked_add(1),
                last.checked_sub(1),
                Some(last),
                last.checked_add(1),
            ];
            for value in around.into_iter().flatten().filter(|v| *v <= max) {
                check_address(if bits == 32 {
                    Ipv4Addr::from(value as u32).into()
                } else {
                    Ipv6Addr::from(value).into()
                });
            }
        }
    }
}

/// Each single address with any one bit changed, so that no part of it is ignored.
#[test]
fn single_addresses_are_exact() {
    for (address, _, _) in V4.iter().filter(|row| row.1 == 32) {
        for bit in 0..32 {
            check_address(Ipv4Addr::from((v4(address) ^ 1 << bit) as u32).into());
        }
    }
    for (address, _, _) in V6.iter().filter(|row| row.1 == 128) {
        for bit in 0..128 {
            check_address(Ipv6Addr::from(v6(address) ^ 1 << bit).into());
        }
    }
}

#[test]
fn address_formats() {
    for bad in [
        "localhost:80",
        "example.com:80",
        "127.1:80",
        "0177.0.0.1:80",
        "010.0.0.1:80",
        "0x0a.0.0.1:80",
        "167772161:80",
        "10.0.0.1",
        "10.0.0.1:",
        "10.0.0.1:0",
        "10.0.0.1:65536",
        "10.0.0.1:+80",
        "10.0.0.1:-1",
        " 10.0.0.1:80",
        "10.0.0.1:80 ",
        "10.0.0.1:80/",
        "http://10.0.0.1:80",
        "::1:80",
        "fd00::1:80",
        "[fd00::1]",
        "[fd00::1]:0",
        "[10.0.0.1]:80",
        "[fd00::1%2]:80",
        // Zone 0 parses to the same value as no zone.
        "[fd00::1%0]:80",
        "[fd00::1%eth0]:80",
        "[fe80::1%2]:80",
        "",
    ] {
        assert!(!upstream_accepts(bad, &[]), "upstream {bad}");
        let source = with("").replace("0.0.0.0:80", bad);
        assert!(compile(source.as_bytes()).is_err(), "listener {bad}");
    }
    for good in [
        "10.0.0.1:1",
        "10.0.0.1:65535",
        "[fd00::1]:80",
        "[FD00:0::1]:80",
    ] {
        assert!(upstream_accepts(good, &[]), "{good}");
    }
    for good in ["127.0.0.1:80", "[::]:443", "[::1]:80"] {
        ok(&with("").replace("0.0.0.0:80", good));
    }
    assert!(!upstream_accepts("127.0.0.1:80", &["loopback", "loopback"]));
    assert!(!upstream_accepts("127.0.0.1:80", &["Loopback"]));
}

#[test]
fn upstream_tls() {
    let upstream = |rest: &str| {
        file(
            LISTENER,
            &UPSTREAM.replace("plaintext = true", rest),
            ROUTE,
            "",
        )
    };
    let snapshot = ok(&upstream("tls = { server_name = 's' }\nprotocol = 'http2'"));
    let Lookup::Route(route) = seen(&snapshot, "h", "GET", "/") else {
        panic!("no route")
    };
    assert_eq!(route.upstream.protocol, Protocol::Http2);
    for bad in [
        "tls = {}",
        "tls = { ca_file = '/ca' }",
        "tls = { server_name = '' }",
        "tls = { server_name = '.' }",
        "tls = { server_name = '10.0.0.1' }",
        "tls = { server_name = '10.0.0.1.' }",
        "tls = { server_name = '[::1]' }",
        "tls = { server_name = '::1' }",
        "tls = { server_name = 'S' }",
        "tls = { server_name = 's.' }",
        "tls = { server_name = 's:443' }",
        "tls = { server_name = '_s' }",
        "tls = { server_name = 'a_b.example.com' }",
        "tls = { server_name = 'example.c_m' }",
        "tls = { server_name = '*.s' }",
        "tls = { server_name = 's', ca_file = 'ca' }",
        "plaintext = true\nprotocol = 'http2'",
        "plaintext = true\nprotocol = 'h2c'",
        "plaintext = true\nprotocol = 'HTTP1'",
    ] {
        err(&upstream(bad));
    }
}

// ---------------------------------------------------------------- hosts

/// The host rules of the design. `None` is a rejection.
fn host_oracle(input: &str) -> Option<String> {
    let port_ok = |rest: &str| {
        rest.is_empty()
            || rest.strip_prefix(':').is_some_and(|p| {
                (1..=5).contains(&p.len())
                    && p.bytes().all(|b| b.is_ascii_digit())
                    && p.parse::<u32>().unwrap() <= 65535
            })
    };
    if let Some(rest) = input.strip_prefix('[') {
        let (inside, port) = rest.split_once(']')?;
        let ip = inside.parse::<Ipv6Addr>().ok()?;
        return port_ok(port).then(|| format!("[{ip}]"));
    }
    let end = input.find(':').unwrap_or(input.len());
    if !port_ok(&input[end..]) {
        return None;
    }
    let name = input[..end].to_ascii_lowercase();
    let name = name.strip_suffix('.').unwrap_or(&name);
    let label_ok = |label: &str| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    if name.len() > 253 || !name.split('.').all(label_ok) {
        return None;
    }
    let last = name.rsplit('.').next().unwrap();
    if last.bytes().all(|b| b.is_ascii_digit()) || last.starts_with("0x") {
        let octets: Vec<_> = name.split('.').collect();
        let usual = |o: &&str| {
            o.parse::<u32>()
                .is_ok_and(|v| v <= 255 && v.to_string() == **o)
        };
        if octets.len() != 4 || !octets.iter().all(usual) {
            return None;
        }
    }
    Some(name.to_owned())
}

fn check_host(input: &str) {
    let expected = host_oracle(input);
    let found = CanonicalHost::parse(input.as_bytes());
    let found = found.ok().map(|h| h.as_str().to_owned());
    assert_eq!(found, expected, "{input:?}");
    if let Some(host) = &found {
        assert_eq!(host_oracle(host).as_ref(), Some(host), "{input:?}");
        let again = CanonicalHost::parse(host.as_bytes()).unwrap();
        assert_eq!(again.as_str(), host);
    }
    // In the file only the canonical form is accepted, and the error shows it.
    if input.contains(['\'', '\n', '\r']) || input.chars().any(char::is_control) {
        return;
    }
    let source = with("").replace("'h'", &format!("'{input}'"));
    match (compile(source.as_bytes()), expected) {
        (Ok(_), expected) => assert_eq!(expected.as_deref(), Some(input)),
        (Err(errors), Some(host)) => {
            assert_ne!(host, input, "{errors}");
            assert!(errors.to_string().contains(&host), "{input:?}: {errors}");
        }
        (Err(_), None) => {}
    }
}

#[test]
fn host_examples() {
    for input in [
        "API.Example.com",
        "api.example.com.",
        "api.example.com:8443",
    ] {
        assert_eq!(host_oracle(input).unwrap(), "api.example.com");
        check_host(input);
    }
    assert_eq!(
        host_oracle("[2001:DB8:0:0::1]:443").unwrap(),
        "[2001:db8::1]"
    );
    let label = |n: usize| "a".repeat(n);
    let name = |last: usize| [label(63), label(63), label(63), label(last)].join(".");
    let rejected = [
        String::new(),
        "a..b".into(),
        "a.b..".into(),
        "-a.b".into(),
        label(64),
        name(62),
        name(62) + ".",
        "é.com".into(),
        "a%41.com".into(),
        "u@h".into(),
        "h:".into(),
        "h:65536".into(),
        "h:+80".into(),
        "h:000080".into(),
        "h:80:80".into(),
        ":80".into(),
        ".".into(),
        ".a".into(),
        "a-.b".into(),
        "127.1".into(),
        "0x7f.1".into(),
        "0x7f.0x1".into(),
        "a.0X1".into(),
        "a.1".into(),
        "1".into(),
        "256.1.1.1".into(),
        "0177.0.0.1".into(),
        "1.2.3.4.5".into(),
        "[::1".into(),
        "[fe80::1%2]".into(),
        "[fe80::1%0]".into(),
        "[::1].".into(),
        "[::1]x".into(),
        "[::1]80".into(),
        "[]".into(),
        "[1.2.3.4]".into(),
        "::1".into(),
        "::1]".into(),
        "a b".into(),
        " a".into(),
        "*".into(),
        "*.a".into(),
        "a/b".into(),
    ];
    for input in &rejected {
        assert_eq!(host_oracle(input), None, "{input:?}");
        check_host(input);
    }
    for input in [
        name(61),
        name(61) + ".",
        name(61) + ".:80",
        label(63),
        "a_b._c".into(),
        "xn--9ca.com".into(),
        "1.2.3.4".into(),
        "1.2.3.4.:65535".into(),
        "1.a".into(),
        "0x1.a".into(),
        "a.x0".into(),
        "h:0".into(),
        "h:00080".into(),
        "[::FFFF:1.2.3.4]".into(),
        "[1:0:0:2:0:0:0:3]".into(),
        "[::]".into(),
    ] {
        assert!(host_oracle(&input).is_some(), "{input:?}");
        check_host(&input);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1000))]

    #[test]
    fn hosts_match_the_oracle(parts in prop::collection::vec(prop::sample::select(vec![
        "a", "B", "0", "1", "255", "256", "0x", "x", "-", "_", ".", ".", ".", ":", "80", "65535",
        "65536", "[", "]", "::", "::1", "1.2.3.4", "%", "@", " ", "é", "+", "/", "\t", "fe80",
    ]), 0..8)) {
        check_host(&parts.concat());
    }

    #[test]
    fn hosts_never_panic(bytes in prop::collection::vec(any::<u8>(), 0..300)) {
        let host = CanonicalHost::parse(&bytes).ok().map(|h| h.as_str().to_owned());
        let expected = str::from_utf8(&bytes).ok().and_then(host_oracle);
        prop_assert_eq!(host, expected);
    }

    #[test]
    fn addresses_match_the_oracle(
        row in 0..V6.len(), low in any::<u128>(), keep in 0..=128u32, a in any::<u32>(),
        near in 0..V4.len(), keep4 in 0..=32u32,
    ) {
        let mix = |base: u128, low: u128, mask: u128| (base & !mask) | (low & mask);
        let mask = u128::MAX.checked_shr(keep).unwrap_or(0);
        check_address(Ipv6Addr::from(mix(v6(V6[row].0), low, mask)).into());
        let mask = u128::from(u32::MAX.checked_shr(keep4).unwrap_or(0));
        let value = mix(v4(V4[near].0), u128::from(a), mask);
        check_address(Ipv4Addr::from(value as u32).into());
    }
}

// ---------------------------------------------------------------- routing

#[derive(Clone, Debug, PartialEq, Eq)]
struct Rule {
    host: usize,
    exact: bool,
    path: String,
    get_only: bool,
}

impl Rule {
    fn matches(&self, path: &str) -> bool {
        path == self.path
            || !self.exact && (self.path == "/" || path.starts_with(&format!("{}/", self.path)))
    }

    /// "First remove one trailing `/` from P. The request nearly matches if, ignoring ASCII case,
    /// it starts with the rest of P and the next character is the end, `/` or `.`. For an exact
    /// path, no further segment may follow."
    fn near(&self, path: &str) -> bool {
        let rest = self
            .path
            .strip_suffix('/')
            .unwrap_or(&self.path)
            .to_ascii_lowercase();
        let path = path.to_ascii_lowercase();
        let Some(after) = path.strip_prefix(&rest) else {
            return false;
        };
        let boundary = after.is_empty() || after.starts_with(['/', '.']);
        let further = after.strip_suffix('/').unwrap_or(after).contains('/');
        boundary && !(self.exact && further)
    }

    fn rank(&self) -> (usize, bool) {
        (self.path.len(), self.exact)
    }

    fn conflicts(&self, other: &Rule) -> bool {
        let key = |r: &Rule| {
            r.path
                .strip_suffix('/')
                .unwrap_or(&r.path)
                .to_ascii_lowercase()
        };
        self.host == other.host
            && key(self) == key(other)
            && !(self.path == other.path && self.exact != other.exact)
    }
}

fn route_oracle(rules: &[Rule], host: usize, method: &str, path: &str) -> Result<String, NoRoute> {
    let mut here = rules
        .iter()
        .enumerate()
        .filter(|(_, r)| r.host == host)
        .peekable();
    if here.peek().is_none() {
        return Err(NoRoute::UnknownHost);
    }
    let here: Vec<_> = here.collect();
    let best = here
        .iter()
        .filter(|(_, r)| r.matches(path))
        .max_by_key(|(_, r)| r.rank());
    let floor = best.map(|(_, r)| r.rank());
    if here
        .iter()
        .any(|(_, r)| r.near(path) && Some(r.rank()) > floor)
    {
        return Err(NoRoute::NearMatch);
    }
    let (index, rule) = best.ok_or(NoRoute::NoPath)?;
    let listed = if rule.get_only {
        method == "GET"
    } else {
        ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"].contains(&method)
    };
    Ok(if listed {
        format!("r{index}")
    } else {
        format!("405 r{index}")
    })
}

fn rule_text(index: usize, rule: &Rule) -> String {
    route(
        &format!("r{index}"),
        &format!("h{}", rule.host),
        if rule.exact { "exact" } else { "prefix" },
        &rule.path,
        if rule.get_only {
            "methods = ['GET']"
        } else {
            ""
        },
    )
}

fn paths() -> impl Strategy<Value = String> {
    let segment = prop::sample::select(vec![
        "a", "A", "a.", "a.b", ".a", "b", "ab", "a-", "a%20b", "...", "%C3%A9", "%C3%89",
    ]);
    (prop::collection::vec(segment, 0..4), any::<bool>()).prop_map(|(parts, slash)| {
        let mut path: String = parts.iter().map(|p| format!("/{p}")).collect();
        if slash || path.is_empty() {
            path.push('/');
        }
        path
    })
}

fn rules() -> impl Strategy<Value = Vec<Rule>> {
    let rule = (0..2usize, any::<bool>(), paths(), any::<bool>()).prop_map(
        |(host, exact, mut path, get_only)| {
            if !exact && path.len() > 1 && path.ends_with('/') {
                path.pop();
            }
            Rule {
                host,
                exact,
                path,
                get_only,
            }
        },
    );
    prop::collection::vec(rule, 1..10)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(300))]

    #[test]
    fn routing_matches_the_oracle(
        all in rules(),
        requests in prop::collection::vec(paths(), 30),
        seed in any::<prop::sample::Index>(),
    ) {
        // First as generated: rejected exactly when two routes conflict.
        let conflict = (0..all.len()).any(|i| (0..i).any(|j| all[i].conflicts(&all[j])));
        let texts: Vec<_> = all.iter().enumerate().map(|(i, r)| rule_text(i, r)).collect();
        let source = file(LISTENER, UPSTREAM, &texts.concat(), "");
        prop_assert_eq!(compile(source.as_bytes()).is_err(), conflict, "{}", source);

        // Then without the conflicting ones, in two orders.
        let mut rules: Vec<Rule> = Vec::new();
        for rule in all {
            if !rules.iter().any(|r| r.conflicts(&rule)) {
                rules.push(rule);
            }
        }
        let mut texts: Vec<_> = rules.iter().enumerate().map(|(i, r)| rule_text(i, r)).collect();
        let first = ok(&file(LISTENER, UPSTREAM, &texts.concat(), ""));
        let middle = seed.index(texts.len());
        texts.rotate_left(middle);
        texts.reverse();
        let second = ok(&file(LISTENER, UPSTREAM, &texts.concat(), ""));

        let own = rules.iter().map(|r| r.path.clone());
        let changed = rules.iter().flat_map(|r| {
            let path = r.path.trim_end_matches('/');
            ["/", ".json", "/x", ".json/", ".json/x", "x"].map(|end| format!("{path}{end}"))
        });
        let upper = rules.iter().map(|r| r.path.replace('a', "A"));
        for path in requests.into_iter().chain(own).chain(changed).chain(upper) {
            if CanonicalPath::parse(path.as_bytes()).is_err() {
                continue;
            }
            for host in 0..3 {
                for method in ["GET", "POST", "get", "TRACE", ""] {
                    let expected = route_oracle(&rules, host, method, &path);
                    for snapshot in [&first, &second] {
                        let found = name_of(seen(snapshot, &format!("h{host}"), method, &path));
                        prop_assert_eq!(&found, &expected, "{} {} h{}\n{:?}", method, path, host, rules);
                    }
                }
            }
        }
    }
}

#[test]
fn documented_routes() {
    let look = |routes: &[(&str, &str)], path: &str| {
        let text: String = routes
            .iter()
            .enumerate()
            .map(|(i, (kind, p))| route(&format!("{kind}{i}"), "h", kind, p, ""))
            .collect();
        name_of(seen(
            &ok(&file(LISTENER, UPSTREAM, &text, "")),
            "h",
            "GET",
            path,
        ))
        .ok()
    };
    type Case<'a> = (&'a [(&'a str, &'a str)], &'a [(&'a str, &'a str)]);
    let cases: &[Case<'_>] = &[
        (
            &[("prefix", "/admin")],
            &[
                ("/admin", "prefix0"),
                ("/admin/", "prefix0"),
                ("/admin/x", "prefix0"),
                ("/administrator", ""),
                ("/admin.json", ""),
            ],
        ),
        (
            &[("exact", "/admin")],
            &[("/admin", "exact0"), ("/admin/", ""), ("/admin/x", "")],
        ),
        (
            &[("prefix", "/"), ("exact", "/admin")],
            &[
                ("/Admin", ""),
                ("/admin/", ""),
                ("/admin.json", ""),
                ("/ADMIN.json/", ""),
                ("/administrator", "prefix0"),
                ("/admin/x", "prefix0"),
            ],
        ),
        (
            &[("prefix", "/"), ("exact", "/admin/")],
            &[
                ("/admin", ""),
                ("/Admin/", ""),
                ("/admin.json", ""),
                ("/admin/", "exact1"),
            ],
        ),
        (
            &[("prefix", "/"), ("exact", "/")],
            &[("/orders", "prefix0"), ("/", "exact1")],
        ),
        (
            &[("exact", "/orders"), ("prefix", "/orders")],
            &[
                ("/orders", "exact0"),
                ("/orders/x", "prefix1"),
                ("/orders/", ""),
            ],
        ),
        (
            &[("prefix", "/orders")],
            &[
                ("/orders", "prefix0"),
                ("/orders/x", "prefix0"),
                ("/orders/", "prefix0"),
            ],
        ),
        (
            &[("exact", "/a/"), ("exact", "/a.")],
            &[("/a.", "exact1"), ("/a/", "exact0")],
        ),
        // Here the near match sorts before the match, because of its upper case.
        (
            &[("exact", "/A/"), ("exact", "/a.")],
            &[("/a.", "exact1"), ("/A.", ""), ("/A/", "exact0")],
        ),
    ];
    for (routes, requests) in cases {
        for (path, expected) in *requests {
            let found = look(routes, path).unwrap_or_default();
            assert_eq!(found, *expected, "{routes:?} {path}");
        }
    }
}

#[test]
fn route_paths_in_the_file() {
    for (path, canonical) in [("/%61dmin", "/admin"), ("/a%5b", "/a%5B"), ("/%7Eu", "/~u")] {
        let source = with("").replace("'/'", &format!("'{path}'"));
        let text = err_at(&source, &format!("'{path}'"));
        assert!(text.contains(canonical), "{text}");
    }
    for path in [
        "", "a", "*", "/a//b", "/a/..", "/a;b", "/a?b", "/a#b", "/%2F", "/é", "/a b",
    ] {
        let source = with("").replace("'/'", &format!("'{path}'"));
        err_at(&source, &format!("'{path}'"));
    }
    err(&with("").replace("'/'", "'/admin/'"));
    ok(&with("")
        .replace("'/'", "'/admin/'")
        .replace("prefix", "exact"));
}

#[test]
fn conflicts_name_both_lines_and_routes() {
    let pairs = [
        ("exact", "/admin", "exact", "/Admin"),
        ("exact", "/admin", "exact", "/admin/"),
        ("exact", "/ADMIN/", "exact", "/admin"),
        ("exact", "/admin/", "prefix", "/admin"),
        ("prefix", "/admin", "exact", "/Admin"),
        ("prefix", "/admin", "prefix", "/admin"),
        ("exact", "/", "exact", "/"),
    ];
    for (kind_a, path_a, kind_b, path_b) in pairs {
        for methods in ["", "methods = ['PUT']"] {
            let a = route("one", "h", kind_a, path_a, "methods = ['GET']");
            let b = route("two", "h", kind_b, path_b, methods);
            let source = file(LISTENER, UPSTREAM, &(a + &b), "");
            let errors = err(&source);
            assert_eq!(errors.as_slice().len(), 1, "{errors}");
            let error = &errors.as_slice()[0];
            let text = error.to_string();
            assert!(text.contains("one") && text.contains("two"), "{text}");
            // The lines of the two routes, from their tables up to their last field.
            let starts: Vec<usize> = source
                .lines()
                .enumerate()
                .filter(|(_, l)| *l == "[[routes]]")
                .map(|(i, _)| i + 1)
                .collect();
            let numbers: BTreeSet<usize> = text
                .split(|c: char| !c.is_ascii_digit())
                .filter_map(|n| n.parse().ok())
                .collect();
            let within = |s: usize| numbers.iter().any(|n| (s..s + 7).contains(n));
            assert!(within(starts[0]) && within(starts[1]), "{text}");
            assert!((starts[1]..starts[1] + 7).contains(&error.line()), "{text}");
            // The same on different hosts is fine.
            ok(&source.replacen("['h']", "['other']", 1));
        }
    }
}

#[test]
fn conflicts_through_one_shared_host() {
    let a = route("one", "x", "exact", "/a", "").replace("['x']", "['x', 'y', 'z']");
    let b = route("two", "x", "exact", "/A", "").replace("['x']", "['w', 'z', 'y']");
    let errors = err(&file(LISTENER, UPSTREAM, &(a + &b), ""));
    assert!(errors.to_string().contains("one"), "{errors}");
}

#[test]
fn methods_and_upgrade() {
    for bad in [
        "['get']",
        "['CONNECT']",
        "['TRACE']",
        "['GET', 'GET']",
        "['G3']",
        "['']",
        "'GET'",
    ] {
        err(&with(&format!("methods = {bad}\n")));
    }
    let flag = |s: &Snapshot| match seen(s, "h", "GET", "/") {
        Lookup::Route(route) => route.upgrade,
        other => panic!("{other:?}"),
    };
    assert!(!flag(&ok(&with(""))));
    assert!(!flag(&ok(&with("upgrade = false\n"))));
    assert!(flag(&ok(&with("upgrade = true\n"))));
    err(&with("methods = ['POST', 'HEAD']\nupgrade = true\n"));
    ok(&with("methods = ['POST', 'HEAD']\nupgrade = false\n"));
    let http2 = with("upgrade = true\n").replacen(
        "'10.0.0.1:80'\nplaintext = true",
        "'10.0.0.1:80'\nprotocol = 'http2'\ntls = { server_name = 's' }",
        1,
    );
    err(&http2);
    ok(&http2.replace("upgrade = true", "upgrade = false"));
}

// ---------------------------------------------------------------- headers

const REJECTED: &[&str] = &[
    "X-HTTP-Method-Override",
    "X-HTTP-Method",
    "X-Method-Override",
];
const REMOVED: &[&str] = &[
    "Forwarded",
    "X-Envoy-Original-Path",
    "X-Replaced-Path",
    "Script-Name",
    "Path-Info",
    "Remote-User",
    "X-Real-IP",
    "True-Client-IP",
    "Client-IP",
    "X-Client-IP",
    "X-Cluster-Client-IP",
    "CF-Connecting-IP",
    "CF-Connecting-IPv6",
    "Fastly-Client-IP",
    "X-Forwarded",
    "Forwarded-For",
    "Proxy",
];
const REMOVED_PREFIXES: &[&str] = &["X-Forwarded-", "X-Original-", "X-Rewrite-", "X-Consumer-"];
const STRUCTURAL: &[&str] = &[
    "Host",
    "Content-Length",
    "Transfer-Encoding",
    "Connection",
    "Upgrade",
    "TE",
    "Trailer",
    "Keep-Alive",
    "Proxy-Connection",
    "Expect",
];

fn plain(name: &str) -> String {
    name.to_ascii_lowercase().replace('_', "-")
}

fn header_oracle(name: &str) -> HeaderAction {
    let plain_name = plain(name);
    let is = |list: &[&str]| list.iter().any(|n| plain(n) == plain_name);
    if is(REJECTED) {
        HeaderAction::Reject
    } else if is(REMOVED)
        || REMOVED_PREFIXES
            .iter()
            .any(|p| plain_name.starts_with(&plain(p)))
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        HeaderAction::Remove
    } else {
        HeaderAction::Forward
    }
}

/// Spellings that a CGI-style server reads as the same name.
fn spellings(name: &str) -> Vec<String> {
    let one = name.replacen('-', "_", 1);
    vec![
        name.into(),
        name.to_ascii_lowercase(),
        name.to_ascii_uppercase(),
        name.replace('-', "_"),
        name.replace('-', "_").to_ascii_uppercase(),
        one,
    ]
}

#[test]
fn header_rules() {
    let snapshot = ok(&with(""));
    let mut names: Vec<String> = [REJECTED, REMOVED]
        .concat()
        .iter()
        .map(|n| (*n).into())
        .collect();
    for prefix in REMOVED_PREFIXES {
        names.extend(["For", "ID", "x", "", "a_b"].map(|end| format!("{prefix}{end}")));
    }
    names.extend(
        [
            "X-Forwarded",
            "X-Consumer",
            "XForwarded-For",
            "X-HTTP-Method-Overrides",
            "Forwarded-For",
            "X-Real-IP-2",
            "Authorization",
            "Accept",
            "api_key",
            "a.b",
            "a!",
            "",
            "é",
            "Cookie",
        ]
        .map(String::from),
    );
    for name in names.iter().flat_map(|n| spellings(n)) {
        assert_eq!(
            snapshot.header_action(&name),
            header_oracle(&name),
            "{name}"
        );
    }
    for byte in 0..=127u8 {
        let name = format!("a{}b", char::from(byte));
        assert_eq!(
            snapshot.header_action(&name),
            header_oracle(&name),
            "{name:?}"
        );
    }
}

#[test]
fn configured_headers() {
    let headers = |text: &str| with(&format!("[headers]\n{text}\n"));
    let snapshot = ok(&headers(
        "reject = ['X-Bad']\nremove = ['X-Internal-User']\nallow = ['api_key']",
    ));
    for (name, action) in [
        ("X-Bad", HeaderAction::Reject),
        ("X-Internal-User", HeaderAction::Remove),
    ] {
        for name in spellings(name) {
            assert_eq!(snapshot.header_action(&name), action, "{name}");
        }
    }
    for (name, action) in [
        ("api_key", HeaderAction::Forward),
        ("API_KEY", HeaderAction::Forward),
        ("Api-Key", HeaderAction::Forward),
        ("api.key", HeaderAction::Remove),
        ("api_key_", HeaderAction::Remove),
        ("other_key", HeaderAction::Remove),
        ("X_Forwarded_For", HeaderAction::Remove),
        ("x_http_method", HeaderAction::Reject),
    ] {
        assert_eq!(snapshot.header_action(name), action, "{name}");
    }
    // Only the listed spelling, also when the name has `-` and `_`.
    let mixed = ok(&headers("allow = ['x_api-key']"));
    assert_eq!(mixed.header_action("X_API-KEY"), HeaderAction::Forward);
    assert_eq!(mixed.header_action("x-api_key"), HeaderAction::Remove);
    assert_eq!(mixed.header_action("x_api_key"), HeaderAction::Remove);

    for bad in [
        "X_Forwarded_For",
        "SCRIPT_NAME",
        "X_HTTP_Method",
        "content_length",
        "Api-Key",
        "x_consumer_id",
        "X_Real_IP",
        "x_forwarded_",
        "Forwarded",
    ] {
        err(&headers(&format!("allow = ['{bad}']")));
    }
    for list in ["reject", "remove"] {
        for name in ["api_key", "API-KEY", "Api-Key"] {
            err(&headers(&format!(
                "{list} = ['{name}']\nallow = ['api_key']"
            )));
            err(&headers(&format!(
                "allow = ['api_key']\n{list} = ['{name}']"
            )));
        }
    }
    for name in STRUCTURAL.iter().flat_map(|n| spellings(n)) {
        for list in ["reject", "remove", "allow"] {
            err(&headers(&format!("{list} = ['{name}']")));
        }
    }
}

/// Configuration can add to the built-in lists, never weaken them.
#[test]
fn configuration_does_not_weaken_built_in_header_rules() {
    for name in REJECTED.iter().flat_map(|n| spellings(n)) {
        let source = with(&format!("[headers]\nremove = ['{name}']\n"));
        if let Ok(snapshot) = compile(source.as_bytes()) {
            assert_eq!(
                snapshot.header_action(&name),
                HeaderAction::Reject,
                "{name}"
            );
        }
    }
}

// ---------------------------------------------------------------- secrets

#[test]
fn values_stay_out_of_errors() {
    let pem = "-----BEGIN PRIVATE KEY-----\\nhunter2\\n-----END PRIVATE KEY-----";
    let tls = |t: &str| with("").replacen("plaintext = true", t, 1);
    let key = |k: &str| {
        tls(&format!(
            "tls = {{ certificate = '/c', private_key = {k} }}"
        ))
    };
    let sources = [
        key("\"hunter2\""),
        key("'''\nhunter2\n'''"),
        key(&format!("{{ file = \"{pem}\" }}")),
        key("{ file = \"hunter2\" }"),
        key("{ file = ['hunter2'] }"),
        key("{ file = '/k', value = 'hunter2' }"),
        key("{ env = 'hunter2' }"),
        key("['hunter2']"),
        key("hunter2"),
        key("'hunter2"),
        tls("tls = { certificate = 'hunter2', private_key = { file = '/k' } }"),
        tls("tls = 'hunter2'"),
        tls("plaintext = 'hunter2'"),
        with("[limits]\nmax_body_bytes = \"hunter2\"\n"),
        with("[limits]\nmax_body_bytes = hunter2\n"),
        with("odd = 'hunter2'\n"),
        with("odd = 'hunter2' x\n"),
        with("odd = 'hunter2\n"),
        with("odd = \"hunter2\\q\"\n"),
        with("name = 'hunter2'\n"),
        with("a = 1\na = 'hunter2'\n"),
        with("[headers]\nremove = ['hunter2 x']\n"),
        with("[headers]\nremove = 'hunter2'\n"),
        with("methods = ['hunter2']\n"),
        with("upgrade = 'hunter2'\n"),
        with("").replace("version = 1", "version = 'hunter2'"),
        with("").replace("'prefix'", "'hunter2'"),
        with("").replace("'r'", "'hunter2 '"),
        with("").replace("'h'", "'user:hunter2@h'"),
        with("").replace("'/'", "'/a?token=hunter2'"),
        with("").replace("'10.0.0.1:80'", "'hunter2'"),
        with("").replace("'0.0.0.0:80'", "'hunter2'"),
        with("").replace("'10.0.0.1:80'", "'10.0.0.1:80'\nprotocol = 'hunter2'"),
        with("").replace(
            "'10.0.0.1:80'",
            "'10.0.0.1:80'\nallow_address_classes = ['hunter2']",
        ),
        with("").replace("upstream = 'u'", "upstream = 'hunter2 '"),
    ];
    let folder = std::env::temp_dir().join(format!("igw005-qa-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    for (index, source) in sources.iter().enumerate() {
        let errors = err(source);
        let path = folder.join(index.to_string());
        std::fs::write(&path, source).unwrap();
        let loaded = load(&path).err().unwrap();
        for text in [
            format!("{errors}"),
            format!("{errors:?}"),
            format!("{errors:#?}"),
            format!("{loaded}"),
            format!("{loaded:?}"),
        ] {
            assert!(!text.contains("hunter2"), "{text}\n---\n{source}");
            assert!(!text.contains("BEGIN"), "{text}");
        }
    }
    std::fs::remove_dir_all(&folder).unwrap();
    let snapshot = ok(&key("{ file = '/hunter2/no-such-file' }"));
    assert!(!format!("{snapshot:?}{snapshot:#?}").contains("hunter2"));
}

// ---------------------------------------------------------------- hostile files

#[test]
fn nesting_on_a_small_stack() {
    let nested = |levels: usize, parts: usize| {
        let key = vec!["a"; parts].join(".");
        let mut text = format!("{key} = 1");
        for _ in 0..levels {
            text = format!("{key} = {{ {text} }}");
        }
        text + "\n"
    };
    std::thread::Builder::new()
        .stack_size(2 * 1024 * 1024)
        .spawn(move || {
            for (levels, parts) in [(80, 79), (79, 79), (78, 80), (80, 1), (200, 200)] {
                let text = nested(levels, parts);
                err(&text);
                err(&with(&text));
                err(&format!("version = 2\n{text}"));
            }
            err(&("a = ".to_owned() + &"[".repeat(1_000_000)));
            err(&("[".to_owned() + &"a.".repeat(500_000) + "a]"));
        })
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn size_limit() {
    let mut source = with("# é");
    let missing = 1024 * 1024 - source.len();
    source += &"x".repeat(missing);
    ok(&source);
    let path = std::env::temp_dir().join(format!("igw005-qa-size-{}", std::process::id()));
    std::fs::write(&path, &source).unwrap();
    assert!(load(&path).is_ok());
    source.push('x');
    err(&source);
    std::fs::write(&path, &source).unwrap();
    assert!(load(&path).is_err());
    std::fs::remove_file(&path).unwrap();
    // Endless: this returns only when the rest is not read.
    assert!(load(std::path::Path::new("/dev/zero")).is_err());
    assert!(load(&std::env::temp_dir()).is_err());
}

#[test]
fn invalid_utf8() {
    let mut source = b"# \xC3\xA9 ".to_vec();
    source.extend(b"\xFF\nversion = 2\n");
    let errors = compile(&source).err().unwrap();
    assert_eq!(places(&errors), [(1, 5)]);
}

#[test]
fn snapshots_from_many_threads_are_equal() {
    let source = with("[headers]\nremove = ['X-B', 'X-A']\nallow = ['b_b', 'a_a']\n");
    let first = ok(&source);
    std::thread::scope(|scope| {
        for _ in 0..16 {
            scope.spawn(|| {
                let again = ok(&source);
                assert_eq!(first, again);
                assert_eq!(format!("{first:?}"), format!("{again:?}"));
            });
        }
    });
}

#[test]
fn snapshots_from_two_processes_are_equal() {
    const CHILD: &str = "IGW005_QA_CHILD";
    let routes: String = (0..40)
        .map(|i| {
            route(
                &format!("r{i}"),
                &format!("h{}", i % 7),
                "exact",
                &format!("/{i}"),
                "",
            )
        })
        .collect();
    let text = format!("{:?}", ok(&file(LISTENER, UPSTREAM, &routes, "")));
    if std::env::var_os(CHILD).is_some() {
        println!("<<{text}>>");
        return;
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "snapshots_from_two_processes_are_equal",
            "--nocapture",
        ])
        .env(CHILD, "1")
        .output()
        .unwrap();
    let output = String::from_utf8(output.stdout).unwrap();
    assert!(output.contains(&format!("<<{text}>>")), "{output}");
}

/// `§` marks where the design puts the error.
#[test]
fn positions_of_schema_errors() {
    let tls = |t: &str| with("").replacen("plaintext = true", t, 1);
    let top = |t: &str| with("").replacen("version = 1", &format!("version = 1\n{t}"), 1);
    let cases = [
        // A missing field points to its table.
        tls("tls = §{ private_key = { file = '/k' } }"),
        tls("tls = { certificate = '/é', private_key = §{} }"),
        tls("§[listeners.tls]\ncertificate = '/c'"),
        with("§[[routes]]\nname = 'b'\n"),
        with("")
            .replacen("[[listeners]]", "§[[listeners]]", 1)
            .replacen("plaintext = true\n", "", 1),
        // Wrong types, also in a list.
        top("limits = §3"),
        top("limits = §[1, 2, 3]"),
        top("limits = §1979-05-27"),
        with("[headers]\nremove = ['a', 'é', §3]\n"),
        with("").replace("['h']", "§'h'"),
        with("").replace("['h']", "['é', §3]"),
        // Duplicates point to the second one.
        with("[limits]\nmax_body_bytes = 5\n§max_body_bytes = 6\n"),
        tls("tls = { certificate = '/é', §certificate = '/c' }"),
        with("[limits]\n[§limits]\n"),
        // Syntax
        with("odd = 'é' §y\n"),
        with("§= 1\n"),
        // Counts point to the first entry too many.
        with(&LISTENER.replace("[[", "§[[")),
        with("methods = §[]\n"),
        with("").replacen("plaintext = true", "plaintext = §false", 1),
        with("methods = ['GET', §'GET']\n"),
    ];
    for marked in cases {
        for (bom, newline) in [("", "\n"), ("\u{FEFF}", "\r\n")] {
            let marked = marked.replace('\n', newline);
            let source = format!("{bom}{}", marked.replace('§', ""));
            let errors = err(&source);
            assert_eq!(
                places(&errors),
                [position(&marked, "§")],
                "{errors}\n---\n{marked}"
            );
        }
    }
}

/// With more than 100 errors, the first 100 of the file are reported, not the first 100 found.
#[test]
fn the_first_100_errors_are_reported() {
    let routes: String = (0..150)
        .map(|i| route(&format!("R{i}"), "h", "exact", &format!("/{i}"), ""))
        .collect();
    let source =
        format!("version = 1\n{routes}{LISTENER}{UPSTREAM}[limits]\nmax_header_count = 0\n");
    let lines = source
        .lines()
        .enumerate()
        .filter(|(_, l)| l.starts_with("name = 'R"));
    let expected: Vec<_> = lines.map(|(i, _)| (i + 1, 8)).take(100).collect();
    assert_eq!(places(&err(&source)), expected);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(1000))]

    /// Fragments in random places of a valid file, or alone. Every error is inside the file.
    #[test]
    fn compile_never_panics(
        alone in any::<bool>(),
        parts in prop::collection::vec((any::<prop::sample::Index>(), prop::sample::select(vec![
            &b"\xFF"[..], b"\xEF\xBB\xBF", b"\0", b"\r", b"\n", b"[", b"]", b"[[", b"{", b"}", b"'",
            b"\"", b"'''", b"=", b".", b",", b"#", b"-", b"1979-05-27", b"\xC3\xA9", b"1e9", b"inf",
            b"[routes]", b"version", b"\\u", b"0x",
        ])), 0..12),
    ) {
        let mut source = if alone { Vec::new() } else { with("").into_bytes() };
        for (at, part) in parts {
            let at = at.index(source.len() + 1);
            source.splice(at..at, part.iter().copied());
        }
        if let Err(errors) = compile(&source) {
            prop_assert!(!errors.as_slice().is_empty());
            prop_assert!(places(&errors).is_sorted());
            let text = String::from_utf8_lossy(&source);
            for (line, column) in places(&errors) {
                let text = text.split('\n').nth(line - 1);
                prop_assert!(text.is_some_and(|t| column <= t.chars().count() + 1));
            }
        }
    }
}

// ---------------------------------------------------------------- review round 1

#[test]
fn isatap_addresses() {
    for four in ["0", "1", "100", "1ff", "200", "201", "ffff"] {
        for five in ["5efd", "5efe", "5eff", "efe5"] {
            for start in ["fd00:0:0:0", "2a00:1:2:3", "0:0:0:0", "fe80:0:0:0"] {
                for end in ["a9fe:a9fe", "7f00:1", "0:0", "ffff:ffff"] {
                    let ip: Ipv6Addr = format!("{start}:{four}:{five}:{end}").parse().unwrap();
                    check_address(ip.into());
                }
            }
        }
    }
    for address in [
        "[::ffff:0:169.254.169.254]:80",
        "[::ffff:0:7f00:1]:80",
        "[fd00::5efe:169.254.169.254]:80",
        "[fd00::200:5efe:127.0.0.1]:80",
    ] {
        for class in ["loopback", "link-local", "metadata"] {
            assert!(!upstream_accepts(address, &[class]), "{address} {class}");
        }
        assert!(!upstream_accepts(address, &[]), "{address}");
    }
    assert!(upstream_accepts("[fd00::1:5efe:7f00:1]:80", &[]));
}

#[test]
fn listener_ranges() {
    for (address, good) in [
        ("223.255.255.255", true),
        ("224.0.0.0", false),
        ("224.0.0.1", false),
        ("239.255.255.255", false),
        ("240.0.0.0", false),
        ("240.0.0.1", false),
        ("255.255.255.255", false),
        ("0.0.0.0", true),
        ("127.0.0.1", true),
        ("169.254.169.254", true),
        ("[::]", true),
        ("[::1]", true),
        ("[fe80::1]", true),
        ("[feff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]", true),
        ("[ff00::]", false),
        ("[::ffff:223.255.255.255]", true),
        ("[::ffff:0.0.0.0]", true),
        ("[::ffff:224.0.0.0]", false),
        ("[::ffff:224.0.0.1]", false),
        ("[::ffff:f000:1]", false),
        ("[::ffff:255.255.255.255]", false),
        ("[ff02::1]", false),
        ("[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]", false),
    ] {
        let source = with("").replace("0.0.0.0:80", &format!("{address}:80"));
        if good {
            ok(&source);
        } else {
            err_at(&source, &format!("'{address}:80'"));
        }
    }
}

#[test]
fn integer_spellings_and_arrays_for_tables() {
    for value in ["0x400", "1_024", "0b100_0000_0000", "0o2000", "+1024"] {
        let snapshot = ok(&with(&format!("[limits]\nmax_header_bytes = {value}\n")));
        assert_eq!(snapshot.limits().max_header_bytes, 1024, "{value}");
    }
    let top = |t: &str| with("").replacen("version = 1", &format!("version = 1\n{t}"), 1);
    let tls = |t: &str| with("").replacen("plaintext = true", t, 1);
    let mut cases = vec![
        top("limits = §[1024]"),
        top("limits = §[]"),
        top("timeouts = §[1000, 1000]"),
        top("headers = §[['x-a'], [], []]"),
        tls("tls = §['/c', { file = '/k' }]"),
        tls("tls = { certificate = '/c', private_key = §['/k'] }"),
        with("").replacen(
            "'10.0.0.1:80'\nplaintext = true",
            "'10.0.0.1:80'\ntls = §['s']",
            1,
        ),
    ];
    for (table, key, entry) in [
        (LISTENER, "listeners", "['0.0.0.0:80']"),
        (UPSTREAM, "upstreams", "['u', '10.0.0.1:80']"),
        (ROUTE, "routes", "['r', ['h'], 'exact', '/', 'u']"),
    ] {
        cases.push(top(&format!("{key} = [§{entry}]")).replace(table, ""));
    }
    for marked in cases {
        let source = marked.replace('§', "");
        let errors = err(&source);
        assert_eq!(
            places(&errors),
            [position(&marked, "§")],
            "{errors}\n{marked}"
        );
        assert!(errors.to_string().contains("wrong type"), "{errors}");
    }
}

#[test]
fn version_2_that_does_not_parse() {
    for (rest, needle) in [("a = é\n", "é"), ("a = 1\na = 2\n", "a = 2")] {
        let text = err_at(&format!("version = 2\n{rest}"), needle);
        assert!(!text.contains("version"), "{text}");
    }
}

/// The comparison of the file: every character other than a letter or digit counts as `-`.
fn strict(name: &str) -> String {
    let fold = |c: char| {
        if c.is_ascii_alphanumeric() {
            c.to_ascii_lowercase()
        } else {
            '-'
        }
    };
    name.chars().map(fold).collect()
}

/// Where the design puts the errors for names that appear twice: at the entry in `allow` if one
/// is involved, otherwise at the second name in the file.
#[test]
fn names_that_appear_twice() {
    let lists = ["reject", "remove", "allow"];
    // `x.a` is legal in every list, `X-A` is not in `allow`.
    let pairs = [
        ("x.a", "X_A"),
        ("x_a", "x_a"),
        ("X-A", "x.a"),
        ("x!a", "X-A"),
    ];
    for (first, second) in pairs {
        for one in lists {
            for two in lists {
                if one == "allow" && first == "X-A" || two == "allow" && second == "X-A" {
                    continue;
                }
                let marked = if one == two {
                    format!("{one} = ['x-other_1', '{first}', §'{second}']\n")
                } else if one == "allow" {
                    format!("{one} = ['x_o', §'{first}']\n{two} = ['é'.len, '{second}']\n")
                } else {
                    format!("{one} = ['x_o', '{first}']\n{two} = ['x_p', §'{second}']\n")
                };
                let marked = with(&format!(
                    "[headers]\n{}",
                    marked.replace("'é'.len", "'x_p'")
                ));
                let errors = err(&marked.replace('§', ""));
                assert_eq!(
                    places(&errors),
                    [position(&marked, "§")],
                    "{errors}\n{marked}"
                );
            }
        }
    }
    // Names that only look alike.
    ok(&with(
        "[headers]\nreject = ['X-A']\nremove = ['XA', 'X-A-']\nallow = ['x_a_b']\n",
    ));
}

#[test]
fn a_star_is_rejected_in_every_list() {
    for list in ["reject", "remove", "allow"] {
        for name in ["X-Internal-*", "*", "*_a", "a_*_b"] {
            let source = with(&format!("[headers]\n{list} = ['{name}']\n"));
            err_at(&source, &format!("'{name}'"));
        }
    }
}

fn header_name() -> impl Strategy<Value = String> {
    let builtin = [REJECTED, REMOVED, STRUCTURAL].concat();
    let mut words: Vec<String> = builtin.iter().map(|n| (*n).to_owned()).collect();
    for prefix in REMOVED_PREFIXES {
        words.extend(["", "For", "x-y"].map(|end| format!("{prefix}{end}")));
    }
    let more = [
        "api-key",
        "X-Forwarded",
        "X-Consumer",
        "Proxy-User",
        "x",
        "a-b-c",
        "X-Remote-User",
    ];
    words.extend(more.map(String::from));
    let marks = prop::collection::vec(prop::sample::select(vec!['-', '-', '_', '.', '~', '!']), 6);
    (prop::sample::select(words), marks, any::<bool>()).prop_map(|(word, marks, upper)| {
        let mut marks = marks.into_iter();
        let word = if upper {
            word.to_ascii_uppercase()
        } else {
            word
        };
        word.chars()
            .map(|c| {
                if c == '-' {
                    marks.next().unwrap_or('-')
                } else {
                    c
                }
            })
            .collect()
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(3000))]

    /// A file with one configured name is accepted exactly when the design says so, and then the
    /// gateway does what the file says, for every spelling the request comparison treats as equal.
    #[test]
    fn configured_names_match_the_oracle(name in header_name(), list in 0..3usize) {
        let key = strict(&name);
        let is = |list: &[&str]| list.iter().any(|n| strict(n) == key);
        let special = name.contains(|c: char| !c.is_ascii_alphanumeric() && c != '-');
        let removed = is(REMOVED) || REMOVED_PREFIXES.iter().any(|p| key.starts_with(&strict(p)));
        let expected = !is(STRUCTURAL) && match list {
            0 => true,
            1 => !is(REJECTED),
            _ => special && !is(REJECTED) && !removed,
        };
        let field = ["reject", "remove", "allow"][list];
        let source = with(&format!("[headers]\n{field} = ['{name}']\n"));
        let result = compile(source.as_bytes());
        prop_assert_eq!(result.is_ok(), expected, "{} {}: {:?}", field, name, result.err());
        if let Ok(snapshot) = result {
            let action = [HeaderAction::Reject, HeaderAction::Remove, HeaderAction::Forward][list];
            let cases = [name.clone(), name.to_ascii_lowercase(), name.to_ascii_uppercase()];
            for spelling in cases {
                prop_assert_eq!(snapshot.header_action(&spelling), action, "{}", spelling);
            }
            if list < 2 {
                let swapped: String = name
                    .chars()
                    .map(|c| match c { '-' => '_', '_' => '-', c => c })
                    .collect();
                prop_assert_eq!(snapshot.header_action(&swapped), action, "{}", swapped);
            }
        }
    }
}
