//! Written from `docs/architecture/configuration.md`, not from the implementation.
//! An ignored test, if there is one, belongs to an open finding, see SECURITY_FINDINGS.md.

use std::net::Ipv6Addr;

use gateway_config::{HeaderAction, Lookup, Snapshot, compile};
use gateway_core::{CanonicalHost, CanonicalPath};

fn file(address: &str, upstream: &str, rest: &str) -> String {
    format!(
        "version = 1\nlisteners = [{{ address = '192.0.2.1:80', plaintext = true }}]\n\
         upstreams = [{{ name = 'u', address = '{address}', plaintext = true, {upstream} }}]\n\
         {rest}"
    )
}

const ROUTE: &str =
    "routes = [{ name = 'r', hosts = ['h'], match = 'prefix', path = '/', upstream = 'u' }]\n";

fn accepts_address(address: &str, upstream: &str) -> bool {
    compile(file(address, upstream, ROUTE).as_bytes()).is_ok()
}

fn with_headers(headers: &str) -> Result<Snapshot, String> {
    let source = file("10.0.0.1:80", "", &format!("{ROUTE}[headers]\n{headers}\n"));
    compile(source.as_bytes()).map_err(|errors| errors.to_string())
}

const EVERY_CLASS: [&str; 4] = [
    "",
    "allow_address_classes = ['loopback']",
    "allow_address_classes = ['link-local']",
    "allow_address_classes = ['metadata']",
];

/// No IPv6 spelling of a dangerous IPv4 address passes, whatever class is allowed.
#[test]
fn ipv4_inside_ipv6_never_passes() {
    for v4 in [
        "7f00:1",
        "a9fe:a9fe",
        "a9fe:aa02",
        "a00:1",
        "0:0",
        "6464:64c8",
    ] {
        let (high, low) = v4.split_once(':').unwrap();
        for address in [
            format!("::ffff:{v4}"),
            format!("0:0:0:0:0:FFFF:{v4}"),
            format!("64:ff9b::{v4}"),
            format!("64:ff9b:1::{v4}"),
            format!("64:ff9b:1:{high}:{low}::"),
            format!("2002:{v4}::"),
            format!("2002:{v4}::1"),
            format!("2001:0:{v4}::"),
            format!("2001::{v4}"),
        ] {
            address.parse::<Ipv6Addr>().expect(&address);
            for class in EVERY_CLASS {
                assert!(
                    !accepts_address(&format!("[{address}]:80"), class),
                    "{address} {class}"
                );
            }
        }
    }
    for address in [
        "::7f00:1",
        "::a9fe:a9fe",
        "::2",
        "::127.0.0.1",
        "::ffff:127.0.0.1",
    ] {
        for class in EVERY_CLASS {
            assert!(
                !accepts_address(&format!("[{address}]:80"), class),
                "{address} {class}"
            );
        }
    }
}

#[test]
fn other_spellings_of_an_address_do_not_parse() {
    for address in [
        "2130706433:80",
        "0x7f000001:80",
        "127.1:80",
        "127.0.0.01:80",
        "0177.0.0.1:80",
        "127.0.0.1",
        "127.0.0.1:",
        "127.0.0.1:0",
        "127.0.0.1:00",
        "127.0.0.1:080",
        "127.0.0.1:+80",
        "127.0.0.1:65536",
        " 127.0.0.1:80",
        "127.0.0.1:80 ",
        "localhost:80",
        "[127.0.0.1]:80",
        "[::1]",
        "::1:80",
        "[::1%1]:80",
        "[::1%25lo]:80",
        "[fe80::1]:80",
        "[febf::1]:80",
        "１２７.0.0.1:80",
        "127。0。0。1:80",
        "u@127.0.0.1:80",
        "http://127.0.0.1:80",
    ] {
        for class in EVERY_CLASS {
            assert!(!accepts_address(address, class), "{address} {class}");
        }
    }
}

#[test]
fn a_class_allows_only_itself() {
    let addresses = [
        ("127.0.0.1:80", 1),
        ("127.255.255.255:80", 1),
        ("[::1]:80", 1),
        ("[0:0:0:0:0:0:0:1]:80", 1),
        ("169.254.1.1:80", 2),
        ("169.254.169.253:80", 2),
        ("169.254.169.254:80", 3),
        ("[fd00:ec2::254]:80", 3),
        ("[FD20:CE:0::254]:80", 3),
        ("100.100.100.200:80", 3),
        ("168.63.129.16:80", 3),
    ];
    for (address, allowed) in addresses {
        for (index, class) in EVERY_CLASS.iter().enumerate() {
            assert_eq!(
                accepts_address(address, class),
                index == allowed,
                "{address} {class}"
            );
        }
    }
    assert!(!accepts_address(
        "127.0.0.1:80",
        "allow_address_classes = ['Loopback']"
    ));
    assert!(!accepts_address(
        "10.0.0.1:80",
        "allow_address_classes = ['loopback']"
    ));
}

/// SEC-016. Credential endpoints that need no exception, or only `link-local`.
#[test]
fn sec_016_credential_endpoints_are_metadata() {
    for address in ["169.254.170.2:80", "169.254.170.23:80", "[fd00:ec2::23]:80"] {
        assert!(!accepts_address(address, EVERY_CLASS[0]), "{address}");
        assert!(!accepts_address(address, EVERY_CLASS[2]), "{address}");
        assert!(accepts_address(address, EVERY_CLASS[3]), "{address}");
    }
}

/// SEC-017. IPv4-translated (`::ffff:0:0:0/96`) and ISATAP addresses.
#[test]
fn sec_017_other_ipv4_in_ipv6_forms() {
    for address in [
        "::ffff:0:169.254.169.254",
        "::ffff:0:7f00:1",
        "fd00::5efe:169.254.169.254",
        "fd00::200:5efe:127.0.0.1",
    ] {
        assert!(
            !accepts_address(&format!("[{address}]:80"), ""),
            "{address}"
        );
    }
}

/// SEC-018. The same kind of header as `X-Real-IP` and `Remote-User`.
#[test]
fn sec_018_client_address_and_proxy_headers_are_removed() {
    let snapshot = with_headers("").unwrap();
    for name in [
        "True-Client-IP",
        "Client-IP",
        "X-Client-IP",
        "CF-Connecting-IP",
        "CF-Connecting-IPv6",
        "Fastly-Client-IP",
        "X-Forwarded",
        "Forwarded-For",
        "X-Cluster-Client-IP",
        "Proxy",
    ] {
        for spelled in [
            name.to_owned(),
            name.to_ascii_lowercase(),
            name.to_ascii_uppercase().replace('-', "_"),
            name.replacen('-', "_", 1),
        ] {
            let action = snapshot.header_action(&spelled);
            assert_eq!(action, HeaderAction::Remove, "{spelled}");
        }
    }
    // The new names are whole names, not prefixes.
    for name in [
        "X-Forwardedness",
        "Forwarded-Fort",
        "CF-Ray",
        "Proxy-Authorization",
    ] {
        assert_eq!(
            snapshot.header_action(name),
            HeaderAction::Forward,
            "{name}"
        );
    }
}

/// SEC-019. CGI-style servers can turn every special character into `_`, not only `-`.
#[test]
fn sec_019_other_separators_cannot_be_allowed() {
    for name in [
        "x.forwarded.for",
        "script.name",
        "X-Forwarded.For",
        "content.length",
    ] {
        assert!(
            with_headers(&format!("allow = ['{name}']")).is_err(),
            "{name}"
        );
    }
}

/// Every mix of `-` and `_` and of letter case, and `allow` cannot lift any of them.
#[test]
fn protected_headers_in_every_spelling() {
    let snapshot = with_headers("allow = ['api_key']").unwrap();
    let cases = [
        ("x-forwarded-for", HeaderAction::Remove),
        ("x-original-url", HeaderAction::Remove),
        ("x-consumer-id", HeaderAction::Remove),
        ("x-real-ip", HeaderAction::Remove),
        ("script-name", HeaderAction::Remove),
        ("remote-user", HeaderAction::Remove),
        ("x-http-method-override", HeaderAction::Reject),
        ("x-method-override", HeaderAction::Reject),
    ];
    for (name, expected) in cases {
        let dashes = name.matches('-').count();
        for mask in 0..1_u32 << dashes {
            let mut index = 0;
            let spelled: String = name
                .chars()
                .map(|c| {
                    if c != '-' {
                        return if index % 2 == 0 {
                            c.to_ascii_uppercase()
                        } else {
                            c
                        };
                    }
                    index += 1;
                    if mask & (1 << (index - 1)) == 0 {
                        '-'
                    } else {
                        '_'
                    }
                })
                .collect();
            assert_eq!(snapshot.header_action(&spelled), expected, "{spelled}");
            assert!(
                with_headers(&format!("allow = ['{spelled}']")).is_err(),
                "{spelled}"
            );
        }
    }
    for name in ["api-key", "API-KEY"] {
        assert_eq!(snapshot.header_action(name), HeaderAction::Forward);
    }
    for name in [
        "api_key ",
        " api_key",
        "api_key\0",
        "api.key",
        "apı_key",
        "X-Real-IP ",
        "x\u{212A}",
    ] {
        assert_eq!(
            snapshot.header_action(name),
            HeaderAction::Remove,
            "{name:?}"
        );
    }
    for list in ["allow", "remove", "reject"] {
        for name in [
            "TRANSFER_encoding",
            "content_length",
            "hOsT",
            "keep_alive",
            "a:b",
            "a\\r",
            "é",
            "",
        ] {
            assert!(
                with_headers(&format!("{list} = ['{name}']")).is_err(),
                "{list} {name}"
            );
        }
    }
}

/// A host is accepted only if a second, simple definition of its form holds for the result.
#[test]
fn hosts_have_one_reading() {
    let pieces = [
        "a", "B", "1", "0x1", "127", "-", "_", ".", ":", "80", "[", "]", "::1", "@", "%", "/", " ",
        "\0", ",",
    ];
    let mut accepted = 0;
    let total = pieces.len().pow(4);
    for number in 0..total {
        let mut rest = number;
        let mut text = String::new();
        for _ in 0..4 {
            text += pieces[rest % pieces.len()];
            rest /= pieces.len();
        }
        let Ok(host) = CanonicalHost::parse(text.as_bytes()) else {
            continue;
        };
        accepted += 1;
        let host = host.as_str();
        assert_eq!(
            CanonicalHost::parse(host.as_bytes()).unwrap().as_str(),
            host
        );
        if let Some(ip) = host.strip_prefix('[') {
            let ip = ip.strip_suffix(']').unwrap();
            assert_eq!(ip.parse::<Ipv6Addr>().unwrap().to_string(), ip);
            continue;
        }
        assert!(
            host.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_.".contains(&b)),
            "{text}"
        );
        assert!(
            host.split('.')
                .all(|l| !l.is_empty() && !l.starts_with('-') && !l.ends_with('-')),
            "{text}"
        );
        // The host is what comes before the first colon, so no other parser can see another one.
        let name = text.split(':').next().unwrap().to_ascii_lowercase();
        assert_eq!(name.strip_suffix('.').unwrap_or(&name), host, "{text}");
    }
    assert!(accepted > 1000, "{accepted}");
    for host in [
        &b"a\xff"[..],
        b"a\xc3\xa9",
        b"h:",
        b"h:-1",
        b"h:80:80",
        b"h:80 ",
        b"h.:80.",
        b"[::1]a",
        b"[::1]:",
        b"[::1]]",
    ] {
        assert!(CanonicalHost::parse(host).is_err(), "{host:?}");
    }
}

fn selected(snapshot: &Snapshot, host: &str, method: &str, path: &str) -> String {
    let host = CanonicalHost::parse(host.as_bytes()).unwrap();
    let path = CanonicalPath::parse(path.as_bytes()).unwrap();
    match snapshot.route(&host, method, &path) {
        Lookup::Route(route) => route.name.clone(),
        Lookup::MethodNotAllowed(_) => "405".to_owned(),
        Lookup::NoRoute(_) => "404".to_owned(),
    }
}

/// A variant of a strict route's path never reaches the wide route behind it.
#[test]
fn a_variant_never_falls_through_to_a_wider_route() {
    for kind in ["exact", "prefix"] {
        let routes = format!(
            "routes = [\n\
             {{ name = 'wide', hosts = ['h', 'other'], match = 'prefix', path = '/', upstream = 'u' }},\n\
             {{ name = 'mid', hosts = ['h'], match = 'prefix', path = '/v1', upstream = 'u' }},\n\
             {{ name = 'strict', hosts = ['h'], match = '{kind}', path = '/v1/admin', methods = ['GET'], upstream = 'u' }},\n]\n"
        );
        let snapshot = compile(file("10.0.0.1:80", "", &routes).as_bytes()).unwrap();
        for path in ["/v1/admin", "/v1/%61dmin", "/%76%31/admin"] {
            assert_eq!(selected(&snapshot, "H:1", "GET", path), "strict");
            for method in ["POST", "get", "GET ", "", "HEAD", "PROPFIND"] {
                assert_eq!(selected(&snapshot, "h", method, path), "405", "{method}");
            }
            assert_eq!(selected(&snapshot, "other", "POST", path), "wide");
        }
        for path in [
            "/v1/Admin",
            "/V1/admin",
            "/v1/ADMIN/",
            "/v1/admin.json",
            "/v1/admin.",
            "/v1/admin./",
            "/v1/%41dmin",
            "/v1/admin%2Ejson",
            "/V1/x",
            "/v1.0/x",
        ] {
            assert_eq!(
                selected(&snapshot, "h", "GET", path),
                "404",
                "{kind} {path}"
            );
        }
        assert_eq!(selected(&snapshot, "h", "GET", "/v1/administrator"), "mid");
        assert_eq!(selected(&snapshot, "h2", "GET", "/v1/admin"), "404");
    }
}

/// The secret is put in every value position, next to every kind of mistake. It has a `=`, because
/// names and hosts that pass their character check are printed on purpose.
#[test]
fn errors_never_contain_a_value() {
    const SECRET: &str = "hunter2=S3CR3T";
    let valid = file("10.0.0.1:80", "", ROUTE);
    let mut sources = Vec::new();
    let tls = |key: &str| {
        valid.replacen(
            "plaintext = true",
            &format!("tls = {{ certificate = '/c', private_key = {key} }}"),
            1,
        )
    };
    for key in [
        format!("'{SECRET}'"),
        format!("['{SECRET}']"),
        format!("{{ file = '{SECRET}' }}"),
        format!("{{ file = ['{SECRET}'] }}"),
        format!("{{ file = {{ x = '{SECRET}' }} }}"),
        format!("{{ value = '{SECRET}' }}"),
        format!("{{ file = '/k', file = '{SECRET}' }}"),
        format!("{{ file = '{SECRET} }}"),
        format!("{{ file = \"{SECRET}\\q\" }}"),
        format!("{{ file = '''-----BEGIN\n{SECRET}\n''' }}"),
        format!("{{ file = '/k' }} {SECRET}"),
        format!("{{ file = {SECRET} }}"),
    ] {
        sources.push(tls(&key));
    }
    // Every quoted value of the file, one at a time.
    let parts: Vec<_> = valid.split('\'').collect();
    for index in (1..parts.len()).step_by(2) {
        let mut parts = parts.clone();
        parts[index] = SECRET;
        sources.push(parts.join("'"));
    }
    for line in [
        format!("limits = '{SECRET}'"),
        format!("[limits]\nmax_body_bytes = '{SECRET}'"),
        format!("[headers]\nallow = ['{SECRET}']"),
        format!("[headers]\nallow = ['{SECRET} x']"),
        format!("x = \"unknown field `{SECRET}`, expected \""),
        format!("version = '{SECRET}'"),
    ] {
        sources.push(format!("{valid}{line}\n"));
    }
    for source in sources {
        let Err(errors) = compile(source.as_bytes()) else {
            panic!("accepted: {source}");
        };
        let text = format!("{errors} {errors:?}");
        assert!(
            !text.contains("hunter2") && !text.contains("S3CR3T"),
            "{text}"
        );
        assert!(!text.contains("internal error"), "{text}");
    }
}

/// Files of the largest size that aim at quadratic checks. Debug builds take below 1 second.
#[test]
fn hostile_files_end_quickly() {
    let fill = |head: String, unit: &dyn Fn(usize) -> String, tail: &str| {
        let mut text = head;
        for index in 0.. {
            let next = unit(index);
            if text.len() + next.len() + tail.len() > 1024 * 1024 {
                break;
            }
            text += &next;
        }
        text + tail
    };
    let routes = file("10.0.0.1:80", "", "routes = [");
    let deep = vec!["a"; 79].join(".");
    let hosts: Vec<_> = (0..16).map(|index| format!("'h{index}'")).collect();
    let hosts = hosts.join(",");
    let sources = [
        fill("version = 1\n".into(), &|i| format!("k{i}=1\n"), ""),
        fill(
            "version = 1\n".into(),
            &|i| format!("[{}.k{i}]\n", &deep[..150]),
            "",
        ),
        fill("version = 1\nx = [".into(), &|_| "{},".into(), "]"),
        fill(
            routes.clone(),
            &|i| format!("{{name='r{i}',hosts=['h'],match='exact',path='/A',upstream='u'}},"),
            "]",
        ),
        fill(
            routes.clone(),
            &|i| format!("{{name='r{i}',hosts=[{hosts}],match='exact',path='/{i}',upstream='u'}},"),
            "]",
        ),
        fill(
            routes,
            &|_| "{name='R',hosts=['H'],match='q',path='q',upstream='Q'},".into(),
            "]",
        ),
        "version = 1\nx = ".to_owned() + &"[".repeat(1_000_000),
    ];
    for source in sources {
        let start = std::time::Instant::now();
        let result = std::thread::Builder::new()
            .stack_size(2 * 1024 * 1024)
            .spawn(move || compile(source.as_bytes()).is_err())
            .unwrap()
            .join();
        assert!(result.unwrap());
        assert!(start.elapsed().as_secs() < 10, "{:?}", start.elapsed());
    }
}

/// Nothing insecure is a default or is accepted together with its opposite.
#[test]
fn insecure_settings_need_an_explicit_choice() {
    let valid = file("10.0.0.1:80", "", ROUTE);
    let upstream = "address = '10.0.0.1:80', plaintext = true";
    assert!(valid.contains(upstream));
    for replacement in [
        "address = '10.0.0.1:80'",
        "address = '10.0.0.1:80', plaintext = false",
        "address = '10.0.0.1:80', protocol = 'http2', plaintext = true",
        "address = '10.0.0.1:80', protocol = 'h2c', plaintext = true",
        "address = '10.0.0.1:80', tls = {}",
        "address = '10.0.0.1:80', tls = { server_name = '' }",
        "address = '10.0.0.1:80', tls = { server_name = '.' }",
        "address = '10.0.0.1:80', tls = { server_name = '10.0.0.1' }",
        "address = '10.0.0.1:80', tls = { server_name = '[::1]' }",
        "address = '10.0.0.1:80', tls = { server_name = '*.a.example' }",
        "address = '10.0.0.1:80', tls = { server_name = 'a.example\\u0000' }",
        "address = '10.0.0.1:80', tls = { server_name = 'a.example', verify = false }",
        "address = '10.0.0.1:80', tls = { server_name = 'a.example', ca_file = '' }",
        "address = '10.0.0.1:80', tls = { server_name = 'a.example', ca_file = 'ca.pem' }",
        "address = '10.0.0.1:80', tls = { server_name = 'a.example' }, plaintext = true",
    ] {
        let source = valid.replace(upstream, replacement);
        assert!(compile(source.as_bytes()).is_err(), "{replacement}");
    }
    let secure = "address = '10.0.0.1:80', tls = { server_name = 'a.example' }";
    assert!(compile(valid.replace(upstream, secure).as_bytes()).is_ok());
}

/// SEC-022. The metadata server of GKE needs only `link-local`.
#[test]
fn sec_022_gke_metadata_server_is_metadata() {
    assert!(!accepts_address("169.254.169.252:988", EVERY_CLASS[2]));
    assert!(accepts_address("169.254.169.252:988", EVERY_CLASS[3]));
}

/// The neighbours of the new addresses and forms keep their own class.
#[test]
fn new_address_rules_are_not_too_wide() {
    for address in [
        "[fd00:ec2::22]:80",
        "[fd00:ec2::24]:80",
        "[fd00:ec2:0:1::23]:80",
        "[fd00:c1::a9fe:a9fd]:80",
        "[fd00:42::43]:80",
        "192.0.0.191:80",
        "192.0.0.193:80",
        "[2001:db8::100:5efe:a00:1]:80",
        "[2001:db8::5eff:a00:1]:80",
        "[2001:db8:0:5efe::1]:80",
        "[0:0:0:1:ffff:0:a00:1]:80",
    ] {
        assert!(accepts_address(address, ""), "{address}");
    }
    for address in ["169.254.170.1:80", "169.254.170.24:80", "169.254.42.43:80"] {
        assert!(!accepts_address(address, ""), "{address}");
        assert!(accepts_address(address, EVERY_CLASS[2]), "{address}");
    }
    for prefix in ["2001:db8:1:2", "fd00:1:2:3", "2600:0:0:0", "0:0:0:0"] {
        for id in ["0:5efe", "200:5efe"] {
            for class in EVERY_CLASS {
                let address = format!("[{prefix}:{id}:a9fe:a9fe]:80");
                assert!(!accepts_address(&address, class), "{address} {class}");
            }
        }
    }
}

/// Each separator that a token can have, in each place of a name.
#[test]
fn no_separator_makes_a_protected_name_acceptable() {
    let protected = [
        "X-Forwarded-For",
        "X-Consumer-Id",
        "X-Original-Url",
        "X-Rewrite-Url",
        "Script-Name",
        "Remote-User",
        "Path-Info",
        "X-Real-Ip",
        "True-Client-Ip",
        "Client-Ip",
        "X-Client-Ip",
        "X-Cluster-Client-Ip",
        "X-Http-Method",
        "X-Method-Override",
        "X-Envoy-Original-Path",
        "CF-Connecting-IP",
        "CF-Connecting-IPv6",
        "Fastly-Client-IP",
        "X-Forwarded",
        "Forwarded-For",
        "Content-Length",
        "Transfer-Encoding",
        "Keep-Alive",
        "Proxy-Connection",
    ];
    for separator in "!#$%&+.^_`|~".chars() {
        for name in protected {
            for spelled in [
                name.replace('-', &separator.to_string()),
                name.replacen('-', &separator.to_string(), 1),
            ] {
                // Single quotes, so that TOML takes every character as it is.
                let result = with_headers(&format!("allow = ['{spelled}']"));
                assert!(result.is_err(), "{spelled}");
            }
        }
    }
}

/// `allow` never lifts a name that `reject` or `remove` covers, in any order and spelling.
#[test]
fn configured_lists_cannot_contradict_each_other() {
    for list in ["reject", "remove"] {
        for listed in ["X-Internal-User", "x_internal_user", "X.Internal.User"] {
            for allowed in ["x_internal_user", "X.INTERNAL.USER", "x~internal_user"] {
                for lines in [
                    format!("{list} = ['{listed}']\nallow = ['{allowed}']"),
                    format!("allow = ['{allowed}']\n{list} = ['{listed}']"),
                ] {
                    assert!(with_headers(&lines).is_err(), "{lines}");
                }
            }
        }
    }
    assert!(with_headers("reject = ['X-A']\nremove = ['x_a']").is_err());
    assert!(with_headers("remove = ['X-Internal-*']").is_err());
    let snapshot = with_headers("remove = ['X_Internal']\nreject = ['X-Forwarded-For']").unwrap();
    for name in ["X-Internal", "x_internal", "x.internal"] {
        assert_eq!(snapshot.header_action(name), HeaderAction::Remove, "{name}");
    }
    assert_eq!(
        snapshot.header_action("x_forwarded-FOR"),
        HeaderAction::Reject
    );
    assert_eq!(
        snapshot.header_action("X-Forwarded-Host"),
        HeaderAction::Remove
    );
}

#[test]
fn listener_ranges_and_the_total_time() {
    let valid = file("10.0.0.1:80", "", ROUTE);
    let listener =
        |address: &str| compile(valid.replace("192.0.2.1:80", address).as_bytes()).is_ok();
    for address in [
        "224.0.0.1:80",
        "240.0.0.1:80",
        "255.255.255.255:80",
        "[ff02::1]:80",
        "[ffff::1]:80",
        "[::ffff:224.0.0.1]:80",
        "[::ffff:255.255.255.255]:80",
        "0.0.0.0:0",
        "[::1%1]:80",
        "h:80",
    ] {
        assert!(!listener(address), "{address}");
    }
    for address in [
        "0.0.0.0:80",
        "[::]:80",
        "127.0.0.1:80",
        "223.255.255.255:80",
    ] {
        assert!(listener(address), "{address}");
    }

    let total = |value: &str| {
        compile(format!("{valid}[timeouts]\nrequest_total_ms = {value}\n").as_bytes())
            .map(|snapshot| snapshot.timeouts().request_total.as_millis())
            .ok()
    };
    for value in [
        "0",
        "-1",
        "999",
        "86400001",
        "1000.0",
        "inf",
        "'1000'",
        "9223372036854775808",
    ] {
        assert_eq!(total(value), None, "{value}");
    }
    assert_eq!(total("1000"), Some(1000));
    assert_eq!(total("86400000"), Some(86_400_000));
    let default = compile(valid.as_bytes()).unwrap().timeouts().request_total;
    assert_eq!(default.as_secs(), 300);
}
