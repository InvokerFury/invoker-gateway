use proptest::collection::vec;
use proptest::prelude::*;

use super::HostRejection::*;
use super::*;

fn parse(host: &[u8]) -> Result<String, HostRejection> {
    CanonicalHost::parse(host).map(|host| host.as_str().to_owned())
}

#[test]
fn accepted_hosts_get_one_form() {
    let label = "a".repeat(63);
    let longest = format!("{label}.{label}.{label}.{}", "a".repeat(61));
    assert_eq!(longest.len(), 253);
    let rows = [
        ("api.example.com", "api.example.com"),
        ("API.Example.com", "api.example.com"),
        ("api.example.com.", "api.example.com"),
        ("api.example.com:8443", "api.example.com"),
        ("api.example.com.:0", "api.example.com"),
        ("h:65535", "h"),
        ("h:00080", "h"),
        ("a_b.xn--bcher-kva", "a_b.xn--bcher-kva"),
        ("1a.2b", "1a.2b"),
        ("1.2.3.4.example", "1.2.3.4.example"),
        ("127.0.0.1:80", "127.0.0.1"),
        ("[2001:DB8:0:0::1]:443", "[2001:db8::1]"),
        ("[::1]", "[::1]"),
        (&longest, &longest),
        (&format!("{longest}.:443"), &longest),
    ];
    for (input, expected) in rows {
        assert_eq!(parse(input.as_bytes()).as_deref(), Ok(expected), "{input}");
    }
}

#[test]
fn rejected_hosts() {
    let long_label = format!("{}.com", "a".repeat(64));
    let label = "a".repeat(63);
    let long_name = format!("{label}.{label}.{label}.{}", "a".repeat(62));
    assert_eq!(long_name.len(), 254);
    let rows = [
        ("", Empty),
        (".", Empty),
        (":80", Empty),
        ("a..b", InvalidLabel),
        ("a.b..", InvalidLabel),
        (".a", InvalidLabel),
        ("-a.b", InvalidLabel),
        ("a-.b", InvalidLabel),
        (&long_label, InvalidLabel),
        (&long_name, TooLong),
        ("é.com", InvalidCharacter),
        ("a%41.com", InvalidCharacter),
        ("u@h", InvalidCharacter),
        ("a b", InvalidCharacter),
        ("a/b", InvalidCharacter),
        ("h:", InvalidPort),
        ("h:65536", InvalidPort),
        ("h:+80", InvalidPort),
        ("h:000080", InvalidPort),
        ("h:80:80", InvalidPort),
        ("::1", InvalidPort),
        ("127.1", InvalidIpv4),
        ("0177.0.0.1", InvalidIpv4),
        ("0x7f.1", InvalidIpv4),
        ("127.0.0.0X1", InvalidIpv4),
        ("1.2.3.4.5", InvalidIpv4),
        ("2130706433", InvalidIpv4),
        ("[::1", InvalidIpv6),
        ("[fe80::1%2]", InvalidIpv6),
        ("[127.0.0.1]", InvalidIpv6),
        ("[]", InvalidIpv6),
        ("[::1]80", InvalidPort),
        ("[::1]:", InvalidPort),
        ("[::1].", InvalidPort),
    ];
    for (input, expected) in rows {
        assert_eq!(parse(input.as_bytes()), Err(expected), "{input}");
    }
    assert_eq!(parse(b"a\xFF"), Err(InvalidCharacter));
}

proptest! {
    #[test]
    fn never_panics(host in vec(any::<u8>(), 0..300)) {
        let _ = parse(&host);
    }

    #[test]
    fn parsing_the_result_again_changes_nothing(
        host in prop_oneof![
            "[a-zA-Z0-9_.:-]{0,20}",
            "([a-cA-C0-9][a-cA-C0-9_-]{0,3}[a-cA-C0-9]\\.){1,4}[a-zA-Z]{1,3}\\.?(:[0-9]{1,5})?",
            any::<[u8; 4]>().prop_map(|octets| Ipv4Addr::from(octets).to_string()),
            any::<[u16; 8]>().prop_map(|parts| {
                format!("[{}]", parts.map(|part| format!("{:X}", part % 3)).join(":"))
            }),
        ]
    ) {
        if let Ok(once) = parse(host.as_bytes()) {
            prop_assert_eq!(parse(once.as_bytes()), Ok(once.clone()));
        }
    }
}
