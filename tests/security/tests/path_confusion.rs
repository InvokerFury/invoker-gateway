//! Written from the contract, not from the implementation. See SECURITY_FINDINGS.md.

use gateway_core::CanonicalPath;

const LITERAL: &[u8] = b"-._~!$&'()*+,=:@";

fn literal(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || LITERAL.contains(&byte)
}

/// Strict percent decoder. `None` for a broken escape.
fn decode(text: &[u8]) -> Option<Vec<u8>> {
    let hex = |byte: u8| (byte as char).to_digit(16).map(|digit| digit as u8);
    let mut out = Vec::new();
    let mut rest = text;
    while let Some((&first, tail)) = rest.split_first() {
        if first == b'%' {
            out.push(hex(*tail.first()?)? << 4 | hex(*tail.get(1)?)?);
            rest = &tail[2..];
        } else {
            out.push(first);
            rest = tail;
        }
    }
    Some(out)
}

/// Rule 27, written from the contract as ranges.
fn lookalike(c: char) -> bool {
    const RANGES: &[(u32, u32)] = &[
        (0xBC, 0xBF),
        (0xF7, 0xF7),
        (0x374, 0x375),
        (0x37E, 0x37E),
        (0x387, 0x387),
        (0x1364, 0x1364),
        (0x1367, 0x1367),
        (0x2024, 0x2026),
        (0x2044, 0x2044),
        (0x2047, 0x2049),
        (0x2100, 0x2101),
        (0x2105, 0x2106),
        (0x2150, 0x215F),
        (0x2189, 0x2189),
        (0x2215, 0x2216),
        (0x2488, 0x249B),
        (0x2571, 0x2572),
        (0x27CB, 0x27CB),
        (0x27CD, 0x27CD),
        (0x29E3, 0x29E3),
        (0x29E5, 0x29E5),
        (0x29F5, 0x29F5),
        (0x29F8, 0x29F9),
        (0x33A7, 0x33A8),
        (0x33AE, 0x33AF),
        (0x33C2, 0x33C2),
        (0x33C6, 0x33C7),
        (0x33D8, 0x33D8),
        (0x33DE, 0x33DF),
        (0xFE14, 0xFE14),
        (0xFE16, 0xFE16),
        (0xFE19, 0xFE19),
        (0xFE30, 0xFE30),
        (0xFE52, 0xFE52),
        (0xFE54, 0xFE54),
        (0xFE56, 0xFE56),
        (0xFE5F, 0xFE5F),
        (0xFE68, 0xFE68),
        (0xFE6A, 0xFE6A),
        (0xFF03, 0xFF03),
        (0xFF05, 0xFF05),
        (0xFF0E, 0xFF0F),
        (0xFF1B, 0xFF1B),
        (0xFF1F, 0xFF1F),
        (0xFF3C, 0xFF3C),
        (0x1F100, 0x1F100),
        (0x1F494, 0x1F494),
        (0x1F609, 0x1F609),
        (0x1F60F, 0x1F60F),
        (0x1F615, 0x1F615),
        (0x1F61C, 0x1F61C),
        (0x1F63C, 0x1F63C),
    ];
    debug_assert_eq!(RANGES.iter().map(|(a, b)| b - a + 1).sum::<u32>(), 104);
    RANGES.iter().any(|&(a, b)| (a..=b).contains(&(c as u32)))
}

/// Rule 28: a converter that deletes characters could leave only dots.
fn only_dots_could_remain(text: &str) -> bool {
    !text.is_ascii()
        && text.contains(['.', '\u{B7}'])
        && text.chars().all(|c| !c.is_ascii() || c == '.' || c == ' ')
}

/// Second implementation of the contract: whole segments and sets instead of a state machine.
fn oracle(input: &[u8]) -> Option<String> {
    if input.len() > 8192 || input.first() != Some(&b'/') {
        return None;
    }
    let segments: Vec<&[u8]> = input[1..].split(|&byte| byte == b'/').collect();
    let mut result = String::new();
    for (index, raw) in segments.iter().enumerate() {
        if !raw.iter().all(|&byte| literal(byte) || byte == b'%') {
            return None;
        }
        let bytes = decode(raw)?;
        let text = std::str::from_utf8(&bytes).ok()?;
        let last = index + 1 == segments.len();
        if (text.is_empty() && !last)
            || text == "."
            || text == ".."
            || text.contains(|c: char| c.is_control() || "/\\%;?#".contains(c) || lookalike(c))
            || only_dots_could_remain(text)
            || text.trim_matches(|c: char| c.is_whitespace() || c == '\u{FEFF}') != text
        {
            return None;
        }
        result.push('/');
        for byte in bytes {
            if literal(byte) {
                result.push(byte as char);
            } else {
                result.push_str(&format!("%{byte:02X}"));
            }
        }
    }
    Some(result)
}

fn check(input: &[u8]) {
    let actual = CanonicalPath::parse(input).ok();
    let actual = actual.as_ref().map(CanonicalPath::as_str);
    assert_eq!(
        actual,
        oracle(input).as_deref(),
        "{:?}",
        String::from_utf8_lossy(input)
    );
}

#[test]
fn matches_oracle_for_every_raw_three_byte_tail() {
    let mut input = *b"/...";
    for n in 0..1u32 << 24 {
        input[1..].copy_from_slice(&n.to_be_bytes()[1..]);
        check(&input);
    }
}

/// All 1 to 3 byte UTF-8 candidates, plus a fourth byte at the edges of each range.
#[test]
fn matches_oracle_for_every_encoded_sequence() {
    for a in 0..=255u8 {
        for b in 0..=255u8 {
            check(format!("/%{a:02x}%{b:02X}").as_bytes());
            if a < 0x80 {
                continue;
            }
            for c in 0..=255u8 {
                check(format!("/%{a:02x}%{b:02x}%{c:02x}").as_bytes());
                if a >= 0xF0 && matches!(c, 0x7F | 0x80 | 0xBF | 0xC0) {
                    for d in [0x00, 0x2F, 0x7F, 0x80, 0xBF, 0xC0] {
                        check(format!("/%{a:02x}%{b:02x}%{c:02x}%{d:02x}").as_bytes());
                    }
                }
            }
        }
    }
}

const TOKENS: &[&str] = &[
    "/",
    ".",
    "..",
    "%2e",
    "%2E",
    "%2f",
    "%5C",
    "\\",
    ";",
    "%3b",
    "%25",
    "%",
    "%2",
    "2e",
    "%00",
    "%c3",
    "%a9",
    "%C2",
    "%85",
    "%61",
    "A",
    "%3f",
    "?",
    "%20",
    "#",
    "é",
    "%c0%ae",
    "%u002e",
    "%C2%A0",
    "%ef%bc%8f",
];

fn for_each_token_path(mut visit: impl FnMut(&[u8])) {
    for length in 0..=5u32 {
        for mut n in 0..TOKENS.len().pow(length) {
            let mut path = String::from("/");
            for _ in 0..length {
                path.push_str(TOKENS[n % TOKENS.len()]);
                n /= TOKENS.len();
            }
            visit(path.as_bytes());
        }
    }
}

/// Resolves dot segments and merges slashes, as nginx does after decoding.
fn resolve(path: &[u8]) -> Vec<u8> {
    let mut stack: Vec<&[u8]> = Vec::new();
    let mut directory = false;
    for segment in path.split(|&byte| byte == b'/') {
        directory = matches!(segment, b"" | b"." | b"..");
        match segment {
            b"" | b"." => {}
            b".." => drop(stack.pop()),
            _ => stack.push(segment),
        }
    }
    let mut out = b"/".to_vec();
    out.extend(stack.join(&b'/'));
    if directory && !stack.is_empty() {
        out.push(b'/');
    }
    out
}

fn strip_parameters(path: &[u8]) -> Vec<u8> {
    let segments = path.split(|&byte| byte == b'/');
    let names: Vec<&[u8]> = segments
        .map(|s| s.split(|&b| b == b';').next().unwrap())
        .collect();
    names.join(&b'/')
}

/// Upstreams that decode once or twice, resolve dots, merge slashes, drop `;` parameters or turn
/// `\` into `/` must all end at the path the policy engine saw.
#[test]
fn upstream_models_agree_with_policy() {
    let mut accepted = 0;
    for_each_token_path(|input| {
        check(input);
        let Ok(path) = CanonicalPath::parse(input) else {
            return;
        };
        accepted += 1;
        let path = path.as_str().as_bytes();
        let policy = decode(path).unwrap();
        assert_eq!(resolve(path), path);
        assert_eq!(resolve(&policy), policy);
        assert_eq!(decode(&policy).as_ref(), Some(&policy));
        assert_eq!(resolve(&decode(&strip_parameters(path)).unwrap()), policy);
        assert_eq!(strip_parameters(&policy), policy);
        let windows: Vec<u8> = policy
            .iter()
            .map(|&b| if b == b'\\' { b'/' } else { b })
            .collect();
        assert_eq!(resolve(&windows), policy);
    });
    assert!(accepted > 1000);
}

/// Every Unicode character inside, first and last in a segment.
#[test]
fn matches_oracle_for_every_character() {
    for c in '\u{80}'..=char::MAX {
        let mut buffer = [0; 4];
        let bytes = c.encode_utf8(&mut buffer).bytes();
        let hex: String = bytes.map(|byte| format!("%{byte:02x}")).collect();
        check(format!("/a{hex}b").as_bytes());
        check(format!("/{hex}b/c").as_bytes());
        check(format!("/a{hex}").as_bytes());
        check(format!("/{hex}").as_bytes());
        check(format!("/.{hex}./b").as_bytes());
        check(format!("/{hex}%20..").as_bytes());
    }
}

/// "Near match" as the contract words it, for an exact or a prefix path.
fn near_match(path: &str, request: &str, exact: bool) -> bool {
    let path = path.strip_suffix('/').unwrap_or(path);
    let Some(head) = request.get(..path.len()) else {
        return false;
    };
    let rest = &request[path.len()..];
    let boundary = rest.is_empty() || rest.starts_with(['/', '.']);
    let below = rest
        .split_once('/')
        .is_some_and(|(_, below)| !below.is_empty());
    head.eq_ignore_ascii_case(path) && boundary && !(exact && below)
}

fn plain_match(path: &str, request: &str, exact: bool) -> bool {
    let below = request
        .strip_prefix(path)
        .is_some_and(|rest| rest.starts_with('/'));
    request == path || !exact && (path == "/" || below)
}

/// SEC-008. A model of the contract, because no router or policy engine exists yet.
#[test]
fn sec_008_near_match_covers_every_match_and_variant() {
    let requests = [
        "/",
        "/admin",
        "/Admin",
        "/admin/",
        "/admin.json",
        "/ADMIN.json/",
        "/admin/x",
        "/Admin/x",
        "/administrator",
        "/orders",
        "/a",
        "/a/b",
    ];
    for path in ["/", "/admin", "/admin/", "/a", "/a/b"] {
        for exact in [true, false] {
            if !exact && path.len() > 1 && path.ends_with('/') {
                continue; // not a valid prefix
            }
            for request in requests {
                if plain_match(path, request, exact) {
                    assert!(near_match(path, request, exact), "{path} {request}");
                }
            }
        }
    }
    for path in ["/admin", "/admin/"] {
        for request in ["/admin", "/Admin", "/admin/", "/admin.json", "/ADMIN.json/"] {
            assert!(near_match(path, request, true), "{path} {request}");
        }
        assert!(!near_match(path, "/administrator", true));
        assert!(!near_match(path, "/admin/x", true));
    }
    assert!(
        requests
            .iter()
            .all(|request| near_match("/", request, false))
    );
    assert!(!near_match("/", "/orders", true));
}

/// The first property of IGW-010, for every short path over a small alphabet.
#[test]
fn igw_010_near_match_survives_every_variant() {
    let mut paths = vec![String::from("/")];
    for length in 1..=5u32 {
        for mut n in 0..5usize.pow(length) {
            let mut path = String::from("/");
            for _ in 0..length {
                path.push(['a', 'B', '.', '/', '-'][n % 5]);
                n /= 5;
            }
            paths.push(path);
        }
    }
    let canonical = |path: &str| CanonicalPath::parse(path.as_bytes()).is_ok();
    paths.retain(|path| canonical(path));
    let mut checked = 0;
    for rule in paths.iter().filter(|path| path.len() <= 4) {
        for exact in [true, false] {
            for path in paths.iter().filter(|path| near_match(rule, path, exact)) {
                let mut variants =
                    vec![path.to_lowercase(), path.to_uppercase(), format!("{path}/")];
                variants.extend(path.strip_suffix('/').map(str::to_owned));
                if !path.ends_with('/') {
                    variants.push(format!("{path}.json"));
                }
                for variant in variants.iter().filter(|variant| canonical(variant)) {
                    assert!(near_match(rule, variant, exact), "{rule} {path} {variant}");
                    checked += 1;
                }
            }
        }
    }
    assert!(checked > 1000);
}

#[test]
fn sec_011_converted_paths_have_no_hidden_dots_or_slashes() {
    let inputs = [
        "/a/.%E2%80%8B./b",
        "/a/%EF%BB%BF../b",
        "/a/.%E2%81%A0./b",
        "/a/%C2%B7%C2%B7/b",
        "/a%E2%A7%B8b",
    ];
    assert_eq!(accepted(&inputs), [""; 0]);
}

fn accepted(inputs: &[&str]) -> Vec<String> {
    let parsed = inputs
        .iter()
        .filter_map(|input| CanonicalPath::parse(input.as_bytes()).ok());
    parsed.map(|path| path.as_str().to_owned()).collect()
}

#[test]
fn sec_001_encoded_delimiters_are_rejected() {
    let inputs = [
        "/admin%3F",
        "/admin%3f.css",
        "/admin%23x",
        "/admin%20",
        "/%20admin",
    ];
    assert_eq!(accepted(&inputs), [""; 0]);
}

#[test]
fn sec_004_debug_hides_the_path() {
    let path = CanonicalPath::parse(b"/reset/TOKEN").unwrap();
    assert!(!format!("{path:?}").contains("TOKEN"));
}

/// U+FF0E full-width dots, U+FF0F full-width slash, U+2025 two-dot leader.
#[test]
fn sec_006_compatibility_forms_of_dot_and_slash_are_rejected() {
    let inputs = [
        "/a/%EF%BC%8E%EF%BC%8E/b",
        "/a/%E2%80%A5/b",
        "/a%EF%BC%8Fadmin",
    ];
    assert_eq!(accepted(&inputs), [""; 0]);
}
