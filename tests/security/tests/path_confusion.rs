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
            || text.contains(|c: char| c.is_control() || "/\\%;".contains(c))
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
    "/", ".", "..", "%2e", "%2E", "%2f", "%5C", "\\", ";", "%3b", "%25", "%", "%2", "2e", "%00",
    "%c3", "%a9", "%C2", "%85", "%61", "A", "%3f", "?", "%20", "#", "é", "%c0%ae", "%u002e",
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

fn accepted(inputs: &[&str]) -> Vec<String> {
    let parsed = inputs
        .iter()
        .filter_map(|input| CanonicalPath::parse(input.as_bytes()).ok());
    parsed.map(|path| path.as_str().to_owned()).collect()
}

#[test]
#[ignore = "SEC-001 is open"]
fn sec_001_encoded_delimiters_are_rejected() {
    let inputs = [
        "/admin%3F",
        "/admin%3f.css",
        "/admin%23x",
        "/admin%20",
        "/admin%20x",
    ];
    assert_eq!(accepted(&inputs), [""; 0]);
}

#[test]
#[ignore = "SEC-004 is open"]
fn sec_004_debug_hides_the_path() {
    let path = CanonicalPath::parse(b"/reset/TOKEN").unwrap();
    assert!(!format!("{path:?}").contains("TOKEN"));
}

/// U+FF0E full-width dots, U+FF0F full-width slash, U+2025 two-dot leader.
#[test]
#[ignore = "SEC-006 is open"]
fn sec_006_compatibility_forms_of_dot_and_slash_are_rejected() {
    let inputs = [
        "/a/%EF%BC%8E%EF%BC%8E/b",
        "/a/%E2%80%A5/b",
        "/a%EF%BC%8Fadmin",
    ];
    assert_eq!(accepted(&inputs), [""; 0]);
}
