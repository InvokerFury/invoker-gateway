//! Asserts the guarantees of `docs/architecture/path-normalisation.md` for any accepted target.
#![no_main]

use gateway_core::{CanonicalPath, PathRejection, split_target};
use libfuzzer_sys::fuzz_target;

fn percent_decode(path: &[u8]) -> Vec<u8> {
    let mut parts = path.split(|&byte| byte == b'%');
    let mut decoded = parts.next().unwrap().to_vec();
    for part in parts {
        let hex = std::str::from_utf8(&part[..2]).unwrap();
        decoded.push(u8::from_str_radix(hex, 16).unwrap());
        decoded.extend(&part[2..]);
    }
    decoded
}

/// Rule 27, written out again so that a mistake in the parser shows.
fn is_lookalike(c: char) -> bool {
    matches!(u32::from(c),
        0x37E | 0x2024..=0x2026 | 0x2044 | 0x2047..=0x2049 | 0x2100 | 0x2101 | 0x2105 | 0x2106
        | 0x2215 | 0x2216 | 0x2488..=0x249B | 0x33C2 | 0x33C7 | 0x33D8 | 0xFE14 | 0xFE16 | 0xFE19
        | 0xFE30 | 0xFE52 | 0xFE54 | 0xFE56 | 0xFE5F | 0xFE68 | 0xFE6A | 0xFF03 | 0xFF05 | 0xFF0E
        | 0xFF0F | 0xFF1B | 0xFF1F | 0xFF3C | 0x1F100)
}

fuzz_target!(|target: &[u8]| {
    let (input, query) = split_target(target);
    let rejoined = match query {
        Some(query) => [input, b"?", query].concat(),
        None => input.to_vec(),
    };
    assert_eq!(rejoined, target);
    assert!(!input.contains(&b'?'));

    // The whole target as well, so that a raw `?` reaches the parser.
    check(target);
    check(input);
});

fn check(input: &[u8]) {
    let Ok(path) = CanonicalPath::parse(input) else {
        return;
    };
    let path = path.as_str();

    // Guarantee 1, and canonical input is borrowed.
    let again = CanonicalPath::parse(path.as_bytes()).unwrap();
    assert_eq!(again.as_str(), path);
    assert_eq!(again.as_str().as_ptr(), path.as_ptr());

    // Guarantee 2.
    assert!(path.is_ascii() && path.starts_with('/') && path.len() <= input.len());

    // Guarantee 3: same bytes as the input, and the longest encoding of them agrees.
    let decoded = percent_decode(path.as_bytes());
    assert_eq!(decoded, percent_decode(input));
    let mut encoded = String::new();
    for &byte in &decoded {
        match byte {
            b'/' => encoded.push('/'),
            _ => encoded.push_str(&format!("%{byte:02x}")),
        }
    }
    match CanonicalPath::parse(encoded.as_bytes()) {
        Ok(other) => assert_eq!(other.as_str(), path),
        Err(rejection) => assert_eq!(rejection, PathRejection::TooLong),
    }

    // Guarantee 4. Without encoded slashes, the input has as many raw ones as the decoded path.
    let slashes = |bytes: &[u8]| bytes.iter().filter(|&&byte| byte == b'/').count();
    assert_eq!(slashes(&decoded), slashes(input));
    let decoded = String::from_utf8(decoded).unwrap();
    assert!(!decoded.contains(|c: char| c.is_control() || "\\;%?#".contains(c)));
    assert!(!decoded.contains(is_lookalike));
    let segments: Vec<_> = decoded.split('/').skip(1).collect();
    assert!(!segments.iter().any(|segment| [".", ".."].contains(segment)));
    assert!(
        !segments
            .iter()
            .rev()
            .skip(1)
            .any(|segment| segment.is_empty())
    );
    let whitespace = |c: char| c.is_whitespace() || c == '\u{FEFF}';
    for segment in segments {
        assert!(!segment.starts_with(whitespace) && !segment.ends_with(whitespace));
    }
}
