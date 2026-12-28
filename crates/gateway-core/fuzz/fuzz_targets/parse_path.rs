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
    assert!(!decoded.contains(|c: char| c.is_control() || "\\;%".contains(c)));
    let segments: Vec<_> = decoded.split('/').skip(1).collect();
    assert!(!segments.iter().any(|segment| [".", ".."].contains(segment)));
    assert!(
        !segments
            .iter()
            .rev()
            .skip(1)
            .any(|segment| segment.is_empty())
    );
}
