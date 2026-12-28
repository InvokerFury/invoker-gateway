//! QA checks for IGW-004, written from `docs/architecture/path-normalisation.md`
//! before the implementation was read. `oracle` lists every fault with the
//! position where the contract says it is noticed and takes the earliest one.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::fmt::Write as _;

use gateway_core::PathRejection::{self, *};
use gateway_core::{CanonicalPath, MAX_PATH_LEN, split_target};
use proptest::prelude::*;

#[derive(Clone, Copy, PartialEq)]
enum Tok {
    Raw(u8),
    Enc(u8),
    Broken,
}

/// Tokens with their start offsets. A broken `%` is one byte wide.
fn tokens(input: &[u8]) -> Vec<(usize, Tok)> {
    let hex = |b: Option<&u8>| b.and_then(|b| (*b as char).to_digit(16));
    let mut out = Vec::new();
    let mut i = 0;
    while i < input.len() {
        let (tok, width) = match (input[i], hex(input.get(i + 1)), hex(input.get(i + 2))) {
            (b'%', Some(h), Some(l)) => (Tok::Enc((h * 16 + l) as u8), 3),
            (b'%', ..) => (Tok::Broken, 1),
            (b, ..) => (Tok::Raw(b), 1),
        };
        out.push((i, tok));
        i += width;
    }
    out
}

const UNRESERVED_MARKS: &[u8] = b"-._~";
const RULE_16: &[u8] = b"!$&'()*+,=:@";
const RULE_17: &[u8] = b" \"#<>?[]^`{|}";

fn token_fault(tok: Tok) -> Option<PathRejection> {
    let (byte, encoded) = match tok {
        Tok::Broken => return Some(InvalidPercentEncoding),
        Tok::Raw(b) => (b, false),
        Tok::Enc(b) => (b, true),
    };
    match byte {
        0..=0x1f | 0x7f => Some(ControlCharacter),
        b'\\' => Some(Backslash),
        b';' => Some(PathParameter),
        b'/' if encoded => Some(EncodedSlash),
        b'%' if encoded => Some(DoubleEncoding),
        0x80.. if !encoded => Some(InvalidCharacter),
        b if !encoded && RULE_17.contains(&b) => Some(InvalidCharacter),
        _ => None,
    }
}

fn oracle(input: &[u8]) -> Result<String, PathRejection> {
    if input.len() > 8192 {
        return Err(TooLong);
    }
    if input.is_empty() {
        return Err(Empty);
    }
    if input[0] != b'/' {
        return Err(NotOriginForm);
    }
    let toks = tokens(input);
    // (offset, order at that offset, reason): a run ends before its segment
    // ends, and both come before the next byte is read.
    let mut faults: Vec<(usize, u8, PathRejection)> = Vec::new();
    for (at, tok) in &toks {
        faults.extend(token_fault(*tok).map(|r| (*at, 2, r)));
    }

    let mut run: Vec<u8> = Vec::new();
    for (at, tok) in toks.iter().copied().chain([(input.len(), Tok::Raw(b'/'))]) {
        if let Tok::Enc(b @ 0x80..) = tok {
            run.push(b);
            continue;
        }
        // Inside a run, too, the first fault from the left decides. The contract
        // does not spell this out for `%C2%80%80`; either reason rejects it.
        let valid = match std::str::from_utf8(&run) {
            Ok(_) => run.len(),
            Err(e) => e.valid_up_to(),
        };
        let prefix = std::str::from_utf8(&run[..valid]).unwrap();
        if prefix.chars().any(|c| ('\u{80}'..='\u{9f}').contains(&c)) {
            faults.push((at, 0, ControlCharacter));
        } else if valid < run.len() {
            faults.push((at, 0, InvalidUtf8));
        }
        run.clear();
    }

    let mut segment: Vec<u8> = Vec::new();
    for (at, tok) in toks.iter().skip(1) {
        match tok {
            Tok::Raw(b'/') => {
                if segment.is_empty() {
                    faults.push((*at, 1, EmptySegment));
                }
                if segment == b"." || segment == b".." {
                    faults.push((*at, 1, DotSegment));
                }
                segment.clear();
            }
            Tok::Raw(b) | Tok::Enc(b) => segment.push(*b),
            Tok::Broken => segment.push(b'%'),
        }
    }
    if segment == b"." || segment == b".." {
        faults.push((input.len(), 1, DotSegment));
    }

    if let Some((_, _, reason)) = faults.into_iter().min_by_key(|f| (f.0, f.1)) {
        return Err(reason);
    }
    let mut out = String::new();
    for (_, tok) in toks {
        match tok {
            Tok::Enc(b)
                if !(b.is_ascii_alphanumeric()
                    || UNRESERVED_MARKS.contains(&b)
                    || RULE_16.contains(&b)) =>
            {
                write!(out, "%{b:02X}").unwrap();
            }
            Tok::Raw(b) | Tok::Enc(b) => out.push(b as char),
            Tok::Broken => unreachable!(),
        }
    }
    Ok(out)
}

fn parse(input: &[u8]) -> Result<String, PathRejection> {
    CanonicalPath::parse(input).map(|p| p.as_str().to_owned())
}

fn decode(path: &[u8]) -> Vec<u8> {
    tokens(path)
        .into_iter()
        .map(|(_, t)| match t {
            Tok::Raw(b) | Tok::Enc(b) => b,
            Tok::Broken => panic!("broken escape in accepted path"),
        })
        .collect()
}

/// The oracle's answer, and the four guarantees checked without the oracle.
fn check(input: &[u8]) {
    let got = parse(input);
    let shown = String::from_utf8_lossy(&input[..input.len().min(200)]);
    assert_eq!(got, oracle(input), "input {shown:?}");
    let Ok(out) = got else { return };
    assert_eq!(parse(out.as_bytes()).as_ref(), Ok(&out), "G1 {shown:?}");
    assert!(
        out.is_ascii() && out.starts_with('/') && out.len() <= input.len(),
        "G2 {shown:?}"
    );
    let decoded = decode(input);
    assert_eq!(decode(out.as_bytes()), decoded, "G3 {shown:?}");
    assert!(
        !tokens(out.as_bytes()).iter().any(|t| t.1 == Tok::Enc(b'/')),
        "G4 encoded slash {shown:?}"
    );
    let text = std::str::from_utf8(&decoded).expect("G4 decoded result is UTF-8");
    assert!(
        !text.chars().any(|c| c.is_control() || "\\;%".contains(c)),
        "G4 {shown:?}"
    );
    let segments: Vec<&str> = text[1..].split('/').collect();
    assert!(!segments.iter().any(|s| *s == "." || *s == ".."), "G4 dots");
    assert!(
        !segments[..segments.len() - 1].contains(&""),
        "G4 empty {shown:?}"
    );
}

#[test]
fn rule_table() {
    let long = [b"/".as_slice(), &[b'a'; 8192]].concat();
    let rejected: &[(&[u8], PathRejection)] = &[
        (&long, TooLong),
        (b"", Empty),
        (b"admin", NotOriginForm),
        (b"*", NotOriginForm),
        (b"http://h/a", NotOriginForm),
        (b"h:443", NotOriginForm),
        (b"/a%", InvalidPercentEncoding),
        (b"/a%2", InvalidPercentEncoding),
        (b"/a%zz", InvalidPercentEncoding),
        (b"/\0", ControlCharacter),
        (b"/a%00", ControlCharacter),
        (b"/a%0d%0a", ControlCharacter),
        (b"/a%7F", ControlCharacter),
        (b"/%C2%85", ControlCharacter),
        (b"/a%2Fb", EncodedSlash),
        (b"/..%2fadmin", EncodedSlash),
        (b"/a\\b", Backslash),
        (b"/a%5cb", Backslash),
        (b"/a%252Fb", DoubleEncoding),
        (b"/a%25%32%46b", DoubleEncoding),
        (b"/100%25", DoubleEncoding),
        (b"/a;v=1", PathParameter),
        (b"/..;/a", PathParameter),
        (b"/a%3Bb", PathParameter),
        (b"/a b", InvalidCharacter),
        (b"/a[1]", InvalidCharacter),
        (b"/a#b", InvalidCharacter),
        (b"/a?b", InvalidCharacter),
        (b"/%FF", InvalidUtf8),
        (b"/%C0%AF", InvalidUtf8),
        (b"/%ED%A0%80", InvalidUtf8),
        (b"/%C3/%A9", InvalidUtf8),
        ("/é".as_bytes(), InvalidCharacter),
        (b"//a", EmptySegment),
        (b"/a//b", EmptySegment),
        (b"/a//", EmptySegment),
        (b"/a/../b", DotSegment),
        (b"/a/./b", DotSegment),
        (b"/a/..", DotSegment),
        (b"/%2e%2E/a", DotSegment),
        (b"/.%2e", DotSegment),
        // Order of checks
        (b"/a/../%zz", DotSegment),
        (b"/..%2fa", EncodedSlash),
        (b"/%C3%zz", InvalidUtf8),
        (b"/%zz/..", InvalidPercentEncoding),
        (b"/%C3;", InvalidUtf8),
        (b"/..\\", Backslash),
    ];
    for (input, want) in rejected {
        assert_eq!(parse(input), Err(*want), "{}", input.escape_ascii());
        assert_eq!(oracle(input), Err(*want), "oracle {}", input.escape_ascii());
    }
    let accepted = [
        ("/", "/"),
        ("/v1/orders", "/v1/orders"),
        ("/v1/orders/", "/v1/orders/"),
        ("/Admin", "/Admin"),
        ("/admin", "/admin"),
        ("/%61dmin", "/admin"),
        ("/v1%2e0", "/v1.0"),
        ("/%7Euser", "/~user"),
        ("/u/a%40b.com", "/u/a@b.com"),
        ("/x%3Acancel", "/x:cancel"),
        ("/%2B62", "/+62"),
        ("/a%20b", "/a%20b"),
        ("/a%3fb", "/a%3Fb"),
        ("/a%5b1%5d", "/a%5B1%5D"),
        ("/%c3%a9", "/%C3%A9"),
        ("/...", "/..."),
        ("/.well-known/x", "/.well-known/x"),
    ];
    for (input, want) in accepted {
        assert_eq!(parse(input.as_bytes()).as_deref(), Ok(want), "{input}");
        assert_eq!(oracle(input.as_bytes()).as_deref(), Ok(want), "{input}");
    }
}

#[test]
fn length_boundaries() {
    assert_eq!(MAX_PATH_LEN, 8192);
    let path = |n: usize| [b"/".as_slice(), &vec![b'a'; n - 1]].concat();
    assert_eq!(parse(&path(8192)).unwrap().len(), 8192);
    assert_eq!(parse(&path(8193)), Err(TooLong));
    // The limit counts input bytes, not normalised ones, and comes first.
    let encoded = |n: usize| [b"/".to_vec(), b"%61".repeat(n)].concat();
    assert_eq!(parse(&encoded(2730)).unwrap().len(), 2731); // 8191 bytes in
    assert_eq!(parse(&encoded(2731)), Err(TooLong)); // 8194 bytes in
    assert_eq!(parse(&vec![b'x'; 8193]), Err(TooLong));
    // Faults that are only noticed at the very end of a maximum-length path.
    for (tail, want) in [
        ("/..", DotSegment),
        ("%C3", InvalidUtf8),
        ("%2", InvalidPercentEncoding),
        ("//", EmptySegment),
    ] {
        let mut p = path(8192 - tail.len());
        p.extend_from_slice(tail.as_bytes());
        assert_eq!(p.len(), 8192);
        assert_eq!(parse(&p), Err(want), "{tail}");
    }
}

/// Every sequence of up to four fragments after the leading slash.
#[test]
fn exhaustive_short_fragment_sequences() {
    const F: &[&[u8]] = &[
        b"/", b".", b"%2e", b"%2F", b"a", b"%", b"%C3", b"%a9", b"%C2", b"%85", b"%zz", b";",
        b"%25", b"\\", b"?", b"%20", b"%3a", b"%0A", b"\xc3", b"2",
    ];
    fn go(buf: &mut Vec<u8>, depth: usize) {
        check(buf);
        if depth > 0 {
            for f in F {
                let len = buf.len();
                buf.extend_from_slice(f);
                go(buf, depth - 1);
                buf.truncate(len);
            }
        }
    }
    go(&mut b"/".to_vec(), 4);
}

#[test]
fn all_byte_pairs_raw_and_encoded() {
    for a in 0..=255u8 {
        for b in 0..=255u8 {
            check(&[a, b]);
            check(&[b'/', a, b]);
            check(format!("/%{a:02x}%{b:02X}").as_bytes());
        }
    }
}

/// Covers every UTF-8 length boundary and the C1 range.
#[test]
fn every_unicode_scalar_encoded() {
    for c in '\u{80}'..=char::MAX {
        let mut path = String::from("/");
        for b in c.encode_utf8(&mut [0; 4]).bytes() {
            write!(path, "%{b:02X}").unwrap();
        }
        let want = if c <= '\u{9f}' {
            Err(ControlCharacter)
        } else {
            Ok(path.clone())
        };
        assert_eq!(parse(path.as_bytes()), want, "{c:?}");
    }
}

#[test]
fn canonical_input_is_borrowed() {
    let max = format!("/{}", "a".repeat(8191));
    for path in ["/", "/v1/orders/", "/a%20b/%C3%A9", "/x:@!$&'()*+,=~", &max] {
        let parsed = CanonicalPath::parse(path.as_bytes()).unwrap();
        assert_eq!(parsed.as_str(), path);
        assert_eq!(parsed.as_str().as_ptr(), path.as_ptr(), "{path}");
    }
}

#[test]
fn split_target_examples() {
    type Split<'a> = (&'a [u8], Option<&'a [u8]>);
    let cases: &[(&[u8], Split)] = &[
        (b"/a", (b"/a", None)),
        (b"/a?", (b"/a", Some(b""))),
        (b"/a?b?c", (b"/a", Some(b"b?c"))),
        (b"", (b"", None)),
        (b"?", (b"", Some(b""))),
        (b"/a%3Fb", (b"/a%3Fb", None)),
        (b"/a?\xff\0%zz#;+ ", (b"/a", Some(b"\xff\0%zz#;+ "))),
    ];
    for (target, expected) in cases {
        assert_eq!(split_target(target), *expected);
    }
}

/// The text of a rejection must depend only on the reason, not on the input.
#[test]
fn rejection_text_is_constant_per_reason() {
    fn is_error<E: std::error::Error + Send + Sync + 'static>(_: &E) {}
    let pairs: &[(&[u8], &[u8])] = &[
        (b"", b""),
        (b"QZ7secret", b"*"),
        (b"/QZ7%zz", b"/%"),
        (b"/QZ7%FF", b"/%C3"),
        (b"/QZ7%00", b"/\x7f"),
        (b"/QZ7 b", b"/\xff"),
        (b"/QZ7%2f", b"/%2F"),
        (b"/QZ7\\", b"/%5c"),
        (b"/QZ7%25", b"/a%25b"),
        (b"/QZ7;", b"/%3b"),
        (b"/QZ7//", b"//"),
        (b"/QZ7/..", b"/."),
        (&[b'Q'; 9000], &[b'/'; 8193]),
    ];
    for (a, b) in pairs {
        let (a, b) = (
            CanonicalPath::parse(a).err().unwrap(),
            CanonicalPath::parse(b).err().unwrap(),
        );
        is_error(&a);
        let text = format!("{a} {a:?} {a:#?}");
        assert_eq!(text, format!("{b} {b:?} {b:#?}"));
        assert!(!text.contains("QZ7") && !text.contains("secret"), "{text}");
        assert!(std::error::Error::source(&a).is_none());
    }
}

/// Every length from 0 to 64 KiB, cut at arbitrary points inside escapes.
#[test]
fn no_panic_for_any_length_up_to_64_kib() {
    let valid = b"/a%C3%A9%2e%20x.".repeat(4097);
    let mut state = 0x9e37_79b9_u32;
    let noise: Vec<u8> = (0..65536)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            state as u8
        })
        .collect();
    for len in 0..=65536 {
        for buf in [&valid, &noise] {
            let got = CanonicalPath::parse(&buf[..len]);
            assert_eq!(got.err() == Some(TooLong), len > 8192);
            let _ = split_target(&buf[..len]);
        }
    }
}

fn fragment() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        3 => Just(b"/".to_vec()),
        2 => Just(b".".to_vec()),
        4 => "[a-zA-Z0-9~_:@!-]{1,4}".prop_map(String::into_bytes),
        4 => any::<char>().prop_map(|c| {
            c.to_string().bytes().map(|b| format!("%{b:02x}")).collect::<String>().into_bytes()
        }),
        1 => any::<u8>().prop_map(|b| format!("%{b:02X}").into_bytes()),
        1 => prop::collection::vec(any::<u8>(), 1..3),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 20_000, failure_persistence: None, ..ProptestConfig::default()
    })]

    #[test]
    fn random_paths_match_the_oracle(parts in prop::collection::vec(fragment(), 0..12)) {
        check(&[b"/".to_vec(), parts.concat()].concat());
    }

    /// Two spellings of the same decoded bytes agree whenever both are accepted,
    /// and no spelling that only varies legal escapes is refused.
    #[test]
    fn two_spellings_of_the_same_bytes_agree(
        text in "/[a-z.é€😀 \\[?:@+~/]{0,12}",
        choices in prop::collection::vec((any::<bool>(), any::<bool>()), 64),
        encode_slash in prop::bool::weighted(0.1),
    ) {
        let spell = |pick: &dyn Fn(usize) -> (bool, bool)| {
            let mut out = String::new();
            for (i, b) in text.bytes().enumerate() {
                let (encode, upper) = pick(i);
                let must = b >= 0x80 || RULE_17.contains(&b);
                let may = if b == b'/' { i > 0 && encode_slash } else { true };
                match (must || (encode && may), upper) {
                    (false, _) => out.push(b as char),
                    (true, true) => write!(out, "%{b:02X}").unwrap(),
                    (true, false) => write!(out, "%{b:02x}").unwrap(),
                }
            }
            out
        };
        let (a, b) = (
            spell(&|i| choices[i % 64]),
            spell(&|i| choices[(i + 31) % 64]),
        );
        check(a.as_bytes());
        check(b.as_bytes());
        let (a, b) = (parse(a.as_bytes()), parse(b.as_bytes()));
        if !encode_slash {
            prop_assert_eq!(&a, &b);
        }
        if let (Ok(a), Ok(b)) = (a, b) {
            prop_assert_eq!(a, b);
        }
    }
}
