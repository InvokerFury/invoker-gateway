//! QA checks for IGW-004 and IGW-011, written from `docs/architecture/path-normalisation.md`,
//! not from the implementation. `oracle` lists every fault with the position
//! where the contract says it is noticed and takes the earliest one.
//!
//! The converter tests need glibc `iconv`, `localedef` with the locale sources, and `python3`, so
//! they are ignored by default. To run them:
//!
//!     cargo test --release -p gateway-core --test path_contract -- --ignored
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
use std::io::Write as _;
use std::process::{Command, Stdio};
use std::sync::LazyLock;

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
const RULE_17: &[u8] = b" \"<>[]^`{|}";

/// Unicode `White_Space` that is not a control character, and U+FEFF.
fn is_space(c: char) -> bool {
    matches!(
        u32::from(c),
        0x20 | 0xA0 | 0x1680 | 0x2000
            ..=0x200A | 0x2028 | 0x2029 | 0x202F | 0x205F | 0x3000 | 0xFEFF
    )
}

/// Rule 27, read from the contract itself: `U+XXXX` and `U+XXXX to U+YYYY`.
static LOOKALIKES: LazyLock<BTreeSet<char>> = LazyLock::new(|| {
    let contract = include_str!("../../../docs/architecture/path-normalisation.md");
    let (_, rule) = contract.split_once("**Rule 27** rejects").unwrap();
    let (rule, _) = rule.split_once("**Rule 28** needs").unwrap();
    let code = |text: &str| {
        let digits = text.trim_start_matches(|c: char| c.is_ascii_hexdigit());
        u32::from_str_radix(&text[..text.len() - digits.len()], 16).unwrap()
    };
    let mut set = BTreeSet::new();
    let mut before = "";
    let mut last = 0;
    for part in rule.split("U+").skip(1) {
        let this = code(part);
        let first = if before.ends_with(" to ") { last } else { this };
        set.extend((first..=this).map(|c| char::from_u32(c).unwrap()));
        (before, last) = (part, this);
    }
    set
});

fn is_lookalike(c: char) -> bool {
    LOOKALIKES.contains(&c)
}

/// Rule 28, in the words of the contract.
fn is_disguised_dots(segment: &str) -> bool {
    let mut ascii = segment.chars().filter(char::is_ascii);
    segment.contains(['.', '\u{B7}']) && !segment.is_ascii() && ascii.all(|c| ". ".contains(c))
}

/// Why an encoded non-ASCII character is refused wherever it stands.
fn character_fault(c: char) -> Option<PathRejection> {
    match c {
        '\u{80}'..='\u{9f}' => Some(ControlCharacter),
        _ if is_lookalike(c) => Some(LookalikeCharacter),
        _ => None,
    }
}

/// Why a decoded segment is refused when it ends.
fn segment_fault(segment: &[u8], is_last: bool) -> Option<PathRejection> {
    let text = String::from_utf8_lossy(segment);
    match &*text {
        "" if !is_last => Some(EmptySegment),
        "." | ".." => Some(DotSegment),
        t if is_disguised_dots(t) => Some(DotSegment),
        t if t.starts_with(is_space) || t.ends_with(is_space) => Some(SegmentWhitespace),
        _ => None,
    }
}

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
        b'?' | b'#' if encoded => Some(EncodedDelimiter),
        b'?' | b'#' | 0x80.. if !encoded => Some(InvalidCharacter),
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
    // (offset, order at that offset, reason): a segment ends before the byte
    // that ends it is read.
    let mut faults: Vec<(usize, u8, PathRejection)> = Vec::new();
    for (at, tok) in &toks {
        faults.extend(token_fault(*tok).map(|r| (*at, 2, r)));
    }

    // Encoded characters, one at a time, each fault at the character's first byte.
    let encoded_high = |tok: &(usize, Tok)| matches!(tok.1, Tok::Enc(0x80..));
    for run in toks.chunk_by(|a, b| encoded_high(a) && encoded_high(b)) {
        if !encoded_high(&run[0]) {
            continue;
        }
        let bytes: Vec<u8> = decode_tokens(run);
        let mut index = 0;
        for chunk in bytes.utf8_chunks() {
            for c in chunk.valid().chars() {
                faults.extend(character_fault(c).map(|r| (run[index].0, 2, r)));
                index += c.len_utf8();
            }
            if !chunk.invalid().is_empty() {
                faults.push((run[index].0, 2, InvalidUtf8));
                index += chunk.invalid().len();
            }
        }
    }

    let ends = |tok: &(usize, Tok)| tok.1 == Tok::Raw(b'/');
    let segments: Vec<_> = toks[1..].split(ends).collect();
    let mut end = 0;
    for (i, segment) in segments.iter().enumerate() {
        end += 1 + segment.len(); // index of the token that ends this segment
        let at = toks.get(end).map_or(input.len(), |t| t.0);
        let fault = segment_fault(&decode_tokens(segment), i + 1 == segments.len());
        faults.extend(fault.map(|r| (at, 1, r)));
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
            Tok::Broken => panic!("a broken escape is a fault"),
        }
    }
    Ok(out)
}

fn parse(input: &[u8]) -> Result<String, PathRejection> {
    CanonicalPath::parse(input).map(|p| p.as_str().to_owned())
}

fn decode_tokens(tokens: &[(usize, Tok)]) -> Vec<u8> {
    let byte = |t: &(usize, Tok)| match t.1 {
        Tok::Raw(b) | Tok::Enc(b) => b,
        Tok::Broken => b'%',
    };
    tokens.iter().map(byte).collect()
}

fn decode(path: &[u8]) -> Vec<u8> {
    decode_tokens(&tokens(path))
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
        !text
            .chars()
            .any(|c| c.is_control() || "\\;%?#".contains(c) || is_lookalike(c)),
        "G4 {shown:?}"
    );
    let segments: Vec<&str> = text[1..].split('/').collect();
    assert!(!segments.iter().any(|s| *s == "." || *s == ".."), "G4 dots");
    assert!(
        !segments[..segments.len() - 1].contains(&""),
        "G4 empty {shown:?}"
    );
    assert!(
        segments.iter().all(|s| s.trim_matches(is_space) == *s),
        "G4 whitespace {shown:?}"
    );
    assert!(
        !segments.iter().any(|s| is_disguised_dots(s)),
        "G4 rule 28 {shown:?}"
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
        (b"/admin%3Fx", EncodedDelimiter),
        (b"/a%3f", EncodedDelimiter),
        (b"/admin%23x", EncodedDelimiter),
        (b"/admin%20", SegmentWhitespace),
        (b"/%20admin", SegmentWhitespace),
        (b"/%20/a", SegmentWhitespace),
        (b"/..%20/a", SegmentWhitespace),
        (b"/a%C2%A0", SegmentWhitespace),
        (b"/%EF%BB%BFa", SegmentWhitespace),
        (b"/a/%EF%BC%8E%EF%BC%8E/b", LookalikeCharacter),
        (b"/a/%E2%80%A5/b", LookalikeCharacter),
        (b"/a%EF%BC%8Fadmin", LookalikeCharacter),
        (b"/a%E2%81%84b", LookalikeCharacter),
        (b"/a%E2%A7%B8b", LookalikeCharacter),
        (b"/a%C2%BC", LookalikeCharacter),
        (b"/a%C2%BF", LookalikeCharacter),
        (b"/a/.%E2%80%8B./b", DotSegment),
        (b"/a/.%CC%81./b", DotSegment),
        (b"/a/%C2%B7%C2%B7/b", DotSegment),
        (b"/.%C3%A9", DotSegment),
        (b"/..%C2%A0", DotSegment),
        // Order of checks
        (b"/%20.%C3%A9%20/%zz", DotSegment),
        (b"/.%C3%A9%2F", EncodedSlash),
        (b"/.%C2%BC", LookalikeCharacter),
        (b"/.%20", SegmentWhitespace),
        (b"/%EF%BB%BF", SegmentWhitespace),
        (b"/%C2%80%80", ControlCharacter),
        (b"/%C2%85%FF", ControlCharacter),
        (b"/%FF%C2%85", InvalidUtf8),
        (b"/%EF%BC%8F%C2%85", LookalikeCharacter),
        (b"/%20a%3F", EncodedDelimiter),
        (b"/%20a/..", SegmentWhitespace),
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
        ("/a%c2%a0b", "/a%C2%A0b"),
        ("/a%5b1%5d", "/a%5B1%5D"),
        ("/%c3%a9", "/%C3%A9"),
        ("/...", "/..."),
        ("/.well-known/x", "/.well-known/x"),
        ("/col%C2%B7legi", "/col%C2%B7legi"),
        ("/%E6%97%A5.pdf", "/%E6%97%A5.pdf"),
        ("/%E2%9D%A4%EF%B8%8F", "/%E2%9D%A4%EF%B8%8F"),
        ("/.%20.", "/.%20."),
        ("/%e6%97%a5%20%e6%97%a5", "/%E6%97%A5%20%E6%97%A5"),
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
        ("%20", SegmentWhitespace),
        ("%EF%BB%BF", SegmentWhitespace),
        ("%EF%BC%8F", LookalikeCharacter),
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
        b"/",
        b".",
        b"%2e",
        b"%2F",
        b"a",
        b"%",
        b"%C3",
        b"%a9",
        b"%C2",
        b"%85",
        b"%zz",
        b";",
        b"%25",
        b"?",
        b"%20",
        b"%3a",
        b"\xc3",
        b"%3F",
        b"%C2%A0",
        b"%EF%BC%8E",
        b"%EF",
        b"%BC",
        b"%C2%B7",
        b"%CC%81",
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

fn encode(text: &str) -> String {
    text.bytes().map(|b| format!("%{b:02X}")).collect()
}

/// Every non-ASCII character inside, first, last and alone in a segment, and next to dots.
#[test]
fn every_unicode_scalar_encoded() {
    assert_eq!(LOOKALIKES.len(), 104);
    let mut inside = BTreeSet::new();
    for c in '\u{80}'..=char::MAX {
        let encoded = encode(c.encode_utf8(&mut [0; 4]));
        let anywhere = character_fault(c);
        let at_edge = anywhere.or(is_space(c).then_some(SegmentWhitespace));
        let alone = if c == '\u{B7}' {
            Some(DotSegment)
        } else {
            at_edge
        };
        let with_dots = anywhere.or(Some(DotSegment));
        for (path, fault) in [
            (format!("/a{encoded}b"), anywhere),
            (format!("/{encoded}b"), at_edge),
            (format!("/a{encoded}"), at_edge),
            (format!("/a{encoded}/b"), at_edge),
            (format!("/{encoded}"), alone),
            (format!("/.{encoded}./b"), with_dots),
            (format!("/a/..{encoded}"), with_dots),
            (format!("/a.{encoded}.b"), anywhere),
        ] {
            let want = fault.map_or(Ok(path.as_str()), Err);
            assert_eq!(
                parse(path.as_bytes()).as_deref(),
                want.as_ref().copied(),
                "{path} {c:?}"
            );
        }
        if parse(format!("/a{encoded}b").as_bytes()) == Err(LookalikeCharacter) {
            inside.insert(c);
        }
    }
    assert_eq!(inside, *LOOKALIKES);
}

/// One part for each kind of converter output, see `kind`, and some more: a letter, a letter with
/// an accent, a zero-width space, U+042A (deleted in some locales) and an ideographic space.
const PARTS: [&str; 18] = [
    ".", " ", "a", "\u{A0}", "\u{3000}", "\u{2007}", "\u{1680}", "\u{FEFF}", "\u{300}", "\u{200B}",
    "\u{42A}", "\u{B7}", "é", "日", "\u{A8}", "\u{20A4}", "\u{FF41}", "\u{2025}",
];

/// All segments of one to five parts that `parse` accepts, as decoded text.
fn accepted_segments() -> Vec<String> {
    let encoded = PARTS.map(encode);
    let mut accepted = Vec::new();
    for length in 1..=5u32 {
        for mut n in 0..PARTS.len().pow(length) {
            let (mut path, mut text) = (String::from("/x/"), String::new());
            for _ in 0..length {
                path.push_str(&encoded[n % PARTS.len()]);
                text.push_str(PARTS[n % PARTS.len()]);
                n /= PARTS.len();
            }
            path.push_str("/y");
            let got = CanonicalPath::parse(path.as_bytes()).map(|_| ()).err();
            let lookalike = text.contains('\u{2025}').then_some(LookalikeCharacter);
            let want = lookalike.or_else(|| segment_fault(text.as_bytes(), false));
            assert_eq!(got, want, "{text:?}");
            if got.is_none() {
                accepted.push(text);
            }
        }
    }
    accepted
}

/// A converted segment that a server would resolve, also after trimming.
fn is_dots(converted: &str) -> bool {
    matches!(converted.trim_matches(' '), "." | "..")
}

#[test]
fn deleting_non_ascii_never_leaves_a_dot_segment() {
    let accepted = accepted_segments();
    assert!(accepted.len() > 100_000);
    for text in accepted {
        let deleted: String = text.chars().filter(char::is_ascii).collect();
        let glibc = text.replace('\u{B7}', ".");
        let glibc: String = glibc.chars().filter(char::is_ascii).collect();
        // `. .` is plain ASCII and stays as it is in every converter.
        assert!(!is_dots(&deleted) && !is_dots(&glibc), "{text:?}");
    }
}

/// Feeds `items` to a program and returns its output for each. U+001E separates them: every
/// converter here keeps it.
fn convert<S: AsRef<str>>(items: &[S], command: &mut Command) -> Vec<String> {
    let input = items.iter().map(AsRef::as_ref).collect::<Vec<_>>();
    let input = input.join("\u{1E}").into_bytes();
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || stdin.write_all(&input).unwrap());
    let output = child.wait_with_output().unwrap();
    writer.join().unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    let converted: Vec<String> = text.split('\u{1E}').map(str::to_owned).collect();
    assert_eq!(converted.len(), items.len());
    converted
}

/// The built-in `C` locale has its own table, different from `C.UTF-8`.
const GLIBC_LOCALES: [&str; 2] = ["C", "C.UTF-8"];

fn iconv(locale: &str) -> Command {
    let mut command = Command::new("iconv");
    command.args(["-f", "UTF-8", "-t", "ASCII//TRANSLIT"]);
    command.env("LC_ALL", locale);
    command
}

fn nfkc() -> Command {
    let script = "import sys, unicodedata as u
text = sys.stdin.buffer.read().decode()
sys.stdout.buffer.write(u.normalize('NFKC', text).encode())";
    let mut command = Command::new("python3");
    command.args(["-I", "-c", script]);
    command
}

/// Every non-ASCII character that `parse` accepts inside a segment.
fn accepted_characters() -> Vec<String> {
    ('\u{80}'..=char::MAX)
        .map(String::from)
        .filter(|c| CanonicalPath::parse(format!("/a{}b", encode(c)).as_bytes()).is_ok())
        .collect()
}

/// What matters about one converted character when a segment could become only dots.
fn kind(converted: &str) -> &'static str {
    match converted {
        "" => "",
        "." => ".",
        "?" => "?",
        text if text.trim_matches(' ').is_empty() => " ",
        text if text.chars().all(|c| ". ".contains(c)) => panic!("new kind {text:?}"),
        _ => "text",
    }
}

#[test]
#[ignore = "needs iconv and python3"]
fn converters_write_no_structural_character() {
    let characters = accepted_characters();
    assert_eq!(characters.len(), 0x11_0000 - 0x800 - 0xA0 - 104);
    let compatible = convert(&characters, &mut nfkc());
    let mut kinds = BTreeSet::new();
    let mut parts = BTreeSet::new();
    for locale in GLIBC_LOCALES {
        let glibc = convert(&characters, &mut iconv(locale));
        for ((c, glibc), nfkc) in characters.iter().zip(&glibc).zip(&compatible) {
            let structural = ['/', '\\', '%', ';', '#'];
            assert!(!glibc.contains(structural), "{locale} {c:?} {glibc:?}");
            assert!(!nfkc.contains(structural), "{c:?} {nfkc:?}");
            assert!(!nfkc.contains(['?', '.']), "{c:?} {nfkc:?}");
            assert!(
                !glibc.contains('?') || glibc == "?",
                "{locale} {c:?} {glibc:?}"
            );
            let kind = (locale, kind(glibc), kind(nfkc), c.chars().all(is_space));
            kinds.insert(kind);
            if PARTS.contains(&c.as_str()) {
                parts.insert(kind);
            }
        }
    }
    assert_eq!(kinds, parts, "PARTS has a character of every kind");
}

/// Compiles the `C.UTF-8` locale with `~` instead of `?` for characters without a conversion. What still
/// becomes `?` has an explicit conversion to it.
#[test]
#[ignore = "needs iconv, localedef and locale sources"]
fn question_mark_only_without_a_conversion() {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("qa-locale");
    std::fs::create_dir_all(&dir).unwrap();
    let source = std::fs::read_to_string("/usr/share/i18n/locales/C").unwrap();
    let marked = source.replace("default_missing <U003F>", "default_missing <U007E>");
    assert_ne!(source, marked);
    std::fs::write(dir.join("source"), marked).unwrap();
    let mut localedef = Command::new("localedef");
    localedef.args(["-c", "--no-archive", "-f", "UTF-8", "-i"]);
    localedef.arg(dir.join("source")).arg(dir.join("qa.UTF-8"));
    localedef.output().unwrap(); // warnings give a non-zero status

    let characters = accepted_characters();
    let output = convert(&characters, iconv("qa.UTF-8").env("LOCPATH", &dir));
    assert!(output.iter().filter(|text| *text == "~").count() > 1_000_000);
    let explicit = characters.iter().zip(&output);
    let explicit: Vec<_> = explicit.filter(|(_, text)| text.contains('?')).collect();
    assert!(explicit.is_empty(), "{explicit:?}");
}

#[test]
#[ignore = "needs iconv and python3"]
fn converted_segments_are_never_dot_segments() {
    let accepted = accepted_segments();
    println!("{} accepted segments", accepted.len());
    for command in [&mut iconv("C"), &mut iconv("C.UTF-8"), &mut nfkc()] {
        for (text, converted) in accepted.iter().zip(convert(&accepted, command)) {
            assert!(!is_dots(&converted), "{text:?} became {converted:?}");
        }
    }
}

/// `Debug` gives away the length and nothing else, and there is no `Display`.
#[test]
fn canonical_path_does_not_print_itself() {
    let show = |path: &str| {
        let path = CanonicalPath::parse(path.as_bytes()).unwrap();
        format!("{path:?} {path:#?} {:?}", Some(&path))
    };
    for (a, b) in [("/reset/QZ7tok", "/other/aaaaaa"), ("/%51Z7", "/abc")] {
        assert_eq!(show(a), show(b));
        assert!(!show(a).contains("QZ7"));
    }
    assert!(show("/abc").contains('4'));

    // Does not compile if `CanonicalPath` implements `Display`.
    trait NoDisplay<Marker> {
        fn holds() {}
    }
    struct Displayed;
    impl<T> NoDisplay<()> for T {}
    impl<T: std::fmt::Display> NoDisplay<Displayed> for T {}
    <CanonicalPath<'static> as NoDisplay<_>>::holds();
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
        (b"/QZ7%3F", b"/%23"),
        (b"/QZ7%20", b"/%C2%A0a"),
        (b"/QZ7%EF%BC%8F", b"/%E2%80%A5"),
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
        4 => prop_oneof![
            4 => any::<char>(),
            1 => prop::sample::select(LOOKALIKES.iter().copied().collect::<Vec<_>>()),
            1 => prop::sample::select(vec![' ', '\u{A0}', '\u{2003}', '\u{3000}', '\u{FEFF}', '\u{B7}', '\u{301}']),
        ].prop_map(|c| {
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
        text in "/[a-z.·é€😀 \\[?:@+~/]{0,12}",
        choices in prop::collection::vec((any::<bool>(), any::<bool>()), 64),
        encode_slash in prop::bool::weighted(0.1),
    ) {
        let spell = |pick: &dyn Fn(usize) -> (bool, bool)| {
            let mut out = String::new();
            for (i, b) in text.bytes().enumerate() {
                let (encode, upper) = pick(i);
                let must = b >= 0x80 || b == b'?' || RULE_17.contains(&b);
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
