use std::borrow::Cow;

use proptest::collection::vec;
use proptest::prelude::*;
use proptest::sample::select;

use super::PathRejection::*;
use super::*;

fn parse(path: &[u8]) -> Result<String, PathRejection> {
    CanonicalPath::parse(path).map(|path| path.as_str().to_owned())
}

/// One row per documented example: rule, input, expected result.
#[test]
fn documented_examples() {
    let long = [b"/".as_slice(), &[b'a'; 8192]].concat();
    let rows: &[(u8, &[u8], Result<&str, PathRejection>)] = &[
        (1, &long, Err(TooLong)),
        (2, b"", Err(Empty)),
        (3, b"admin", Err(NotOriginForm)),
        (4, b"*", Err(NotOriginForm)),
        (5, b"http://h/a", Err(NotOriginForm)),
        (5, b"h:443", Err(NotOriginForm)),
        (6, b"/", Ok("/")),
        (6, b"/v1/orders", Ok("/v1/orders")),
        (7, b"/v1/orders/", Ok("/v1/orders/")),
        (8, b"/Admin", Ok("/Admin")),
        (9, b"/a%", Err(InvalidPercentEncoding)),
        (9, b"/a%2", Err(InvalidPercentEncoding)),
        (9, b"/a%zz", Err(InvalidPercentEncoding)),
        (10, b"/\0", Err(ControlCharacter)),
        (10, b"/a%00", Err(ControlCharacter)),
        (10, b"/a%0d%0a", Err(ControlCharacter)),
        (10, b"/a%7F", Err(ControlCharacter)),
        (10, b"/%C2%85", Err(ControlCharacter)),
        (11, b"/a%2Fb", Err(EncodedSlash)),
        (11, b"/..%2fadmin", Err(EncodedSlash)),
        (12, b"/a\\b", Err(Backslash)),
        (12, b"/a%5cb", Err(Backslash)),
        (13, b"/a%252Fb", Err(DoubleEncoding)),
        (13, b"/a%25%32%46b", Err(DoubleEncoding)),
        (13, b"/100%25", Err(DoubleEncoding)),
        (14, b"/a;v=1", Err(PathParameter)),
        (14, b"/..;/a", Err(PathParameter)),
        (14, b"/a%3Bb", Err(PathParameter)),
        (15, b"/%61dmin", Ok("/admin")),
        (15, b"/v1%2e0", Ok("/v1.0")),
        (15, b"/%7Euser", Ok("/~user")),
        (16, b"/u/a%40b.com", Ok("/u/a@b.com")),
        (16, b"/x%3Acancel", Ok("/x:cancel")),
        (17, b"/a%20b", Ok("/a%20b")),
        (17, b"/a%3fb", Ok("/a%3Fb")),
        (17, b"/a%5b1%5d", Ok("/a%5B1%5D")),
        (18, b"/a b", Err(InvalidCharacter)),
        (18, b"/a[1]", Err(InvalidCharacter)),
        (18, b"/a#b", Err(InvalidCharacter)),
        (18, b"/a?b", Err(InvalidCharacter)),
        (19, b"/%c3%a9", Ok("/%C3%A9")),
        (20, b"/%FF", Err(InvalidUtf8)),
        (20, b"/%C0%AF", Err(InvalidUtf8)),
        (20, b"/%ED%A0%80", Err(InvalidUtf8)),
        (20, b"/%C3/%A9", Err(InvalidUtf8)),
        (21, "/é".as_bytes(), Err(InvalidCharacter)),
        (22, b"//a", Err(EmptySegment)),
        (22, b"/a//b", Err(EmptySegment)),
        (22, b"/a//", Err(EmptySegment)),
        (23, b"/a/../b", Err(DotSegment)),
        (23, b"/a/./b", Err(DotSegment)),
        (23, b"/a/..", Err(DotSegment)),
        (23, b"/%2e%2E/a", Err(DotSegment)),
        (23, b"/.%2e", Err(DotSegment)),
        (24, b"/...", Ok("/...")),
        (24, b"/.well-known/x", Ok("/.well-known/x")),
    ];
    for (rule, input, expected) in rows {
        let shown = String::from_utf8_lossy(input);
        assert_eq!(
            parse(input),
            expected.map(str::to_owned),
            "rule {rule}: {shown:.40}"
        );
    }
}

/// The first fault from the left decides the reason.
#[test]
fn first_fault_wins() {
    let rows: &[(&[u8], PathRejection)] = &[
        (b"/a/../%zz", DotSegment),
        (b"/..%2fa", EncodedSlash),
        (b"/..%zz", InvalidPercentEncoding),
        (b"/%C3%zz", InvalidUtf8),
        (b"/%C3%2F", InvalidUtf8),
        (b"/%C3;", InvalidUtf8),
        (b"/%C3", InvalidUtf8),
        (b"/%C3%A9%A9", InvalidUtf8),
        (b"/%A9%C3", InvalidUtf8),
        (b"/%F0%9F%98", InvalidUtf8),
        (b"/%F4%90%80%80", InvalidUtf8),
        (b"/%C2%85%zz", ControlCharacter),
        (b"/%C2%85%FF", ControlCharacter),
        (b"/%FF%C2%85", InvalidUtf8),
        (b"/a%2Fb%zz", EncodedSlash),
        (b"/a;//", PathParameter),
        (b"//;", EmptySegment),
    ];
    for (input, expected) in rows {
        assert_eq!(
            parse(input),
            Err(*expected),
            "{}",
            String::from_utf8_lossy(input)
        );
    }
}

/// Every byte, raw and encoded, against the character lists of rules 10 to 21.
#[test]
fn every_byte_raw_and_encoded() {
    let encoded_only = b" \"#<>?[]^`{|}"; // 17, 18
    let literal = b"-._~!$&'()*+,=:@"; // 15, 16
    for byte in 0..=u8::MAX {
        let raw = [b"/a", [byte].as_slice(), b"b"].concat();
        let upper = format!("/a%{byte:02X}b");
        let lower = format!("/a%{byte:02x}b");
        let decoded = || Ok(format!("/a{}b", char::from(byte)));
        let (raw_result, encoded_result) = match byte {
            0..=0x1F | 0x7F => (Err(ControlCharacter), Err(ControlCharacter)),
            b'/' => (Ok("/a/b".to_owned()), Err(EncodedSlash)),
            b'\\' => (Err(Backslash), Err(Backslash)),
            b';' => (Err(PathParameter), Err(PathParameter)),
            b'%' => (Err(InvalidPercentEncoding), Err(DoubleEncoding)),
            0x80.. => (Err(InvalidCharacter), Err(InvalidUtf8)),
            _ if encoded_only.contains(&byte) => (Err(InvalidCharacter), Ok(upper.clone())),
            _ => {
                assert!(byte.is_ascii_alphanumeric() || literal.contains(&byte));
                (decoded(), decoded())
            }
        };
        assert_eq!(parse(&raw), raw_result, "raw {byte:#04x}");
        assert_eq!(
            parse(upper.as_bytes()),
            encoded_result,
            "encoded {byte:#04x}"
        );
        assert_eq!(
            parse(lower.as_bytes()),
            encoded_result,
            "encoded {byte:#04x}"
        );
    }
}

#[test]
fn length_limit_counts_input_bytes() {
    let path = |len: usize| [b"/".as_slice(), &vec![b'a'; len - 1]].concat();
    assert_eq!(parse(&path(8192)).map(|path| path.len()), Ok(8192));
    assert_eq!(parse(&path(8193)), Err(TooLong));
    // Would be shorter than the limit once decoded, and has no leading slash.
    assert_eq!(parse("%61".repeat(2731).as_bytes()), Err(TooLong));
}

#[test]
fn canonical_input_is_borrowed() {
    for input in ["/", "/v1/orders/", "/u/a@b.com", "/a%20b/%C3%A9"] {
        let path = CanonicalPath::parse(input.as_bytes()).unwrap();
        assert_eq!(path.as_str().as_ptr(), input.as_ptr(), "{input}");
        assert!(matches!(path.0, Cow::Borrowed(_)), "{input}");
    }
    let rewritten = CanonicalPath::parse(b"/%61").unwrap();
    assert!(matches!(rewritten.0, Cow::Owned(_)));
}

#[test]
fn split_target_at_first_question_mark() {
    type Split<'a> = (&'a [u8], Option<&'a [u8]>);
    let rows: &[(&[u8], Split)] = &[
        (b"", (b"", None)),
        (b"/a", (b"/a", None)),
        (b"/a?", (b"/a", Some(b""))),
        (b"/a?b?c", (b"/a", Some(b"b?c"))),
        (b"/a?%zz\0\xFF/../", (b"/a", Some(b"%zz\0\xFF/../"))),
        (b"?x", (b"", Some(b"x"))),
    ];
    for (target, expected) in rows {
        assert_eq!(split_target(target), *expected);
    }
}

#[test]
fn rejection_text_has_no_input() {
    let rows: &[(&[u8], &str, &str)] = &[
        (
            b"SECRET",
            "NotOriginForm",
            "path does not start with a slash",
        ),
        (
            b"/SECRET%zz",
            "InvalidPercentEncoding",
            "path has an invalid percent sequence",
        ),
        (b"/SECRET%2F", "EncodedSlash", "path has an encoded slash"),
        (b"/SECRET/..", "DotSegment", "path has a dot segment"),
    ];
    for (input, debug, display) in rows {
        let rejection = CanonicalPath::parse(input).unwrap_err();
        assert_eq!(format!("{rejection:?}"), *debug);
        assert_eq!(rejection.to_string(), *display);
    }
}

/// Percent decoder that does not share code with the implementation.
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

fn assert_guarantees(input: &[u8]) {
    let Ok(path) = parse(input) else { return };
    // 1
    assert_eq!(parse(path.as_bytes()).as_ref(), Ok(&path));
    // 2
    assert!(path.is_ascii() && path.starts_with('/') && path.len() <= input.len());
    // 3
    let decoded = percent_decode(path.as_bytes());
    assert_eq!(decoded, percent_decode(input));
    // 4. Without encoded slashes, the decoded path has as many as the input has raw ones.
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

/// Paths built from fragments that matter to the rules, mixed with random bytes.
fn mixed_path() -> impl Strategy<Value = Vec<u8>> {
    let fragments: Vec<&'static [u8]> = vec![
        b"/",
        b"/",
        b"/",
        b"a",
        b"Admin",
        b".",
        b"..",
        b"%2e",
        b"%2E",
        b"%2f",
        b"%2F",
        b"%5c",
        b"\\",
        b";",
        b"%3b",
        b"%25",
        b"%",
        b"%2",
        b"%61",
        b"%3A",
        b"%40",
        b"%20",
        b"%3f",
        b"?",
        b"#",
        b" ",
        b"%00",
        b"%7f",
        b"%C3%A9",
        b"%c3",
        b"%a9",
        b"%C2%85",
        b"%f0%9f%98%80",
        b"%C0%AF",
        b"%ED%A0%80",
        b"\xC3\xA9",
    ];
    let part = prop_oneof![
        8 => select(fragments).prop_map(<[u8]>::to_vec),
        1 => vec(any::<u8>(), 0..4),
    ];
    (prop::bool::weighted(0.9), vec(part, 0..12)).prop_map(|(slash, parts)| {
        let start: &[u8] = if slash { b"/" } else { b"" };
        [start, &parts.concat()].concat()
    })
}

#[derive(Debug, Clone, Copy)]
enum Form {
    Raw,
    Upper,
    Lower,
}

fn encode(byte: u8, form: Form) -> Vec<u8> {
    match form {
        Form::Raw => vec![byte],
        Form::Upper => format!("%{byte:02X}").into_bytes(),
        Form::Lower => format!("%{byte:02x}").into_bytes(),
    }
}

fn form() -> impl Strategy<Value = Form> {
    select(vec![Form::Raw, Form::Upper, Form::Lower])
}

/// Two encodings of the same bytes. With `legal`, each byte only gets forms that rules 6 to 24
/// accept, so both must be accepted.
fn encoded_pair(legal: bool) -> impl Strategy<Value = (Vec<u8>, Vec<u8>)> {
    let segment = if legal {
        "[a-zA-Z0-9~!@:+ ?#é日😀-]{1,8}"
    } else {
        "[a-c./%;\\\\ é\u{85}\0]{0,4}"
    };
    vec(segment, 1..5)
        .prop_flat_map(|segments| {
            let bytes = format!("/{}", segments.join("/")).into_bytes();
            let forms = vec((form(), form()), bytes.len());
            (Just(bytes), forms)
        })
        .prop_map(move |(bytes, forms)| {
            let fix = |index: usize, byte: u8, form: Form| match (byte, form) {
                (b'/', _) if legal || index == 0 => Form::Raw,
                (b' ' | b'?' | b'#' | 0x80.., Form::Raw) if legal => Form::Lower,
                _ => form,
            };
            let build = |pick: fn(&(Form, Form)) -> Form| {
                let encoded = bytes.iter().zip(&forms).enumerate();
                encoded
                    .flat_map(|(index, (&byte, forms))| encode(byte, fix(index, byte, pick(forms))))
                    .collect::<Vec<u8>>()
            };
            (build(|forms| forms.0), build(|forms| forms.1))
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4096))]

    #[test]
    fn guarantees_hold_for_mixed_paths(input in mixed_path()) {
        assert_guarantees(&input);
    }

    #[test]
    fn legal_encodings_of_the_same_bytes_agree((left, right) in encoded_pair(true)) {
        assert_guarantees(&left);
        let left = parse(&left);
        prop_assert!(left.is_ok());
        prop_assert_eq!(left, parse(&right));
    }

    #[test]
    fn accepted_encodings_of_the_same_bytes_agree((left, right) in encoded_pair(false)) {
        if let (Ok(left), Ok(right)) = (parse(&left), parse(&right)) {
            prop_assert_eq!(left, right);
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn arbitrary_bytes_do_not_panic(mut input in vec(any::<u8>(), 0..=65536)) {
        assert_guarantees(&input);
        if let Some(first) = input.first_mut() {
            *first = b'/';
        }
        assert_guarantees(&input);
        input.truncate(MAX_PATH_LEN);
        assert_guarantees(&input);
        split_target(&input);
    }
}
