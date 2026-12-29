//! Canonical request paths.
//!
//! Implements `docs/architecture/path-normalisation.md`. Numbers in the comments are the rules of
//! the table in that document.

use std::borrow::Cow;
use std::error::Error;
use std::fmt;

#[cfg(test)]
mod tests;

/// Longest accepted path in bytes, measured before normalisation.
pub const MAX_PATH_LEN: usize = 8192;

/// Length of a percent-encoded byte such as `%2F`.
const ESCAPE_LEN: usize = 3;

/// A path that the router, the policy engine and the upstream all read the same way.
///
/// [`CanonicalPath::parse`] is the only way to create one.
#[derive(Clone, PartialEq, Eq)]
pub struct CanonicalPath<'a>(Cow<'a, str>);

impl<'a> CanonicalPath<'a> {
    /// Returns the canonical form of `path`, or the reason of the first fault from the left.
    ///
    /// `path` must not include the query, see [`split_target`]. A path that is already canonical
    /// is borrowed, not copied.
    pub fn parse(path: &'a [u8]) -> Result<Self, PathRejection> {
        if path.len() > MAX_PATH_LEN {
            return Err(PathRejection::TooLong); // 1
        }
        match path.first() {
            None => return Err(PathRejection::Empty), // 2
            Some(b'/') => {}
            Some(_) => return Err(PathRejection::NotOriginForm), // 3, 4, 5
        }

        let mut output = Output::Same;
        let mut segment = Segment::default();
        let mut at = 1; // after the leading slash

        while let Some(&byte) = path.get(at) {
            let mut width = 1; // input bytes read in this step
            if byte == b'/' {
                segment.end_at_slash()?; // 22, 23, 28, 26
                segment = Segment::default();
                output.write(path, at, width, [byte]);
            } else if byte == b'%' {
                let decoded =
                    decode_escape(path, at).ok_or(PathRejection::InvalidPercentEncoding)?; // 9
                reject_raw_or_encoded(decoded)?; // 10, 12, 14
                match decoded {
                    b'/' => return Err(PathRejection::EncodedSlash), // 11
                    b'%' => return Err(PathRejection::DoubleEncoding), // 13
                    b'?' | b'#' => return Err(PathRejection::EncodedDelimiter), // 25
                    _ => {}
                }
                let character = if decoded.is_ascii() {
                    char::from(decoded)
                } else {
                    decode_character(path, at)? // 10, 20, 27
                };
                segment.push(character);
                width = ESCAPE_LEN * character.len_utf8();
                if is_literal(decoded) {
                    output.write(path, at, width, [decoded]); // 15, 16
                } else {
                    let escapes = path.iter().skip(at).take(width);
                    output.write(path, at, width, escapes.map(u8::to_ascii_uppercase)); // 17, 19
                }
            } else {
                reject_raw_or_encoded(byte)?; // 10, 12, 14
                if !is_literal(byte) {
                    return Err(PathRejection::InvalidCharacter); // 18, 21
                }
                segment.push(char::from(byte));
                output.write(path, at, width, [byte]);
            }
            at += width;
        }
        segment.end_at_path_end()?; // 23, 28, 26
        output.finish(path)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Shows only the length, because paths can hold secrets such as reset tokens.
impl fmt::Debug for CanonicalPath<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CanonicalPath")
            .field("len", &self.0.len())
            .finish()
    }
}

/// Splits a request target at the first `?`.
///
/// The query excludes the `?` and is not checked. `/a?` has an empty query, `/a` has none.
pub fn split_target(target: &[u8]) -> (&[u8], Option<&[u8]>) {
    let mut parts = target.splitn(2, |&byte| byte == b'?');
    (parts.next().unwrap_or_default(), parts.next())
}

/// Why a path was rejected. Carries no input bytes, so it is safe to log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PathRejection {
    TooLong,
    Empty,
    NotOriginForm,
    InvalidPercentEncoding,
    InvalidUtf8,
    ControlCharacter,
    InvalidCharacter,
    EncodedSlash,
    Backslash,
    DoubleEncoding,
    PathParameter,
    EmptySegment,
    DotSegment,
    EncodedDelimiter,
    SegmentWhitespace,
    LookalikeCharacter,
}

impl fmt::Display for PathRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooLong => "path is too long",
            Self::Empty => "path is empty",
            Self::NotOriginForm => "path does not start with a slash",
            Self::InvalidPercentEncoding => "path has an invalid percent sequence",
            Self::InvalidUtf8 => "path has percent-encoded bytes that are not UTF-8",
            Self::ControlCharacter => "path has a control character",
            Self::InvalidCharacter => "path has a character that must be percent-encoded",
            Self::EncodedSlash => "path has an encoded slash",
            Self::Backslash => "path has a backslash",
            Self::DoubleEncoding => "path has an encoded percent sign",
            Self::PathParameter => "path has a semicolon",
            Self::EmptySegment => "path has an empty segment",
            Self::DotSegment => "path has a dot segment",
            Self::EncodedDelimiter => "path has an encoded question mark or number sign",
            Self::SegmentWhitespace => "path has a segment that starts or ends with whitespace",
            Self::LookalikeCharacter => "path has a look-alike of a structural character",
        })
    }
}

impl Error for PathRejection {}

/// Rules 10 (ASCII part), 12 and 14: bytes that are rejected both raw and encoded.
fn reject_raw_or_encoded(byte: u8) -> Result<(), PathRejection> {
    match byte {
        b'\\' => Err(PathRejection::Backslash),
        b';' => Err(PathRejection::PathParameter),
        _ if byte.is_ascii_control() => Err(PathRejection::ControlCharacter),
        _ => Ok(()),
    }
}

/// Rules 15 and 16: bytes whose canonical form is the byte itself.
fn is_literal(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"-._~!$&'()*+,=:@".contains(&byte)
}

/// Decodes the percent sequence at `at`. `None` if there is none or it is broken.
fn decode_escape(path: &[u8], at: usize) -> Option<u8> {
    let Some(&[b'%', high, low]) = path.get(at..at + ESCAPE_LEN) else {
        return None;
    };
    let high = char::from(high).to_digit(16)?;
    let low = char::from(low).to_digit(16)?;
    u8::try_from(high * 16 + low).ok()
}

/// Decodes the percent-encoded non-ASCII character at `at`, or says why it is rejected.
///
/// A sequence cut short by any other byte is invalid UTF-8, whatever that byte is.
fn decode_character(path: &[u8], at: usize) -> Result<char, PathRejection> {
    let len = match decode_escape(path, at) {
        Some(0xC2..=0xDF) => 2,
        Some(0xE0..=0xEF) => 3,
        Some(0xF0..=0xF4) => 4,
        _ => return Err(PathRejection::InvalidUtf8), // 20
    };
    let mut buffer = [0; 4];
    for (index, slot) in buffer.iter_mut().take(len).enumerate() {
        *slot = decode_escape(path, at + index * ESCAPE_LEN).ok_or(PathRejection::InvalidUtf8)?;
    }
    let character = buffer
        .get(..len)
        .and_then(|bytes| str::from_utf8(bytes).ok())
        .and_then(|text| text.chars().next())
        .ok_or(PathRejection::InvalidUtf8)?; // 20
    if character.is_control() {
        return Err(PathRejection::ControlCharacter); // 10, U+0080 to U+009F
    }
    if is_lookalike(character) {
        return Err(PathRejection::LookalikeCharacter); // 27
    }
    Ok(character)
}

/// Rule 27: characters that some upstreams turn into `.` `/` `\` `%` `;` `?` or `#`.
///
/// Both lists are in the order of the contract.
fn is_lookalike(character: char) -> bool {
    matches!(
        character,
        // The NFKC form contains one of them.
        '\u{037E}'
            | '\u{2024}'..='\u{2026}'
            | '\u{2047}'..='\u{2049}'
            | '\u{2100}' | '\u{2101}' | '\u{2105}' | '\u{2106}'
            | '\u{2488}'..='\u{249B}'
            | '\u{33C2}' | '\u{33C7}' | '\u{33D8}'
            | '\u{FE14}' | '\u{FE16}' | '\u{FE19}' | '\u{FE30}'
            | '\u{FE52}' | '\u{FE54}' | '\u{FE56}' | '\u{FE5F}' | '\u{FE68}' | '\u{FE6A}'
            | '\u{FF03}' | '\u{FF05}' | '\u{FF0E}' | '\u{FF0F}'
            | '\u{FF1B}' | '\u{FF1F}' | '\u{FF3C}'
            | '\u{1F100}'
            // glibc `iconv` converts it to text with one of them other than `.`.
            | '\u{00BC}'..='\u{00BF}'
            | '\u{00F7}'
            | '\u{0374}' | '\u{0375}' | '\u{0387}'
            | '\u{1364}' | '\u{1367}'
            | '\u{2044}'
            | '\u{2150}'..='\u{215F}'
            | '\u{2189}' | '\u{2215}' | '\u{2216}'
            | '\u{2571}' | '\u{2572}'
            | '\u{27CB}' | '\u{27CD}'
            | '\u{29E3}' | '\u{29E5}' | '\u{29F5}' | '\u{29F8}' | '\u{29F9}'
            | '\u{33A7}' | '\u{33A8}' | '\u{33AE}' | '\u{33AF}'
            | '\u{33C6}' | '\u{33DE}' | '\u{33DF}'
            | '\u{1F494}' | '\u{1F609}' | '\u{1F60F}' | '\u{1F615}' | '\u{1F61C}' | '\u{1F63C}'
    )
}

/// What rules 22 to 24, 26 and 28 need to know about the decoded segment read so far.
#[derive(Default)]
struct Segment {
    characters: usize,
    dots: usize,
    has_middle_dot: bool,
    has_non_ascii: bool,
    /// ASCII other than dots and spaces.
    has_other_ascii: bool,
    starts_with_whitespace: bool,
    ends_with_whitespace: bool,
}

impl Segment {
    fn push(&mut self, character: char) {
        let whitespace = character.is_whitespace() || character == '\u{FEFF}';
        if self.characters == 0 {
            self.starts_with_whitespace = whitespace;
        }
        self.ends_with_whitespace = whitespace;
        self.characters += 1;
        match character {
            '.' => self.dots += 1,
            ' ' => {}
            _ if character.is_ascii() => self.has_other_ascii = true,
            _ => self.has_non_ascii = true,
        }
        self.has_middle_dot |= character == '\u{00B7}';
    }

    /// Rule 28: only dots could remain once an upstream drops or converts non-ASCII characters.
    fn could_become_dots(&self) -> bool {
        let has_dot = self.dots > 0 || self.has_middle_dot;
        has_dot && self.has_non_ascii && !self.has_other_ascii
    }

    fn end_at_slash(&self) -> Result<(), PathRejection> {
        if self.characters == 0 {
            return Err(PathRejection::EmptySegment); // 22
        }
        self.end_at_path_end()
    }

    /// An empty segment is fine here: it is the root or follows a trailing slash (6, 7).
    fn end_at_path_end(&self) -> Result<(), PathRejection> {
        if self.dots == self.characters && matches!(self.dots, 1 | 2) {
            return Err(PathRejection::DotSegment); // 23, 24
        }
        if self.could_become_dots() {
            return Err(PathRejection::DotSegment); // 28, before 26
        }
        if self.starts_with_whitespace || self.ends_with_whitespace {
            return Err(PathRejection::SegmentWhitespace); // 26
        }
        Ok(())
    }
}

/// Canonical bytes written so far. Allocates at the first byte that differs from the input.
enum Output {
    Same,
    Rewritten(Vec<u8>),
}

impl Output {
    /// Writes `canonical` for the `width` input bytes at `at`.
    fn write(
        &mut self,
        path: &[u8],
        at: usize,
        width: usize,
        canonical: impl IntoIterator<Item = u8, IntoIter: Clone>,
    ) {
        let canonical = canonical.into_iter();
        match self {
            Self::Rewritten(bytes) => bytes.extend(canonical),
            Self::Same => {
                let consumed = path.iter().skip(at).take(width).copied();
                if !consumed.eq(canonical.clone()) {
                    // The result is never longer than the input, so this never grows.
                    let mut bytes = Vec::with_capacity(path.len());
                    bytes.extend(path.iter().take(at));
                    bytes.extend(canonical);
                    *self = Self::Rewritten(bytes);
                }
            }
        }
    }

    /// Only ASCII was written, so the UTF-8 checks cannot fail. If they did, the path is denied.
    fn finish(self, path: &[u8]) -> Result<CanonicalPath<'_>, PathRejection> {
        let text = match self {
            Self::Same => str::from_utf8(path).ok().map(Cow::Borrowed),
            Self::Rewritten(bytes) => String::from_utf8(bytes).ok().map(Cow::Owned),
        };
        text.map(CanonicalPath).ok_or(PathRejection::InvalidUtf8)
    }
}
