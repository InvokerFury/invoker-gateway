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
#[derive(Debug, Clone, PartialEq, Eq)]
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
        let mut segment = Segment::Empty;
        let mut at = 1; // after the leading slash

        while let Some(&byte) = path.get(at) {
            let mut width = 1; // input bytes read in this step
            if byte == b'/' {
                segment.end_at_slash()?; // 22, 23
                segment = Segment::Empty;
                output.write(path, at, width, [byte]);
            } else if byte == b'%' {
                let decoded =
                    decode_escape(path, at).ok_or(PathRejection::InvalidPercentEncoding)?; // 9
                reject_raw_or_encoded(decoded)?; // 10, 12, 14
                match decoded {
                    b'/' => return Err(PathRejection::EncodedSlash), // 11
                    b'%' => return Err(PathRejection::DoubleEncoding), // 13
                    _ => {}
                }
                width = ESCAPE_LEN;
                if is_literal(decoded) {
                    segment = segment.push(decoded);
                    output.write(path, at, width, [decoded]); // 15, 16
                } else {
                    if !decoded.is_ascii() {
                        width = encoded_character_len(path, at)?; // 10, 19, 20
                    }
                    segment = Segment::Other;
                    let escapes = path.iter().skip(at).take(width);
                    output.write(path, at, width, escapes.map(u8::to_ascii_uppercase)); // 17, 19
                }
            } else {
                reject_raw_or_encoded(byte)?; // 10, 12, 14
                if !is_literal(byte) {
                    return Err(PathRejection::InvalidCharacter); // 18, 21
                }
                segment = segment.push(byte);
                output.write(path, at, width, [byte]);
            }
            at += width;
        }
        segment.end_at_path_end()?; // 23
        output.finish(path)
    }

    pub fn as_str(&self) -> &str {
        &self.0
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

/// Checks the encoded non-ASCII character at `at` and returns its length in the input.
///
/// A sequence cut short by any other byte is invalid UTF-8, whatever that byte is.
fn encoded_character_len(path: &[u8], at: usize) -> Result<usize, PathRejection> {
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
    let character = buffer.get(..len).unwrap_or_default();
    let character = str::from_utf8(character).map_err(|_| PathRejection::InvalidUtf8)?; // 20
    if character.chars().any(char::is_control) {
        return Err(PathRejection::ControlCharacter); // 10, U+0080 to U+009F
    }
    Ok(len * ESCAPE_LEN)
}

/// The decoded segment read so far, as far as rules 22 to 24 need it.
#[derive(Clone, Copy)]
enum Segment {
    Empty,
    Dot,
    DotDot,
    Other,
}

impl Segment {
    fn push(self, decoded: u8) -> Self {
        match (self, decoded) {
            (Self::Empty, b'.') => Self::Dot,
            (Self::Dot, b'.') => Self::DotDot,
            _ => Self::Other, // 24
        }
    }

    fn end_at_slash(self) -> Result<(), PathRejection> {
        match self {
            Self::Empty => Err(PathRejection::EmptySegment), // 22
            Self::Dot | Self::DotDot => Err(PathRejection::DotSegment), // 23
            Self::Other => Ok(()),
        }
    }

    fn end_at_path_end(self) -> Result<(), PathRejection> {
        match self {
            Self::Dot | Self::DotDot => Err(PathRejection::DotSegment), // 23
            Self::Empty | Self::Other => Ok(()), // 6, 7: root or trailing slash
        }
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
