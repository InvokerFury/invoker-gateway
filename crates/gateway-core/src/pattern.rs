//! Matching a canonical path against a route or policy path, see "Matching routes and policies"
//! in `docs/architecture/path-normalisation.md`.

use std::error::Error;
use std::fmt;

use crate::CanonicalPath;

#[cfg(test)]
mod tests;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MatchKind {
    /// Only the path itself.
    Exact,
    /// The path itself and everything below it.
    Prefix,
}

/// A path from the configuration, with how it matches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathPattern {
    kind: MatchKind,
    path: Box<str>,
}

impl PathPattern {
    /// A prefix other than `/` must not end in `/`.
    pub fn new(kind: MatchKind, path: &CanonicalPath<'_>) -> Result<Self, PatternError> {
        let path = path.as_str();
        if kind == MatchKind::Prefix && path != "/" && path.ends_with('/') {
            return Err(PatternError::PrefixEndsWithSlash);
        }
        Ok(Self {
            kind,
            path: path.into(),
        })
    }

    pub fn kind(&self) -> MatchKind {
        self.kind
    }

    pub fn as_str(&self) -> &str {
        &self.path
    }

    /// Use this where a match gives access.
    pub fn matches(&self, path: &CanonicalPath<'_>) -> bool {
        match self.kind {
            MatchKind::Exact => path.as_str() == &*self.path,
            MatchKind::Prefix => path
                .as_str()
                .strip_prefix(self.without_trailing_slash())
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/')),
        }
    }

    /// Whether some upstream could serve this pattern's path for `path`. Every match is also a
    /// near match. Use this where a match reduces access.
    pub fn nearly_matches(&self, path: &CanonicalPath<'_>) -> bool {
        let base = self.without_trailing_slash();
        let Some((start, rest)) = path.as_str().split_at_checked(base.len()) else {
            return false;
        };
        let at_boundary = rest.is_empty() || rest.starts_with(['/', '.']);
        if !at_boundary || !start.eq_ignore_ascii_case(base) {
            return false;
        }
        match self.kind {
            MatchKind::Prefix => true,
            // No further segment may follow.
            MatchKind::Exact => !rest.strip_suffix('/').unwrap_or(rest).contains('/'),
        }
    }

    /// `/` becomes empty.
    fn without_trailing_slash(&self) -> &str {
        self.path.strip_suffix('/').unwrap_or(&self.path)
    }
}

/// Why a path cannot be used as a pattern.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PatternError {
    PrefixEndsWithSlash,
}

impl fmt::Display for PatternError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::PrefixEndsWithSlash => "a prefix other than `/` must not end with a slash",
        })
    }
}

impl Error for PatternError {}
