use std::error::Error;
use std::fmt;
use std::io;

/// More errors than this are not reported.
const MAX_ERRORS: usize = 100;

/// One problem in the file. The message never contains a value, except names, hosts and paths
/// that passed their character check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    line: usize,
    column: usize,
    message: String,
}

impl ConfigError {
    /// Starts at 1.
    pub fn line(&self) -> usize {
        self.line
    }

    /// Starts at 1 and counts characters.
    pub fn column(&self) -> usize {
        self.column
    }

    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            line,
            column,
            message,
        } = self;
        write!(f, "line {line}, column {column}: {message}")
    }
}

/// The problems found in the file, at least one, sorted by position.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigErrors(Vec<ConfigError>);

impl ConfigErrors {
    pub(crate) fn at_start(message: &str) -> Self {
        Self(vec![ConfigError {
            line: 1,
            column: 1,
            message: message.to_owned(),
        }])
    }

    pub fn as_slice(&self) -> &[ConfigError] {
        &self.0
    }
}

impl fmt::Display for ConfigErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, error) in self.0.iter().enumerate() {
            if index > 0 {
                f.write_str("\n")?;
            }
            error.fmt(f)?;
        }
        Ok(())
    }
}

impl Error for ConfigErrors {}

#[derive(Debug)]
pub enum LoadError {
    Read(io::Error),
    Invalid(ConfigErrors),
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Read(error) => write!(f, "cannot read the configuration file: {error}"),
            Self::Invalid(errors) => errors.fmt(f),
        }
    }
}

impl Error for LoadError {}

/// Collects errors by byte offset and turns offsets into lines and columns.
pub(crate) struct Errors<'s> {
    source: &'s str,
    /// Offset of the first byte of each line.
    line_starts: Vec<usize>,
    found: Vec<(usize, String)>,
}

impl<'s> Errors<'s> {
    pub(crate) fn new(source: &'s str) -> Self {
        // A byte order mark is not a column.
        let first = if source.starts_with('\u{FEFF}') { 3 } else { 0 };
        let next_lines = source.match_indices('\n').map(|(at, _)| at + 1);
        Self {
            source,
            line_starts: std::iter::once(first).chain(next_lines).collect(),
            found: Vec::new(),
        }
    }

    pub(crate) fn push(&mut self, at: usize, message: impl Into<String>) {
        self.found.push((at, message.into()));
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.found.is_empty()
    }

    pub(crate) fn line(&self, at: usize) -> usize {
        self.line_starts
            .partition_point(|&start| start <= at)
            .max(1)
    }

    fn column(&self, at: usize) -> usize {
        let start = self.line_starts.get(self.line(at) - 1).copied();
        let before = start.and_then(|start| self.source.get(start..at));
        before.map_or(0, |text| text.chars().count()) + 1
    }

    pub(crate) fn finish(mut self) -> ConfigErrors {
        let mut found = std::mem::take(&mut self.found);
        found.sort();
        found.dedup();
        found.truncate(MAX_ERRORS);
        let located = found.into_iter().map(|(at, message)| ConfigError {
            line: self.line(at),
            column: self.column(at),
            message,
        });
        ConfigErrors(located.collect())
    }
}
