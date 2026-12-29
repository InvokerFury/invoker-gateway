//! Helpers for the tests of the configuration.
#![allow(dead_code, reason = "each test file uses some of them")]

use gateway_config::{ConfigErrors, Snapshot, compile};

pub const LISTENER: &str = "[[listeners]]\naddress = '0.0.0.0:80'\nplaintext = true\n";
pub const UPSTREAM: &str = "[[upstreams]]\nname = 'u'\naddress = '10.0.0.1:80'\nplaintext = true\n";
pub const ROUTE: &str =
    "[[routes]]\nname = 'r'\nhosts = ['h']\nmatch = 'prefix'\npath = '/'\nupstream = 'u'\n";

/// A valid file with these lines at the end.
pub fn with(extra: &str) -> String {
    format!("version = 1\n{LISTENER}{UPSTREAM}{ROUTE}{extra}")
}

/// A file with these tables in place of the usual routes.
pub fn with_routes(routes: &str) -> String {
    format!("version = 1\n{LISTENER}{UPSTREAM}{routes}")
}

/// A valid file with one text replaced.
pub fn replaced(from: &str, to: &str) -> String {
    let valid = with("");
    assert!(valid.contains(from), "{from}");
    valid.replacen(from, to, 1)
}

pub fn valid(source: &str) -> Snapshot {
    compile(source.as_bytes()).unwrap_or_else(|errors| panic!("{errors}\n{source}"))
}

pub fn invalid(source: &str) -> ConfigErrors {
    match compile(source.as_bytes()) {
        Ok(_) => panic!("accepted:\n{source}"),
        Err(errors) => errors,
    }
}

/// `§` marks where each error is. The messages are in order and can be cut short.
pub fn rejects(marked: &str, messages: &[&str]) {
    let errors = invalid(&marked.replace('§', ""));
    let mut positions = Vec::new();
    for (line, text) in marked
        .trim_start_matches('\u{FEFF}')
        .split('\n')
        .enumerate()
    {
        let before = text.split('§').scan(0, |column, part| {
            *column += part.chars().count();
            Some(*column)
        });
        let count = text.matches('§').count();
        positions.extend(before.take(count).map(|column| (line + 1, column + 1)));
    }
    let found: Vec<_> = errors
        .as_slice()
        .iter()
        .map(|error| (error.line(), error.column()))
        .collect();
    assert_eq!(found, positions, "{errors}\n{marked}");
    assert_eq!(found.len(), messages.len(), "{errors}\n{marked}");
    for (error, message) in errors.as_slice().iter().zip(messages) {
        assert!(
            error.message().contains(message),
            "{error}\nexpected: {message}"
        );
    }
}
