use toml::Spanned;

use super::start;
use crate::error::Errors;
use crate::headers::{
    HeaderRules, has_unusual_character, is_built_in_rejected, is_built_in_removed,
};
use crate::schema;

const MAX_CONFIGURED_HEADERS: usize = 64;
const MAX_HEADER_NAME_LEN: usize = 64;

/// Headers that describe the message itself. HTTP handling owns them.
const STRUCTURAL_HEADERS: &[&str] = &[
    "Host",
    "Content-Length",
    "Transfer-Encoding",
    "Connection",
    "Upgrade",
    "TE",
    "Trailer",
    "Keep-Alive",
    "Proxy-Connection",
    "Expect",
];

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum List {
    Reject,
    Remove,
    Allow,
}

/// A name that passed the checks of a single name.
struct Entry<'t> {
    list: List,
    at: usize,
    name: &'t str,
}

pub(super) fn headers(table: &schema::Headers, errors: &mut Errors<'_>) -> HeaderRules {
    let mut entries = names(List::Reject, &table.reject, errors);
    entries.extend(names(List::Remove, &table.remove, errors));
    entries.extend(names(List::Allow, &table.allow, errors));
    // In the order of the file, but `allow` last, so that a repeated name is reported there.
    entries.sort_by_key(|entry| (entry.list == List::Allow, entry.at));

    for (index, entry) in entries.iter().enumerate() {
        let name = entry.name;
        let is_rejected = is_built_in_rejected(name, is_similar);
        let mut others = entries.iter().take(index);
        let error = if entry.list == List::Remove && is_rejected {
            "this is, or can be read as, a method override header, so it cannot be in `remove`"
                .to_owned()
        } else if entry.list == List::Allow
            && (is_rejected || is_built_in_removed(name, is_similar))
        {
            "this header is always rejected or removed, so it cannot be allowed".to_owned()
        } else if let Some(other) = others.find(|other| is_similar(other.name, name)) {
            let line = errors.line(other.at);
            format!("this header is already listed on line {line}")
        } else if entry.list == List::Allow && !has_unusual_character(name) {
            "this header is forwarded without being allowed".to_owned()
        } else {
            continue;
        };
        errors.push(entry.at, error);
    }

    let of = |list| {
        let entries = entries.iter().filter(move |entry| entry.list == list);
        entries.map(|entry| entry.name.to_owned()).collect()
    };
    HeaderRules {
        reject: of(List::Reject),
        remove: of(List::Remove),
        allow: of(List::Allow),
    }
}

fn names<'t>(list: List, texts: &'t [Spanned<String>], errors: &mut Errors<'_>) -> Vec<Entry<'t>> {
    if let Some(text) = texts.get(MAX_CONFIGURED_HEADERS) {
        errors.push(start(text), "expected at most 64 header names");
    }
    let mut entries = Vec::new();
    for text in texts.iter().take(MAX_CONFIGURED_HEADERS) {
        let (at, name) = (start(text), text.get_ref().as_str());
        if !(1..=MAX_HEADER_NAME_LEN).contains(&name.len()) || !name.bytes().all(is_token_byte) {
            errors.push(at, "expected a header name of 1 to 64 characters");
        } else if name.contains('*') {
            errors.push(
                at,
                "header names cannot contain `*`, there are no wildcards",
            );
        } else if STRUCTURAL_HEADERS
            .iter()
            .any(|header| is_similar(header, name))
        {
            errors.push(
                at,
                "this header belongs to HTTP itself and cannot be listed",
            );
        } else {
            entries.push(Entry { list, at, name });
        }
    }
    entries
}

/// The characters of an HTTP token.
fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

/// Stricter than the comparison for requests: some servers turn every special character into `_`.
fn is_similar(a: &str, b: &str) -> bool {
    let fold = |byte: u8| match byte {
        _ if byte.is_ascii_alphanumeric() => byte.to_ascii_lowercase(),
        _ => b'-',
    };
    a.bytes().map(fold).eq(b.bytes().map(fold))
}
