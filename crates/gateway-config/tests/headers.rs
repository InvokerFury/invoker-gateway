//! The header rules of the path contract and the names added by the configuration.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "test code: a panic is a failed test"
)]

mod common;

use common::{rejects, valid, with};
use gateway_config::HeaderAction::{self, Forward, Reject, Remove};

const REJECTED: &[&str] = &[
    "X-HTTP-Method-Override",
    "X-HTTP-Method",
    "X-Method-Override",
];
const REMOVED: &[&str] = &[
    "Forwarded",
    "X-Forwarded-For",
    "X-Forwarded-Host",
    "X-Forwarded-Proto",
    "X-Forwarded-Prefix",
    "X-Forwarded-",
    "X-Original-URL",
    "X-Rewrite-URL",
    "X-Envoy-Original-Path",
    "X-Replaced-Path",
    "Script-Name",
    "Path-Info",
    "Remote-User",
    "X-Real-IP",
    "X-Consumer-ID",
    "X-Consumer-Groups",
];
const STRUCTURAL: &[&str] = &[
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

fn assert_in_every_spelling(headers: &str, name: &str, expected: HeaderAction) {
    let snapshot = valid(&with(headers));
    for name in [
        name.to_owned(),
        name.replace('-', "_"),
        name.replacen('-', "_", 1),
    ] {
        for name in [name.to_ascii_lowercase(), name.to_ascii_uppercase(), name] {
            assert_eq!(snapshot.header_action(&name), expected, "{name}");
        }
    }
}

#[test]
fn built_in_lists() {
    for name in REJECTED {
        assert_in_every_spelling("", name, Reject);
    }
    for name in REMOVED {
        assert_in_every_spelling("", name, Remove);
    }
    let snapshot = valid(&with(""));
    for name in ["api_key", "x.y", "a b", "é", "content_length", "a!"] {
        assert_eq!(snapshot.header_action(name), Remove, "{name}");
    }
    for name in [
        "Host",
        "Authorization",
        "Content-Length",
        "X-Request-ID",
        "Api-Key",
        "X-Forwardedness",
        "a1",
    ] {
        assert_eq!(snapshot.header_action(name), Forward, "{name}");
    }
}

#[test]
fn allow_forwards_only_the_listed_spelling() {
    let snapshot = valid(&with("[headers]\nallow = ['api_key', 'x.y']\n"));
    for name in ["api_key", "API_KEY", "x.y", "Api-Key"] {
        assert_eq!(snapshot.header_action(name), Forward, "{name}");
    }
    for name in ["api.key", "access_token", "x_y"] {
        assert_eq!(snapshot.header_action(name), Remove, "{name}");
    }
}

#[test]
fn names_that_cannot_be_allowed() {
    for name in REJECTED.iter().chain(REMOVED) {
        let name = name.replace('-', "_");
        rejects(
            &with(&format!("[headers]\nallow = [§'{name}']\n")),
            &["cannot be allowed"],
        );
    }
    for (lists, message) in [
        ("allow = [§'Api-Key']", "forwarded without being allowed"),
        (
            "allow = [§'api_key']\nremove = ['api_key']",
            "cannot be allowed",
        ),
        (
            "allow = [§'api_key']\nremove = ['Api-Key']",
            "cannot be allowed",
        ),
        (
            "allow = [§'api_key']\nreject = ['API-KEY']",
            "cannot be allowed",
        ),
    ] {
        rejects(&with(&format!("[headers]\n{lists}\n")), &[message]);
    }
}

#[test]
fn configured_names_are_rejected_or_removed() {
    let headers = "[headers]\nreject = ['X-Debug-Mode']\nremove = ['X-Internal-User']\n";
    assert_in_every_spelling(headers, "X-Debug-Mode", Reject);
    assert_in_every_spelling(headers, "X-Internal-User", Remove);
    assert_in_every_spelling(headers, "X-HTTP-Method", Reject);
    assert_in_every_spelling(headers, "X-Real-IP", Remove);
}

#[test]
fn names_are_checked_in_every_list() {
    let longest = format!("x_{}", "a".repeat(62));
    let too_long = format!("x_{}", "a".repeat(63));
    for list in ["reject", "remove", "allow"] {
        let source = |names: &str| with(&format!("[headers]\n{list} = [{names}]\n"));
        for name in STRUCTURAL {
            for name in [(*name).to_owned(), name.to_lowercase().replace('-', "_")] {
                rejects(&source(&format!("§'{name}'")), &["belongs to HTTP itself"]);
            }
        }
        valid(&source(&format!("'{longest}', 'x!#$%&*+.^_`|~'")));
        for name in ["", "a b", "a:", "é", "a\\r\\nb", "a/b", &too_long] {
            rejects(
                &source(&format!("§\"{name}\"")),
                &["expected a header name"],
            );
        }
        let many: Vec<_> = (0..64).map(|index| format!("'x_{index}'")).collect();
        valid(&source(&many.join(", ")));
        rejects(
            &source(&format!("{}, §'x_64'", many.join(", "))),
            &["at most 64 header names"],
        );
    }
}
