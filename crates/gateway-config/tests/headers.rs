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
    "True-Client-IP",
    "Client-IP",
    "X-Client-IP",
    "X-Cluster-Client-IP",
    "CF-Connecting-IP",
    "CF-Connecting-IPv6",
    "Fastly-Client-IP",
    "X-Forwarded",
    "Forwarded-For",
    "Proxy",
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
    for name in [
        "api_key",
        "x.y",
        "x.forwarded.for",
        "x.http.method",
        "a b",
        "é",
        "content_length",
        "a!",
    ] {
        assert_eq!(snapshot.header_action(name), Remove, "{name}");
    }
    for name in [
        "Host",
        "Authorization",
        "Content-Length",
        "X-Request-ID",
        "Api-Key",
        "X-Forwardedness",
        "Proxy-Authorization",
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
    let rejects_allow = |name: &str, message| {
        rejects(
            &with(&format!("[headers]\nallow = [§'{name}']\n")),
            &[message],
        );
    };
    for name in REJECTED.iter().chain(REMOVED) {
        for separator in ["-", "_", ".", "!"] {
            rejects_allow(&name.replace('-', separator), "cannot be allowed");
        }
    }
    rejects_allow("X-Forwarded.For", "cannot be allowed");
    rejects_allow("Api-Key", "forwarded without being allowed");
}

/// The error is in `allow` if possible, otherwise at the second name, in any order of the lists.
#[test]
fn a_name_is_listed_only_once() {
    let line = |number| format!("already listed on line {number}");
    for (lists, first) in [
        ("remove = ['X-A', §'X-A']", 16),
        ("reject = ['X-A', §'x.a']", 16),
        ("allow = ['x_a', §'X.A']", 16),
        ("reject = ['X-A']\nremove = [§'x_a']", 16),
        ("remove = ['X-A']\nreject = [§'x.a']", 16),
        ("remove = ['X-A']\nallow = [§'x.a']", 16),
        ("allow = [§'x.a']\nremove = ['X-A']", 17),
        ("allow = [§'x_a']\nreject = ['X-A']", 17),
    ] {
        rejects(&with(&format!("[headers]\n{lists}\n")), &[&line(first)]);
    }
    rejects(
        &with("[headers]\nallow = [§'x_a']\nremove = ['X-A']\nreject = [§'X-A']\n"),
        &[&line(17), &line(17)],
    );
}

#[test]
fn built_in_names_can_be_repeated_where_that_has_the_effect_it_says() {
    assert_in_every_spelling("[headers]\nremove = ['X-Real-IP']\n", "X-Real-IP", Remove);
    let headers = "[headers]\nreject = ['X-Forwarded-For', 'X-HTTP-Method']\n";
    assert_in_every_spelling(headers, "X-Forwarded-For", Reject);
    assert_in_every_spelling(headers, "X-Forwarded-Host", Remove);
    for name in REJECTED {
        for separator in ["-", "_", "."] {
            let name = name.replace('-', separator);
            rejects(
                &with(&format!("[headers]\nremove = [§'{name}']\n")),
                &["can be read as, a method override header"],
            );
        }
    }
}

/// Only the checks of the file treat `.` like `-`.
#[test]
fn requests_are_compared_less_strictly_than_the_file() {
    let snapshot = valid(&with("[headers]\nreject = ['X-A']\n"));
    assert_eq!(snapshot.header_action("x_a"), Reject);
    assert_eq!(snapshot.header_action("x.a"), Remove);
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
            for name in [
                (*name).to_owned(),
                name.to_lowercase().replace('-', "_"),
                name.replace('-', "."),
            ] {
                rejects(&source(&format!("§'{name}'")), &["belongs to HTTP itself"]);
            }
        }
        valid(&source(&format!("'{longest}', 'x!#$%&+.^_`|~'")));
        for name in ["", "a b", "a:", "é", "a\\r\\nb", "a/b", &too_long] {
            rejects(
                &source(&format!("§\"{name}\"")),
                &["expected a header name"],
            );
        }
        for name in ["X-Internal-*", "*", "x*y_z"] {
            rejects(&source(&format!("§'{name}'")), &["there are no wildcards"]);
        }
        let many: Vec<_> = (0..64).map(|index| format!("'x_{index}'")).collect();
        valid(&source(&many.join(", ")));
        rejects(
            &source(&format!("{}, §'x_64'", many.join(", "))),
            &["at most 64 header names"],
        );
    }
}
