//! Request headers that could change the path, method or identity at the upstream, see "Headers
//! that replace the path or method" in `docs/architecture/path-normalisation.md`.

const REJECTED: &[&str] = &[
    "X-HTTP-Method-Override",
    "X-HTTP-Method",
    "X-Method-Override",
];

const REMOVED: &[&str] = &[
    "Forwarded",
    "X-Envoy-Original-Path",
    "X-Replaced-Path",
    "Script-Name",
    "Path-Info",
    "Remote-User",
    "X-Real-IP",
];

/// `X-Consumer-` is reserved for the identity headers of the gateway.
const REMOVED_PREFIXES: &[&str] = &["X-Forwarded-", "X-Original-", "X-Rewrite-", "X-Consumer-"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeaderAction {
    Forward,
    Remove,
    /// Answer the request with 400.
    Reject,
}

/// The built-in lists and the names added by the configuration.
#[derive(Debug, Default, PartialEq)]
pub(crate) struct HeaderRules {
    pub(crate) reject: Vec<String>,
    pub(crate) remove: Vec<String>,
    pub(crate) allow: Vec<String>,
}

impl HeaderRules {
    pub(crate) fn action(&self, name: &str) -> HeaderAction {
        if self.is_rejected(name) {
            HeaderAction::Reject
        } else if self.is_removed(name) || has_unusual_character(name) && !self.is_allowed(name) {
            HeaderAction::Remove
        } else {
            HeaderAction::Forward
        }
    }

    /// Only the listed spelling, in any case.
    fn is_allowed(&self, name: &str) -> bool {
        self.allow
            .iter()
            .any(|entry| entry.eq_ignore_ascii_case(name))
    }

    pub(crate) fn is_rejected(&self, name: &str) -> bool {
        REJECTED.iter().any(|entry| same_name(entry, name))
            || self.reject.iter().any(|entry| same_name(entry, name))
    }

    pub(crate) fn is_removed(&self, name: &str) -> bool {
        REMOVED.iter().any(|entry| same_name(entry, name))
            || self.remove.iter().any(|entry| same_name(entry, name))
            || REMOVED_PREFIXES.iter().any(|prefix| {
                name.split_at_checked(prefix.len())
                    .is_some_and(|(start, _)| same_name(prefix, start))
            })
    }
}

/// CGI-style servers treat such names like others, for example `SCRIPT_NAME` like `Script-Name`.
pub(crate) fn has_unusual_character(name: &str) -> bool {
    !name
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

/// Compares without case and with `_` equal to `-`.
pub(crate) fn same_name(a: &str, b: &str) -> bool {
    let fold = |byte: u8| match byte {
        b'_' => b'-',
        _ => byte.to_ascii_lowercase(),
    };
    a.bytes().map(fold).eq(b.bytes().map(fold))
}
