//! Checks every value and builds the snapshot. Each check reports its error and goes on, so that
//! one run shows all of them.

mod routes;
mod upstreams;

use std::net::SocketAddr;
use std::ops::RangeInclusive;
use std::path::PathBuf;
use std::time::Duration;

use toml::Spanned;

use crate::error::Errors;
use crate::headers::{HeaderRules, has_unusual_character, same_name};
use crate::schema::{self, List, Table};
use crate::snapshot::{Limits, Listener, ListenerTls, SecretRef, Snapshot, Timeouts, Transport};

const MAX_CONFIGURED_HEADERS: usize = 64;
const MAX_HEADER_NAME_LEN: usize = 64;
const MAX_NAME_LEN: usize = 63;
const MAX_FILE_PATH_LEN: usize = 4096;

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

/// `None` only if there is an error in `errors`.
pub(crate) fn snapshot(file: schema::File, errors: &mut Errors<'_>) -> Option<Snapshot> {
    let listener = listener(file.listeners, errors);
    let limits = limits(
        file.limits.map(|Table(table)| table).unwrap_or_default(),
        errors,
    );
    let timeouts = timeouts(
        file.timeouts.map(|Table(table)| table).unwrap_or_default(),
        errors,
    );
    let headers = headers(
        file.headers.map(|Table(table)| table).unwrap_or_default(),
        errors,
    );
    let upstreams = upstreams::upstreams(file.upstreams, errors);
    let router = routes::router(file.routes, &upstreams, errors);
    Some(Snapshot {
        listener: listener?,
        limits,
        timeouts,
        headers,
        router,
    })
}

fn start<T>(value: &Spanned<T>) -> usize {
    value.span().start
}

fn check_count<T>(
    list: &List<T>,
    allowed: RangeInclusive<usize>,
    what: &str,
    errors: &mut Errors<'_>,
) {
    let entries = list.get_ref();
    if !allowed.contains(&entries.len()) {
        let at = entries.get(*allowed.end()).map_or(start(list), start);
        let (min, max) = allowed.into_inner();
        errors.push(at, format!("expected {min} to {max} {what}"));
    }
}

fn listener(list: List<Table<schema::Listener>>, errors: &mut Errors<'_>) -> Option<Listener> {
    if list.get_ref().len() != 1 {
        let at = list.get_ref().get(1).map_or(start(&list), start);
        errors.push(at, "expected exactly 1 listener");
    }
    let mut listeners = list.into_inner().into_iter().map(|table| {
        let at = start(&table);
        let Table(table) = table.into_inner();
        let address = socket_address(&table.address, errors);
        let tls = table.tls.map(|Table(tls)| {
            let certificate = file_path(tls.certificate, errors);
            let private_key = file_path(tls.private_key.0.file, errors);
            Some(ListenerTls {
                certificate: certificate?,
                private_key: SecretRef::File(private_key?),
            })
        });
        let transport = transport(at, tls, table.plaintext, errors);
        Some(Listener {
            address: address?,
            transport: transport?,
        })
    });
    let first = listeners.next().flatten();
    listeners.for_each(drop); // reports the errors of the others
    first
}

/// `tls` is `Some(None)` if the table is there but invalid.
fn transport<T>(
    table_at: usize,
    tls: Option<Option<T>>,
    plaintext: Option<Spanned<bool>>,
    errors: &mut Errors<'_>,
) -> Option<Transport<T>> {
    match (tls, plaintext) {
        (_, Some(plaintext)) if !plaintext.get_ref() => {
            errors.push(
                start(&plaintext),
                "`plaintext` can only be `true`, use `tls` otherwise",
            );
            None
        }
        (Some(_), Some(plaintext)) => {
            errors.push(
                start(&plaintext),
                "`tls` and `plaintext` exclude each other",
            );
            None
        }
        (None, None) => {
            errors.push(table_at, "either `tls` or `plaintext = true` is required");
            None
        }
        (None, Some(_)) => Some(Transport::Plaintext),
        (Some(tls), None) => tls.map(Transport::Tls),
    }
}

/// An IP literal and a port.
fn socket_address(text: &Spanned<String>, errors: &mut Errors<'_>) -> Option<SocketAddr> {
    let value = text.get_ref();
    let port_from_1 = value
        .rsplit_once(':')
        .is_some_and(|(_, port)| !port.starts_with('0'));
    // The standard library accepts numeric zones.
    let address = value
        .parse()
        .ok()
        .filter(|_| port_from_1 && !value.contains('%'));
    if address.is_none() {
        errors.push(
            start(text),
            "expected an IP address and a port from 1 to 65535, IPv6 in brackets without a zone",
        );
    }
    address
}

/// The path is not opened here.
fn file_path(text: Spanned<String>, errors: &mut Errors<'_>) -> Option<PathBuf> {
    let at = start(&text);
    let path = text.into_inner();
    let valid = path.starts_with('/')
        && path.len() <= MAX_FILE_PATH_LEN
        && !path.contains(char::is_control);
    if !valid {
        errors.push(
            at,
            "expected an absolute file path of at most 4096 bytes without control characters",
        );
        return None;
    }
    Some(path.into())
}

fn is_name(text: &str) -> bool {
    let allowed = |byte: u8| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-');
    (1..=MAX_NAME_LEN).contains(&text.len()) && !text.starts_with('-') && text.bytes().all(allowed)
}

const NAME_RULE: &str = "expected a name: 1 to 63 of a-z, 0-9 and `-`, not starting with `-`";

fn limits(table: schema::Limits, errors: &mut Errors<'_>) -> Limits {
    let mut get = |value, default, bounds| integer(value, default, bounds, errors);
    Limits {
        max_header_bytes: size(get(table.max_header_bytes, 32_768, 1024..=262_144)),
        max_header_count: size(get(table.max_header_count, 100, 1..=256)),
        max_body_bytes: get(table.max_body_bytes, 10_485_760, 1..=1_099_511_627_776),
    }
}

fn timeouts(table: schema::Timeouts, errors: &mut Errors<'_>) -> Timeouts {
    let upgrade_idle_at = table.upgrade_idle_ms.as_ref().map_or(0, start);
    let mut get = |value, default, bounds| integer(value, default, bounds, errors);
    let millis = Duration::from_millis;
    let seconds = Duration::from_secs;
    let timeouts = Timeouts {
        client_read: millis(get(table.client_read_ms, 30_000, 100..=600_000)),
        client_write: millis(get(table.client_write_ms, 30_000, 100..=600_000)),
        client_keepalive: seconds(get(table.client_keepalive_s, 60, 1..=3600)),
        upstream_connect: millis(get(table.upstream_connect_ms, 5000, 100..=60_000)),
        upstream_read: millis(get(table.upstream_read_ms, 60_000, 100..=3_600_000)),
        upstream_write: millis(get(table.upstream_write_ms, 60_000, 100..=3_600_000)),
        upstream_idle: millis(get(table.upstream_idle_ms, 60_000, 100..=3_600_000)),
        upgrade_idle: millis(get(table.upgrade_idle_ms, 3_600_000, 1000..=86_400_000)),
        shutdown: seconds(get(table.shutdown_s, 30, 1..=3600)),
    };
    // Cannot happen with the default, which is above the highest `client_read_ms`.
    if timeouts.upgrade_idle < timeouts.client_read {
        errors.push(
            upgrade_idle_at,
            "`upgrade_idle_ms` must not be below `client_read_ms`",
        );
    }
    timeouts
}

/// Returns the default after an error, so that checks across fields do not report it again.
fn integer(
    value: Option<Spanned<i64>>,
    default: u64,
    bounds: RangeInclusive<u64>,
    errors: &mut Errors<'_>,
) -> u64 {
    let Some(value) = value else {
        return default;
    };
    match u64::try_from(*value.get_ref()) {
        Ok(number) if bounds.contains(&number) => number,
        _ => {
            let (min, max) = bounds.into_inner();
            errors.push(
                start(&value),
                format!("expected a number from {min} to {max}"),
            );
            default
        }
    }
}

/// The bounds fit into `usize`. If they did not, a limit of 0 would deny everything.
fn size(number: u64) -> usize {
    usize::try_from(number).unwrap_or(0)
}

fn headers(table: schema::Headers, errors: &mut Errors<'_>) -> HeaderRules {
    let mut rules = HeaderRules {
        reject: header_names(&table.reject, errors),
        remove: header_names(&table.remove, errors),
        allow: Vec::new(),
    };
    let allow = header_names(&table.allow, errors);
    for entry in table.allow.iter().take(MAX_CONFIGURED_HEADERS) {
        let name = entry.get_ref();
        if !allow.contains(name) {
            continue; // already reported
        }
        if rules.is_rejected(name) || rules.is_removed(name) {
            errors.push(
                start(entry),
                "a header that is rejected or removed cannot be allowed",
            );
        } else if !has_unusual_character(name) {
            errors.push(
                start(entry),
                "this header is forwarded without being allowed",
            );
        }
    }
    rules.allow = allow;
    rules
}

/// Returns the valid names of a list.
fn header_names(list: &[Spanned<String>], errors: &mut Errors<'_>) -> Vec<String> {
    if let Some(entry) = list.get(MAX_CONFIGURED_HEADERS) {
        errors.push(start(entry), "expected at most 64 header names");
    }
    let mut names = Vec::new();
    for entry in list.iter().take(MAX_CONFIGURED_HEADERS) {
        let name = entry.get_ref();
        if !(1..=MAX_HEADER_NAME_LEN).contains(&name.len()) || !name.bytes().all(is_token_byte) {
            errors.push(start(entry), "expected a header name of 1 to 64 characters");
        } else if STRUCTURAL_HEADERS
            .iter()
            .any(|header| same_name(header, name))
        {
            errors.push(
                start(entry),
                "this header belongs to HTTP itself and cannot be listed",
            );
        } else {
            names.push(name.clone());
        }
    }
    names
}

/// The characters of an HTTP token.
fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}
