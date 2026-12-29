//! Checks every value and builds the snapshot. Each check reports its error and goes on, so that
//! one run shows all of them.

mod headers;
mod routes;
mod upstreams;

use std::fmt::Display;
use std::net::{IpAddr, SocketAddr};
use std::ops::RangeInclusive;
use std::path::PathBuf;
use std::time::Duration;

use toml::Spanned;

use crate::error::Errors;
use crate::schema::{self, List, Table};
use crate::snapshot::{Limits, Listener, ListenerTls, SecretRef, Snapshot, Timeouts, Transport};

const MAX_NAME_LEN: usize = 63;
const MAX_FILE_PATH_LEN: usize = 4096;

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
    let headers = headers::headers(
        &file.headers.map(|Table(table)| table).unwrap_or_default(),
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
        if address.is_some_and(|address| !can_listen_on(address.ip())) {
            errors.push(start(&table.address), "this address cannot be a listener");
        }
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

/// Not multicast, reserved or broadcast, also when such an IPv4 address is written as IPv6.
fn can_listen_on(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => !matches!(ip.octets(), [224..=255, ..]),
        IpAddr::V6(ip) => !ip.is_multicast(),
    }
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
    let default = Limits::default();
    let mut size = |value, default, bounds| integer(value, bounds, errors).unwrap_or(default);
    let max_header_bytes = size(
        table.max_header_bytes,
        default.max_header_bytes,
        1024..=262_144,
    );
    let max_header_count = size(table.max_header_count, default.max_header_count, 1..=256);
    Limits {
        max_header_bytes,
        max_header_count,
        max_body_bytes: integer(table.max_body_bytes, 1..=1_099_511_627_776, errors)
            .unwrap_or(default.max_body_bytes),
    }
}

fn timeouts(table: schema::Timeouts, errors: &mut Errors<'_>) -> Timeouts {
    let upgrade_idle_at = table.upgrade_idle_ms.as_ref().map_or(0, start);
    let default = Timeouts::default();
    let mut get = |value, unit: fn(u64) -> Duration, default, bounds| {
        integer(value, bounds, errors).map_or(default, unit)
    };
    let ms = Duration::from_millis;
    let s = Duration::from_secs;
    let timeouts = Timeouts {
        client_read: get(table.client_read_ms, ms, default.client_read, 100..=600_000),
        client_write: get(
            table.client_write_ms,
            ms,
            default.client_write,
            100..=600_000,
        ),
        client_keepalive: get(
            table.client_keepalive_s,
            s,
            default.client_keepalive,
            1..=3600,
        ),
        upstream_connect: get(
            table.upstream_connect_ms,
            ms,
            default.upstream_connect,
            100..=60_000,
        ),
        upstream_read: get(
            table.upstream_read_ms,
            ms,
            default.upstream_read,
            100..=3_600_000,
        ),
        upstream_write: get(
            table.upstream_write_ms,
            ms,
            default.upstream_write,
            100..=3_600_000,
        ),
        upstream_idle: get(
            table.upstream_idle_ms,
            ms,
            default.upstream_idle,
            100..=3_600_000,
        ),
        request_total: get(
            table.request_total_ms,
            ms,
            default.request_total,
            1000..=86_400_000,
        ),
        upgrade_idle: get(
            table.upgrade_idle_ms,
            ms,
            default.upgrade_idle,
            1000..=86_400_000,
        ),
        shutdown: get(table.shutdown_s, s, default.shutdown, 1..=3600),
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

/// `None` if there is no value, and after an error. The caller then uses the default, so that
/// checks across fields do not report the error again.
fn integer<T: TryFrom<i64> + PartialOrd + Display>(
    value: Option<Spanned<i64>>,
    bounds: RangeInclusive<T>,
    errors: &mut Errors<'_>,
) -> Option<T> {
    let value = value?;
    let number = T::try_from(*value.get_ref()).ok();
    let number = number.filter(|number| bounds.contains(number));
    if number.is_none() {
        let (min, max) = bounds.into_inner();
        errors.push(
            start(&value),
            format!("expected a number from {min} to {max}"),
        );
    }
    number
}
