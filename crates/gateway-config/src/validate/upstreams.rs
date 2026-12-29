use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use gateway_core::CanonicalHost;
use toml::Spanned;

use super::{NAME_RULE, check_count, file_path, is_name, socket_address, start, transport};
use crate::error::Errors;
use crate::schema::{self, List, Table};
use crate::snapshot::{Protocol, Upstream, UpstreamTls};

const MAX_UPSTREAMS: usize = 1000;

/// An upstream that a route can name, also when it is invalid.
pub(super) struct Declared {
    at: usize,
    /// `None` if it is invalid.
    pub(super) protocol: Option<Protocol>,
    /// `None` if there is an error.
    pub(super) upstream: Option<Arc<Upstream>>,
}

pub(super) type Upstreams = BTreeMap<String, Declared>;

pub(super) fn upstreams(list: List<Table<schema::Upstream>>, errors: &mut Errors<'_>) -> Upstreams {
    check_count(&list, 1..=MAX_UPSTREAMS, "upstreams", errors);
    let mut declared = Upstreams::new();
    for table in list.into_inner() {
        let table_at = start(&table);
        let Table(table) = table.into_inner();
        let at = start(&table.name);
        let name = table.name.get_ref().clone();
        let protocol = protocol(table.protocol.as_ref(), errors);
        let upstream = upstream(table_at, table, protocol, errors).map(Arc::new);
        if !is_name(&name) {
            errors.push(at, NAME_RULE);
        } else if let Some(first) = declared.get(&name) {
            let line = errors.line(first.at);
            errors.push(
                at,
                format!("upstream `{name}` is already defined on line {line}"),
            );
        } else {
            let entry = Declared {
                at,
                protocol,
                upstream,
            };
            declared.insert(name, entry);
        }
    }
    declared
}

fn upstream(
    table_at: usize,
    table: schema::Upstream,
    protocol: Option<Protocol>,
    errors: &mut Errors<'_>,
) -> Option<Upstream> {
    let address = socket_address(&table.address, errors);
    if let Some(address) = address {
        check_address(address.ip(), &table, errors);
    }
    if let Some(text) = &table.protocol
        && protocol == Some(Protocol::Http2)
        && table.tls.is_none()
    {
        errors.push(start(text), "`http2` needs `tls`");
    }
    let tls = table.tls.map(|Table(tls)| {
        let server_name = server_name(tls.server_name, errors);
        let ca_file = tls.ca_file.map(|path| file_path(path, errors));
        Some(UpstreamTls {
            server_name: server_name?,
            // An invalid path must not become "trust the system CAs".
            ca_file: match ca_file {
                Some(path) => Some(path?),
                None => None,
            },
        })
    });
    let transport = transport(table_at, tls, table.plaintext, errors);
    Some(Upstream {
        name: table.name.into_inner(),
        address: address?,
        protocol: protocol?,
        transport: transport?,
    })
}

fn protocol(text: Option<&Spanned<String>>, errors: &mut Errors<'_>) -> Option<Protocol> {
    let Some(text) = text else {
        return Some(Protocol::Http1);
    };
    match text.get_ref().as_str() {
        "http1" => Some(Protocol::Http1),
        "http2" => Some(Protocol::Http2),
        _ => {
            errors.push(start(text), "expected `http1` or `http2`");
            None
        }
    }
}

fn server_name(text: Spanned<String>, errors: &mut Errors<'_>) -> Option<String> {
    let at = start(&text);
    let name = text.into_inner();
    let is_canonical =
        CanonicalHost::parse(name.as_bytes()).is_ok_and(|host| host.as_str() == name);
    let is_ip = name.starts_with('[') || name.parse::<Ipv4Addr>().is_ok();
    // For `a_b`, Pingora would also accept a certificate for `a-b`.
    if !is_canonical || is_ip || name.contains('_') {
        errors.push(
            at,
            "expected a DNS name in lower case, without `_`, a port or a trailing dot",
        );
        return None;
    }
    Some(name)
}

/// Addresses that need an entry in `allow_address_classes`.
#[derive(Clone, Copy, PartialEq)]
enum Class {
    Metadata,
    Loopback,
    LinkLocal,
}

impl Class {
    fn name(self) -> &'static str {
        match self {
            Self::Metadata => "metadata",
            Self::Loopback => "loopback",
            Self::LinkLocal => "link-local",
        }
    }
}

fn check_address(ip: IpAddr, table: &schema::Upstream, errors: &mut Errors<'_>) {
    let class = match classify(ip) {
        Ok(class) => class,
        Err(message) => return errors.push(start(&table.address), message),
    };
    let mut allowed = false;
    for entry in &table.allow_address_classes {
        if class.is_none_or(|class| class.name() != entry.get_ref()) {
            errors.push(start(entry), "the address is not in this class");
        } else if allowed {
            errors.push(start(entry), "this class is listed twice");
        } else {
            allowed = true;
        }
    }
    if let Some(class) = class
        && !allowed
    {
        let name = class.name();
        let message = format!("this address needs `allow_address_classes = [\"{name}\"]`");
        errors.push(start(&table.address), message);
    }
}

/// The class of an address, if it has one, or why it is never accepted.
fn classify(ip: IpAddr) -> Result<Option<Class>, &'static str> {
    match ip {
        IpAddr::V4(ip) => classify_v4(ip),
        IpAddr::V6(ip) => classify_v6(ip),
    }
}

const NOT_AN_UPSTREAM: &str = "this address cannot be an upstream";

fn classify_v4(ip: Ipv4Addr) -> Result<Option<Class>, &'static str> {
    match ip.octets() {
        [169, 254, 169, 254]
        // Google Kubernetes Engine.
        | [169, 254, 169, 252]
        // AWS containers: ECS, then EKS.
        | [169, 254, 170, 2 | 23]
        // Azure, Alibaba, Oracle classic, Scaleway.
        | [168, 63, 129, 16]
        | [100, 100, 100, 200]
        | [192, 0, 0, 192]
        | [169, 254, 42, 42] => Ok(Some(Class::Metadata)),
        // This network, multicast and reserved.
        [0 | 224..=255, ..] => Err(NOT_AN_UPSTREAM),
        [127, ..] => Ok(Some(Class::Loopback)),
        [169, 254, ..] => Ok(Some(Class::LinkLocal)),
        _ => Ok(None),
    }
}

fn classify_v6(ip: Ipv6Addr) -> Result<Option<Class>, &'static str> {
    match ip.segments() {
        // AWS instances and EKS, Google, Oracle, Scaleway.
        [0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254 | 0x23]
        | [0xfd20, 0xce, 0, 0, 0, 0, 0, 0x254]
        | [0xfd00, 0xc1, 0, 0, 0, 0, 0xa9fe, 0xa9fe]
        | [0xfd00, 0x42, 0, 0, 0, 0, 0, 0x42] => Ok(Some(Class::Metadata)),
        [0, 0, 0, 0, 0, 0, 0, 0] => Err(NOT_AN_UPSTREAM),
        [0, 0, 0, 0, 0, 0, 0, 1] => Ok(Some(Class::Loopback)),
        // Link-local and multicast.
        [0xfe80..=0xfebf | 0xff00..=0xffff, ..] => Err(NOT_AN_UPSTREAM),
        [0, 0, 0, 0, 0, 0 | 0xffff, ..]
        | [0, 0, 0, 0, 0xffff, 0, ..]
        // ISATAP
        | [_, _, _, _, 0 | 0x200, 0x5efe, ..]
        | [0x64, 0xff9b, 0, 0, 0, 0, ..]
        | [0x64, 0xff9b, 1, ..]
        | [0x2002, ..]
        | [0x2001, 0, ..] => {
            Err("write the IPv4 address instead of an IPv6 address that contains it")
        }
        _ => Ok(None),
    }
}
