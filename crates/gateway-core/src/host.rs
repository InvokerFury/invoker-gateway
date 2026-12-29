//! Canonical host names, see "Hosts" in `docs/architecture/configuration.md`.

use std::borrow::Cow;
use std::error::Error;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

#[cfg(test)]
mod tests;

/// Longest host name in bytes, without a trailing dot.
const MAX_NAME_LEN: usize = 253;
const MAX_LABEL_LEN: usize = 63;
const MAX_PORT_DIGITS: usize = 5;

/// A host in the one form that requests and configuration are compared in.
///
/// [`CanonicalHost::parse`] is the only way to create one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalHost<'a>(Cow<'a, str>);

impl<'a> CanonicalHost<'a> {
    /// Parses a name or IP address with an optional port. The port is checked, then ignored.
    pub fn parse(authority: &'a [u8]) -> Result<Self, HostRejection> {
        let authority = str::from_utf8(authority).map_err(|_| HostRejection::InvalidCharacter)?;
        if let Some(rest) = authority.strip_prefix('[') {
            let (address, port) = rest.split_once(']').ok_or(HostRejection::InvalidIpv6)?;
            if !port.is_empty() {
                check_port(port.strip_prefix(':').ok_or(HostRejection::InvalidPort)?)?;
            }
            return parse_ipv6(address).map(|host| Self(Cow::Owned(host)));
        }
        let name = match authority.split_once(':') {
            Some((name, port)) => {
                check_port(port)?;
                name
            }
            None => authority,
        };
        let name = name.strip_suffix('.').unwrap_or(name);
        check_name(name)?;
        Ok(Self(
            if name.bytes().any(|byte| byte.is_ascii_uppercase()) {
                Cow::Owned(name.to_ascii_lowercase())
            } else {
                Cow::Borrowed(name)
            },
        ))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Why a host was rejected. Carries no input bytes, so it is safe to log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum HostRejection {
    Empty,
    TooLong,
    InvalidCharacter,
    InvalidLabel,
    InvalidPort,
    InvalidIpv4,
    InvalidIpv6,
}

impl fmt::Display for HostRejection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "host is empty",
            Self::TooLong => "host name is longer than 253 bytes",
            Self::InvalidCharacter => "host has a character that is not allowed",
            Self::InvalidLabel => {
                "host has a label that is empty, too long, or starts or ends with a hyphen"
            }
            Self::InvalidPort => "port is not a number from 0 to 65535",
            Self::InvalidIpv4 => "host ends in a number but is not an IPv4 address",
            Self::InvalidIpv6 => "host is not an IPv6 address in brackets without a zone",
        })
    }
}

impl Error for HostRejection {}

fn check_port(port: &str) -> Result<(), HostRejection> {
    let digits = port.len() <= MAX_PORT_DIGITS && port.bytes().all(|byte| byte.is_ascii_digit());
    if digits && port.parse::<u16>().is_ok() {
        Ok(())
    } else {
        Err(HostRejection::InvalidPort)
    }
}

/// The standard library accepts no zone, and writes the shortest form in lower case.
fn parse_ipv6(address: &str) -> Result<String, HostRejection> {
    let address: Ipv6Addr = address.parse().map_err(|_| HostRejection::InvalidIpv6)?;
    Ok(format!("[{address}]"))
}

fn check_name(name: &str) -> Result<(), HostRejection> {
    if name.is_empty() {
        return Err(HostRejection::Empty);
    }
    if name.len() > MAX_NAME_LEN {
        return Err(HostRejection::TooLong);
    }
    let mut last = "";
    for label in name.split('.') {
        let allowed = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_');
        if !label.bytes().all(allowed) {
            return Err(HostRejection::InvalidCharacter);
        }
        let hyphen_at_edge = label.starts_with('-') || label.ends_with('-');
        if label.is_empty() || label.len() > MAX_LABEL_LEN || hyphen_at_edge {
            return Err(HostRejection::InvalidLabel);
        }
        last = label;
    }
    // Some resolvers read such a name as an IPv4 address in octal, hexadecimal or short form.
    let numeric = last.bytes().all(|byte| byte.is_ascii_digit())
        || last.starts_with("0x")
        || last.starts_with("0X");
    if numeric && name.parse::<Ipv4Addr>().is_err() {
        return Err(HostRejection::InvalidIpv4);
    }
    Ok(())
}
