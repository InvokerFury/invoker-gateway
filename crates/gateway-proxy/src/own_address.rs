//! Finds an upstream that is the gateway itself. One request to it would go round until the
//! gateway has no sockets left.

use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};

use gateway_config::Snapshot;

/// The first routed upstream that leads back to the listener.
pub(crate) fn refusal(snapshot: &Snapshot) -> Option<String> {
    let listener = snapshot.listener().address;
    let route = snapshot
        .routes()
        .find(|route| is_own(listener, route.upstream.address))?;
    Some(format!(
        "upstream `{}`, used by route `{}`, is the gateway itself",
        route.upstream.name, route.name
    ))
}

fn is_own(listener: SocketAddr, upstream: SocketAddr) -> bool {
    if listener.port() != upstream.port() {
        return false;
    }
    let listening = listener.ip().to_canonical();
    let target = upstream.ip().to_canonical();
    if !listening.is_unspecified() {
        return listening == target;
    }
    // `0.0.0.0` gets no IPv6 connections. `[::]` usually gets IPv4 connections too.
    let reachable = listening.is_ipv6() || target.is_ipv4();
    reachable && (target.is_loopback() || is_local(target))
}

/// Whether this machine has the address.
fn is_local(address: IpAddr) -> bool {
    is_own_source(address) || (!any_can_be_bound(address) && UdpSocket::bind((address, 0)).is_ok())
}

/// With this setting for failover, a bound socket says nothing about the address. Then a secondary
/// address is not found.
fn any_can_be_bound(address: IpAddr) -> bool {
    let setting = match address {
        IpAddr::V4(_) => "/proc/sys/net/ipv4/ip_nonlocal_bind",
        IpAddr::V6(_) => "/proc/sys/net/ipv6/ip_nonlocal_bind",
    };
    // A missing file counts as off.
    fs::read_to_string(setting).is_ok_and(|value| value.trim() != "0")
}

/// Connecting a UDP socket only looks up the route and sends nothing. An address of the machine is
/// its own source address, except for a secondary address in the same subnet as another one.
fn is_own_source(address: IpAddr) -> bool {
    let any: IpAddr = match address {
        IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    // An error means that there is no way to the address, so it is not ours.
    UdpSocket::bind((any, 0))
        .and_then(|socket| {
            socket.connect((address, 9))?;
            socket.local_addr()
        })
        .is_ok_and(|source| source.ip() == address)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses() {
        for (listener, upstream, expected) in [
            ("127.0.0.1:80", "127.0.0.1:80", true),
            ("127.0.0.1:80", "127.0.0.1:81", false),
            ("127.0.0.1:80", "127.0.0.5:80", false),
            ("[::1]:80", "[::1]:80", true),
            ("[::1]:80", "127.0.0.1:80", false),
            ("[::ffff:127.0.0.1]:80", "127.0.0.1:80", true),
            ("0.0.0.0:80", "127.0.0.1:80", true),
            ("0.0.0.0:80", "127.0.0.5:80", true),
            ("0.0.0.0:80", "127.0.0.1:81", false),
            ("0.0.0.0:80", "[::1]:80", false),
            // Reserved for documentation, so no machine has it.
            ("0.0.0.0:80", "192.0.2.1:80", false),
            ("[::]:80", "[::1]:80", true),
            ("[::]:80", "127.0.0.1:80", true),
            ("[::]:80", "[2001:db8::1]:80", false),
        ] {
            let found = is_own(listener.parse().unwrap(), upstream.parse().unwrap());
            assert_eq!(found, expected, "{listener} {upstream}");
        }
    }
}
