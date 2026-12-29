use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use gateway_core::{CanonicalHost, CanonicalPath, PathPattern};

use crate::headers::{HeaderAction, HeaderRules};
use crate::router::{Lookup, Router};

/// A checked configuration. Requests only read it.
#[derive(Debug, PartialEq)]
pub struct Snapshot {
    pub(crate) listener: Listener,
    pub(crate) limits: Limits,
    pub(crate) timeouts: Timeouts,
    pub(crate) headers: HeaderRules,
    pub(crate) router: Router,
}

impl Snapshot {
    pub fn listener(&self) -> &Listener {
        &self.listener
    }

    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    pub fn timeouts(&self) -> &Timeouts {
        &self.timeouts
    }

    /// What to do with a request header sent by the client.
    pub fn header_action(&self, name: &str) -> HeaderAction {
        self.headers.action(name)
    }

    /// Whether the file adds a name to any of the header lists.
    pub fn has_configured_headers(&self) -> bool {
        self.headers != HeaderRules::default()
    }

    /// All routes, once for each of their hosts. The order does not depend on the file.
    pub fn routes(&self) -> impl Iterator<Item = &Arc<Route>> {
        self.router.routes()
    }

    /// Finds the route of a request. Everything but [`Lookup::Route`] denies it.
    pub fn route(
        &self,
        host: &CanonicalHost<'_>,
        method: &str,
        path: &CanonicalPath<'_>,
    ) -> Lookup<'_> {
        self.router.lookup(host, method, path)
    }
}

/// How a connection is protected. Plaintext is always an explicit choice in the file.
#[derive(Debug, PartialEq)]
pub enum Transport<T> {
    Tls(T),
    Plaintext,
}

#[derive(Debug, PartialEq)]
#[non_exhaustive]
pub struct Listener {
    pub address: SocketAddr,
    pub transport: Transport<ListenerTls>,
}

#[derive(Debug, PartialEq)]
#[non_exhaustive]
pub struct ListenerTls {
    pub certificate: PathBuf,
    pub private_key: SecretRef,
}

/// Where a secret is, not the secret itself. `Debug` prints only the kind.
#[derive(PartialEq)]
#[non_exhaustive]
pub enum SecretRef {
    File(PathBuf),
}

impl fmt::Debug for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::File(_) => f.write_str("File(..)"),
        }
    }
}

#[derive(Debug, PartialEq)]
#[non_exhaustive]
pub struct Limits {
    /// Request line and headers together.
    pub max_header_bytes: usize,
    pub max_header_count: usize,
    pub max_body_bytes: u64,
}

/// The values of a file without a `limits` table.
impl Default for Limits {
    fn default() -> Self {
        Self {
            max_header_bytes: 32_768,
            max_header_count: 100,
            max_body_bytes: 10_485_760,
        }
    }
}

#[derive(Debug, PartialEq)]
#[non_exhaustive]
pub struct Timeouts {
    pub client_read: Duration,
    pub client_write: Duration,
    pub client_keepalive: Duration,
    /// Includes the TLS handshake.
    pub upstream_connect: Duration,
    pub upstream_read: Duration,
    pub upstream_write: Duration,
    pub upstream_idle: Duration,
    /// From the complete request head to the last byte of the response, or to a 101.
    pub request_total: Duration,
    pub upgrade_idle: Duration,
    pub shutdown: Duration,
}

/// The values of a file without a `timeouts` table.
impl Default for Timeouts {
    fn default() -> Self {
        Self {
            client_read: Duration::from_secs(30),
            client_write: Duration::from_secs(30),
            client_keepalive: Duration::from_secs(60),
            upstream_connect: Duration::from_secs(5),
            upstream_read: Duration::from_secs(60),
            upstream_write: Duration::from_secs(60),
            upstream_idle: Duration::from_secs(60),
            request_total: Duration::from_secs(300),
            upgrade_idle: Duration::from_secs(3600),
            shutdown: Duration::from_secs(30),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Http1,
    /// Always with TLS.
    Http2,
}

#[derive(Debug, PartialEq)]
#[non_exhaustive]
pub struct Upstream {
    pub name: String,
    pub address: SocketAddr,
    pub protocol: Protocol,
    pub transport: Transport<UpstreamTls>,
}

#[derive(Debug, PartialEq)]
#[non_exhaustive]
pub struct UpstreamTls {
    /// Never empty: Pingora does not verify the certificate without a name.
    pub server_name: String,
    /// When set, only these CAs are trusted. Otherwise the CAs of the system are.
    pub ca_file: Option<PathBuf>,
}

#[derive(Debug, PartialEq)]
#[non_exhaustive]
pub struct Route {
    pub name: String,
    pub pattern: PathPattern,
    pub methods: Vec<String>,
    pub upstream: Arc<Upstream>,
    /// Whether protocol upgrades such as WebSocket are allowed.
    pub upgrade: bool,
}
