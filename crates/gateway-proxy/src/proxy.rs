//! What happens to one request, see "One request" in `docs/architecture/proxy.md`.

use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use gateway_config::{Lookup, Route, Snapshot};
use gateway_core::{CanonicalHost, CanonicalPath, split_target};
use pingora::http::{RequestHeader, ResponseHeader};
use pingora::modules::http::HttpModules;
use pingora::prelude::HttpPeer;
use pingora::proxy::{FailToProxy, ProxyHttp, Session};
use pingora::upstreams::peer::H1UpgradePolicy;
use pingora::{Error, ErrorSource, ErrorType, Result};

const BAD_REQUEST: u16 = 400;
const NOT_FOUND: u16 = 404;
const METHOD_NOT_ALLOWED: u16 = 405;
const INTERNAL_ERROR: u16 = 500;
const BAD_GATEWAY: u16 = 502;
const SWITCHING_PROTOCOLS: u16 = 101;

pub(crate) struct Gateway {
    snapshot: Snapshot,
}

impl Gateway {
    pub(crate) fn new(snapshot: Snapshot) -> Self {
        Self { snapshot }
    }

    fn select(&self, head: &RequestHeader) -> Result<Selected, Denial> {
        // Pingora answers 400 when the two differ and when there are several `Host` headers.
        let host = match head.uri.authority() {
            Some(authority) => authority.as_str().as_bytes(),
            None => head.headers.get("host").ok_or(Denial::Invalid)?.as_bytes(),
        };
        let host = CanonicalHost::parse(host).map_err(|_| Denial::Invalid)?;
        let (path, query) = split_target(head.raw_path());
        let path = CanonicalPath::parse(path).map_err(|_| Denial::Invalid)?;
        match self.snapshot.route(&host, head.method.as_str(), &path) {
            Lookup::Route(route) => Ok(Selected {
                route: Arc::clone(route),
                target: target(&path, query),
            }),
            Lookup::MethodNotAllowed(route) => Err(Denial::Method(Arc::clone(route))),
            Lookup::NoRoute(_) => Err(Denial::NoRoute),
        }
    }
}

/// The result of the routing, kept while the request is forwarded.
pub(crate) struct Selected {
    route: Arc<Route>,
    /// Canonical path and unchanged query.
    target: Vec<u8>,
}

/// Why a request is not forwarded.
enum Denial {
    Invalid,
    NoRoute,
    Method(Arc<Route>),
}

fn target(path: &CanonicalPath<'_>, query: Option<&[u8]>) -> Vec<u8> {
    let path = path.as_str().as_bytes();
    let query_len = query.map_or(0, |query| query.len() + 1);
    let mut target = Vec::with_capacity(path.len() + query_len);
    target.extend_from_slice(path);
    if let Some(query) = query {
        target.push(b'?');
        target.extend_from_slice(query);
    }
    target
}

#[async_trait]
impl ProxyHttp for Gateway {
    /// `None` until the request has a route.
    type CTX = Option<Selected>;

    fn new_ctx(&self) -> Self::CTX {
        None
    }

    /// The default adds a module for compression.
    fn init_downstream_modules(&self, _modules: &mut HttpModules) {}

    async fn early_request_filter(
        &self,
        session: &mut Session,
        _ctx: &mut Self::CTX,
    ) -> Result<()> {
        // A proxy in front of us could disagree on where a chunked body ends (ADR-0005).
        if session
            .req_header()
            .headers
            .contains_key("transfer-encoding")
        {
            session.set_keepalive(None);
        }
        Ok(())
    }

    /// Returns `true` if the request was answered here.
    async fn request_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<bool> {
        let (status, allow) = match self.select(session.req_header()) {
            Ok(selected) => {
                *ctx = Some(selected);
                return Ok(false);
            }
            Err(Denial::Invalid) => (BAD_REQUEST, None),
            Err(Denial::NoRoute) => (NOT_FOUND, None),
            Err(Denial::Method(route)) => (METHOD_NOT_ALLOWED, Some(route.methods.join(", "))),
        };
        answer(session, status, allow).await?;
        Ok(true)
    }

    async fn upstream_peer(
        &self,
        _session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> Result<Box<HttpPeer>> {
        let selected = ctx.as_ref().ok_or_else(no_route)?;
        let mut peer = HttpPeer::new(selected.route.upstream.address, false, String::new());
        peer.options.http_upstream_request_policy.h1_upgrade = H1UpgradePolicy::Deny;
        Ok(Box::new(peer))
    }

    /// Writes the target only to the copy for the upstream. On the request of the client it would
    /// drop the HTTP/2 authority.
    async fn upstream_request_filter(
        &self,
        _session: &mut Session,
        upstream_request: &mut RequestHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        upstream_request.set_raw_path(&ctx.as_ref().ok_or_else(no_route)?.target)
    }

    async fn upstream_response_filter(
        &self,
        _session: &mut Session,
        upstream_response: &mut ResponseHeader,
        _ctx: &mut Self::CTX,
    ) -> Result<()> {
        // `H1UpgradePolicy::Deny` stops this only if the client asked for an upgrade.
        if upstream_response.status.as_u16() == SWITCHING_PROTOCOLS {
            let mut error = Error::new(ErrorType::InvalidHTTPHeader);
            error.as_up();
            return Err(error);
        }
        Ok(())
    }

    async fn fail_to_proxy(
        &self,
        session: &mut Session,
        error: &Error,
        _ctx: &mut Self::CTX,
    ) -> FailToProxy {
        use ErrorType::{ConnectionClosed, ReadError, WriteError};
        let status = match (error.esource(), error.etype()) {
            (ErrorSource::Upstream, _) => BAD_GATEWAY,
            // The connection is dead.
            (ErrorSource::Downstream, ReadError | WriteError | ConnectionClosed) => 0,
            (ErrorSource::Downstream, _) => BAD_REQUEST,
            (ErrorSource::Internal | ErrorSource::Unset, _) => INTERNAL_ERROR,
        };
        if status > 0 {
            // Fails only if the client is gone.
            let _ = answer(session, status, None).await;
        }
        FailToProxy {
            error_code: status,
            can_reuse_downstream: false,
        }
    }
}

fn no_route() -> Box<Error> {
    Error::explain(ErrorType::InternalError, "request has no route")
}

/// Sends an answer without a body. Closes an HTTP/1.1 connection, because the rest of the request
/// may be unread. Does nothing if a response was already started.
async fn answer(session: &mut Session, status: u16, allow: Option<String>) -> Result<()> {
    let mut head = ResponseHeader::build(status, Some(3))?;
    head.insert_header("Content-Length", "0")?;
    head.insert_header("Cache-Control", "no-store")?;
    if let Some(allow) = allow {
        head.insert_header("Allow", allow)?;
    }
    session
        .as_downstream_mut()
        .write_error_response(head, Bytes::new())
        .await
}
