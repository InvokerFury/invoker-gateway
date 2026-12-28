//! Throwaway protocol spike. Not production code.
use async_trait::async_trait;
use pingora::apps::HttpServerOptions;
use pingora::listeners::tls::TlsSettings;
use pingora::prelude::*;
use pingora::protocols::ALPN;
use pingora::proxy::{http_proxy_service, ProxyHttp, Session};
use pingora::server::{configuration::ServerConf, Server};

struct Spike;

#[async_trait]
impl ProxyHttp for Spike {
    type CTX = ();
    fn new_ctx(&self) {}
    async fn early_request_filter(&self, s: &mut Session, _: &mut ()) -> Result<()> {
        eprintln!("EARLY {:?} {:?}", s.req_header().uri, s.req_header().headers);
        Ok(())
    }
    async fn upstream_peer(&self, s: &mut Session, _: &mut ()) -> Result<Box<HttpPeer>> {
        let p = s.req_header().uri.path();
        let mut peer = if p.starts_with("/grpc") {
            let mut x = HttpPeer::new("127.0.0.1:9102", false, String::new());
            x.options.alpn = ALPN::H2;
            x
        } else if p.starts_with("/tls") {
            HttpPeer::new("127.0.0.1:9103", true, "localhost".into())
        } else {
            HttpPeer::new("127.0.0.1:9101", false, String::new())
        };
        peer.options.connection_timeout = Some(std::time::Duration::from_secs(2));
        Ok(Box::new(peer))
    }
}

fn main() {
    env_logger::init();
    let conf = ServerConf { grace_period_seconds: Some(1), graceful_shutdown_timeout_seconds: Some(2), ..Default::default() };
    let mut server = Server::new_with_opt_and_conf(None, conf);
    server.bootstrap();
    let mut svc = http_proxy_service(&server.configuration, Spike);
    let mut o = HttpServerOptions::default();
    o.h2c = true;
    svc.app_logic_mut().unwrap().server_options = Some(o);
    svc.add_tcp("127.0.0.1:8080");
    let mut tls = TlsSettings::intermediate("cert.pem", "key.pem").unwrap();
    tls.enable_h2();
    svc.add_tls_with_settings("127.0.0.1:8443", None, tls);
    server.add_service(svc);
    server.run_forever();
}
