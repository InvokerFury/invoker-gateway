//! The TLS listener.

use openssl::ssl::{HandshakeError, SslVersion};

use crate::client::{Client, connector, get, tcp, tls};
use crate::gateway::Gateway;
use crate::upstream::Upstream;

#[test]
fn http2_and_http1_are_offered() {
    let upstream = Upstream::start();
    let gateway = Gateway::tls(upstream.address);
    let cases: [(&[u8], Option<&[u8]>); 4] = [
        (b"\x02h2", Some(b"h2")),
        (b"\x08http/1.1", Some(b"http/1.1")),
        (b"\x08http/1.1\x02h2", Some(b"h2")),
        (b"", None),
    ];
    for (offered, selected) in cases {
        let stream = tls(gateway.address, offered);
        assert_eq!(stream.ssl().selected_alpn_protocol(), selected);
        if selected != Some(b"h2") {
            let mut client = Client::new(stream);
            client.send(&get(b"/a"));
            assert_eq!(client.response().status, 200);
        }
    }
}

#[test]
fn versions_before_1_2_are_refused() {
    let upstream = Upstream::start();
    let gateway = Gateway::tls(upstream.address);
    for (version, accepted) in [
        (SslVersion::TLS1, false),
        (SslVersion::TLS1_1, false),
        (SslVersion::TLS1_2, true),
        (SslVersion::TLS1_3, true),
    ] {
        let mut connector = connector(b"");
        // Old versions need the lowest security level. Without it the client itself gives up.
        connector.set_cipher_list("ALL:@SECLEVEL=0").unwrap();
        connector.set_min_proto_version(Some(version)).unwrap();
        connector.set_max_proto_version(Some(version)).unwrap();
        match connector
            .build()
            .connect("api.example.com", tcp(gateway.address))
        {
            Ok(stream) => {
                assert!(accepted, "{version:?}");
                assert_eq!(stream.ssl().version2(), Some(version));
            }
            Err(HandshakeError::Failure(stream)) => {
                let error = stream.error().to_string();
                assert!(!accepted, "{version:?}: {error}");
                // The gateway refused, not the client.
                assert!(
                    error.contains("alert protocol version"),
                    "{version:?}: {error}"
                );
            }
            Err(error) => panic!("{version:?}: {error}"),
        }
    }
}

/// The client knows only the root, so its own check also needs the intermediate certificate.
#[test]
fn the_whole_chain_is_sent() {
    let upstream = Upstream::start();
    let gateway = Gateway::tls(upstream.address);
    let stream = tls(gateway.address, b"");
    let chain = stream.ssl().peer_cert_chain().unwrap();
    let names: Vec<_> = chain
        .iter()
        .map(|certificate| {
            let mut entries = certificate.subject_name().entries();
            entries.next().unwrap().data().to_string().unwrap()
        })
        .collect();
    assert_eq!(names, ["api.example.com", "intermediate"]);
}
