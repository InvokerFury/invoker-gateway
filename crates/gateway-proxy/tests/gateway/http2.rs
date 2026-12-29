//! HTTP/2 clients: a real one, and one that sends paths which the real one refuses to send.

use std::future::poll_fn;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::pin::Pin;

use http::{HeaderMap, Request};
use pingora::tls::tokio_ssl::SslStream;
use tokio::net::TcpStream;

use crate::client::{connector, tls};
use crate::gateway::PATIENCE;

pub const H2: &[u8] = b"\x02h2";

#[derive(Debug)]
pub struct Response {
    pub status: u16,
    pub headers: HeaderMap,
    /// An error if the stream was reset.
    pub body: Result<Vec<u8>, h2::Error>,
}

pub fn get(uri: &str) -> Request<()> {
    Request::get(uri).body(()).unwrap()
}

/// Sends one request on a new connection.
pub fn exchange(address: SocketAddr, request: Request<()>) -> Response {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let work = async { tokio::time::timeout(PATIENCE, send(address, request)).await };
    runtime.block_on(work).expect("no response").unwrap()
}

async fn send(address: SocketAddr, request: Request<()>) -> Result<Response, h2::Error> {
    let connector = connector(H2).build();
    let ssl = connector
        .configure()
        .unwrap()
        .into_ssl("api.example.com")
        .unwrap();
    let tcp = TcpStream::connect(address).await.unwrap();
    let mut stream = SslStream::new(ssl, tcp).unwrap();
    Pin::new(&mut stream).connect().await.unwrap();
    let (client, connection) = h2::client::handshake(stream).await?;
    tokio::spawn(connection);
    let mut client = client.ready().await?;
    let (response, _) = client.send_request(request, true)?;
    let (head, mut stream) = response.await?.into_parts();
    let mut body = Ok(Vec::new());
    while let Some(data) = poll_fn(|context| stream.poll_data(context)).await {
        match (data, &mut body) {
            (Ok(data), Ok(body)) => body.extend(data),
            (Err(error), _) => {
                body = Err(error);
                break;
            }
            _ => break,
        }
    }
    Ok(Response {
        status: head.status.as_u16(),
        headers: head.headers,
        body,
    })
}

#[derive(Debug, PartialEq)]
pub enum RawAnswer {
    /// The first byte of the header block. 0x8c stands for `:status` 400, 0x88 for 200.
    Headers(u8),
    Reset,
}

/// Sends a `GET` with exactly this path, in frames written here.
pub fn raw_get(address: SocketAddr, path: &[u8]) -> RawAnswer {
    const HEADERS: u8 = 1;
    const RST_STREAM: u8 = 3;
    const SETTINGS: u8 = 4;
    const END_STREAM_AND_HEADERS: u8 = 0x5;

    let mut block = Vec::new();
    for (name, value) in [
        (":method", &b"GET"[..]),
        (":scheme", b"https"),
        (":authority", b"api.example.com"),
        (":path", path),
    ] {
        block.push(0); // literal, new name, not indexed
        push_text(&mut block, name.as_bytes());
        push_text(&mut block, value);
    }
    let mut stream = tls(address, H2);
    let mut bytes = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    push_frame(&mut bytes, SETTINGS, 0, 0, &[]);
    push_frame(&mut bytes, HEADERS, END_STREAM_AND_HEADERS, 1, &block);
    stream.write_all(&bytes).unwrap();
    loop {
        let mut head = [0; 9];
        stream.read_exact(&mut head).unwrap();
        let length = u32::from_be_bytes([0, head[0], head[1], head[2]]);
        let mut payload = vec![0; length as usize];
        stream.read_exact(&mut payload).unwrap();
        match (head[3], head[8]) {
            (HEADERS, 1) => return RawAnswer::Headers(payload[0]),
            (RST_STREAM, 1) => return RawAnswer::Reset,
            _ => {}
        }
    }
}

fn push_frame(bytes: &mut Vec<u8>, kind: u8, flags: u8, stream: u8, payload: &[u8]) {
    let length = u32::try_from(payload.len()).unwrap().to_be_bytes();
    bytes.extend(&length[1..]);
    bytes.extend([kind, flags, 0, 0, 0, stream]);
    bytes.extend(payload);
}

/// Length in the format of HPACK, then the text without Huffman coding.
fn push_text(block: &mut Vec<u8>, text: &[u8]) {
    let mut length = text.len();
    if length < 127 {
        block.push(length as u8);
    } else {
        block.push(127);
        length -= 127;
        while length >= 128 {
            block.push((length % 128) as u8 | 128);
            length /= 128;
        }
        block.push(length as u8);
    }
    block.extend(text);
}
