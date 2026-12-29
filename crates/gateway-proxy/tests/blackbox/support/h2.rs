//! A small HTTP/2 client that writes frames itself, so it can also send wrong ones.
use std::collections::HashMap;
use std::net::SocketAddr;

use super::wire::{End, Fill, PATIENCE, Wire};

pub const DATA: u8 = 0;
pub const HEADERS: u8 = 1;
pub const RESET: u8 = 3;
const SETTINGS: u8 = 4;
const PING: u8 = 6;
const GOAWAY: u8 = 7;
const WINDOW_UPDATE: u8 = 8;

#[derive(Debug, Default, Clone)]
pub struct Answer {
    /// One block for each header frame, trailers included.
    pub blocks: Vec<Vec<u8>>,
    pub data: Vec<u8>,
    pub ended: bool,
    pub reset: Option<u32>,
}

impl Answer {
    pub fn end(&self) -> End {
        if self.ended && self.reset.is_none() {
            End::Complete
        } else {
            End::Cut
        }
    }

    /// Status of the first header block, if it has one.
    pub fn status(&self) -> Option<u16> {
        self.blocks.first().map(|block| status(block))
    }
}

pub struct Client {
    pub wire: Wire,
    pub answers: HashMap<u32, Answer>,
    pub goaway: bool,
    pub closed: bool,
    next: u32,
    window: i64,
    stream_window: i64,
    windows: HashMap<u32, i64>,
}

pub fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let mut frame = u32::try_from(payload.len()).unwrap().to_be_bytes()[1..].to_vec();
    frame.extend([kind, flags]);
    frame.extend(stream.to_be_bytes());
    frame.extend(payload);
    frame
}

/// Literal fields without indexing and without Huffman coding.
pub fn block(fields: &[(&str, &str)]) -> Vec<u8> {
    let mut block = Vec::new();
    for (name, value) in fields {
        block.push(0);
        for part in [name, value] {
            integer(&mut block, part.len());
            block.extend(part.as_bytes());
        }
    }
    block
}

fn integer(block: &mut Vec<u8>, value: usize) {
    if value < 127 {
        block.push(u8::try_from(value).unwrap());
        return;
    }
    block.push(127);
    let mut rest = value - 127;
    while rest >= 128 {
        block.push(u8::try_from(rest % 128).unwrap() | 128);
        rest /= 128;
    }
    block.push(u8::try_from(rest).unwrap());
}

/// Reads `:status` from the start of a block that uses no dynamic entry for it.
fn status(block: &[u8]) -> u16 {
    const INDEXED: [u16; 7] = [200, 204, 206, 304, 400, 404, 500];
    let first = block[0];
    if (0x88..=0x8e).contains(&first) {
        return INDEXED[usize::from(first - 0x88)];
    }
    // Literal with the name `:status` from the static table, index 8 to 14.
    let index = if first & 0x40 != 0 {
        first & 0x3f
    } else {
        first & 0x0f
    };
    assert!((8..=14).contains(&index), "status not first: {block:02x?}");
    let length = usize::from(block[1] & 0x7f);
    let value = &block[2..2 + length];
    if block[1] & 0x80 == 0 {
        return String::from_utf8_lossy(value).parse().unwrap();
    }
    // Huffman codes of digits: 0 to 2 have five bits, the others six.
    let bits = value
        .iter()
        .fold(0_u32, |all, byte| all << 8 | u32::from(*byte));
    let mut left = value.len() * 8;
    let mut number = 0;
    for _ in 0..3 {
        let five = bits >> (left - 5) & 31;
        if five < 3 {
            number = number * 10 + five;
            left -= 5;
        } else {
            number = number * 10 + (bits >> (left - 6) & 63) - 0x19 + 3;
            left -= 6;
        }
    }
    u16::try_from(number).unwrap()
}

pub fn request<'a>(method: &'a str, path: &'a str) -> Vec<(&'a str, &'a str)> {
    vec![
        (":method", method),
        (":scheme", "https"),
        (":authority", "api.test"),
        (":path", path),
    ]
}

impl Client {
    pub fn connect(addr: SocketAddr) -> Self {
        let mut wire = Wire::tls(addr, b"\x02h2");
        assert_eq!(wire.alpn.as_deref(), Some(&b"h2"[..]));
        wire.send(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
        // No push, and a stream window that never fills.
        wire.send(frame(
            SETTINGS,
            0,
            0,
            &[0, 2, 0, 0, 0, 0, 0, 4, 0x7f, 0xff, 0xff, 0xff],
        ));
        wire.send(frame(WINDOW_UPDATE, 0, 0, &0x7000_0000_u32.to_be_bytes()));
        Self {
            wire,
            answers: HashMap::new(),
            goaway: false,
            closed: false,
            next: 1,
            window: 65535,
            stream_window: 65535,
            windows: HashMap::new(),
        }
    }

    pub fn open(&mut self, fields: &[(&str, &str)], end: bool) -> u32 {
        let stream = self.next;
        self.next += 2;
        self.wire
            .send(frame(HEADERS, 4 | u8::from(end), stream, &block(fields)));
        stream
    }

    #[track_caller]
    pub fn ask(&mut self, fields: &[(&str, &str)]) -> Answer {
        let stream = self.open(fields, true);
        self.finish(stream)
    }

    /// Sends a body within the flow control windows.
    #[track_caller]
    pub fn data(&mut self, stream: u32, mut body: &[u8], end: bool) {
        loop {
            let used = self.windows.get(&stream).copied().unwrap_or(0);
            let room = self.window.min(self.stream_window + used).clamp(0, 16384);
            let take = body.len().min(usize::try_from(room).unwrap());
            if take == 0 && !body.is_empty() {
                assert!(self.step(), "closed during the upload");
                continue;
            }
            let now = &body[..take];
            body = &body[take..];
            let last = end && body.is_empty();
            self.wire.send(frame(DATA, u8::from(last), stream, now));
            self.window -= i64::try_from(take).unwrap();
            *self.windows.entry(stream).or_default() -= i64::try_from(take).unwrap();
            if body.is_empty() {
                return;
            }
        }
    }

    pub fn reset(&mut self, stream: u32) {
        self.wire
            .send(frame(RESET, 0, stream, &8_u32.to_be_bytes()));
    }

    /// Reads until the stream ends, is reset, or the connection closes.
    #[track_caller]
    pub fn finish(&mut self, stream: u32) -> Answer {
        loop {
            let answer = self.answers.entry(stream).or_default();
            if answer.ended || answer.reset.is_some() || self.closed {
                return answer.clone();
            }
            self.step();
        }
    }

    /// Handles one frame. False if the connection closed.
    #[track_caller]
    pub fn step(&mut self) -> bool {
        while !self.whole_frame() {
            match self.wire.fill_for(PATIENCE) {
                Fill::Data => {}
                Fill::Closed => {
                    self.closed = true;
                    return false;
                }
                Fill::Quiet => panic!("no frame: {:?}", self.answers),
            }
        }
        let length = self.frame_length();
        let bytes: Vec<u8> = self.wire.buf.drain(..9 + length).collect();
        let (kind, flags) = (bytes[3], bytes[4]);
        let stream = u32::from_be_bytes(bytes[5..9].try_into().unwrap()) & 0x7fff_ffff;
        let payload = &bytes[9..];
        let answer = self.answers.entry(stream).or_default();
        match kind {
            DATA => {
                answer.data.extend(payload);
                answer.ended |= flags & 1 != 0;
            }
            HEADERS => {
                assert_eq!(flags & 0x2c, 4, "padding, priority or continuation");
                answer.blocks.push(payload.to_vec());
                answer.ended |= flags & 1 != 0;
            }
            RESET => answer.reset = Some(u32::from_be_bytes(payload.try_into().unwrap())),
            SETTINGS if flags & 1 == 0 => {
                for setting in payload.chunks(6) {
                    if setting[..2] == [0, 4] {
                        let value = u32::from_be_bytes(setting[2..].try_into().unwrap());
                        self.stream_window = i64::from(value);
                    }
                }
                self.wire.send(frame(SETTINGS, 1, 0, &[]));
            }
            PING if flags & 1 == 0 => {
                let pong = frame(PING, 1, 0, payload);
                self.wire.send(pong);
            }
            GOAWAY => self.goaway = true,
            WINDOW_UPDATE => {
                let more = i64::from(u32::from_be_bytes(payload.try_into().unwrap()));
                if stream == 0 {
                    self.window += more;
                } else {
                    *self.windows.entry(stream).or_default() += more;
                }
            }
            _ => {}
        }
        true
    }

    fn frame_length(&self) -> usize {
        let b = &self.wire.buf;
        usize::from(b[0]) << 16 | usize::from(b[1]) << 8 | usize::from(b[2])
    }

    fn whole_frame(&self) -> bool {
        self.wire.buf.len() >= 9 && self.wire.buf.len() >= 9 + self.frame_length()
    }
}
