//! One lane without I/O: what a client writes, cut into the records the outer
//! TLS layer sends one write each, and what it reads, as frames.

use rand::Rng;

use crate::frame::{FRAME_HEAD, Kind, MAX_SEG, append_frame, kv_int, parse_kv};
use crate::padding::{Scheme, Size};
use crate::smallrec::{Side, pad_small};

/// A shaped record at or above this length means a broken scheme: the rest goes out unshaped.
const MAX_SHAPED_RECORD: usize = 8192;

/// The client's Settings text.
pub fn settings_text(can_raw: bool, base_md5: &str) -> Vec<u8> {
    let raw = if can_raw { "1" } else { "0" };
    format!("v=2\nraw={raw}\npadding-md5={base_md5}").into_bytes()
}

/// The writes a lane makes; each one is handed to the outer TLS layer whole.
pub struct LaneWriter {
    prefix: Vec<u8>,
    scheme: Scheme,
    sent: u32,
    side: Side,
}

impl LaneWriter {
    /// A client lane. Its authentication header and Settings wait in the prefix
    /// for the lane's first write: a lane that is never used sends nothing.
    pub fn client<R: Rng + ?Sized>(
        token: &[u8; 32],
        base: &Scheme,
        scheme: Scheme,
        can_raw: bool,
        rng: &mut R,
    ) -> LaneWriter {
        let pad = scheme.padding0(rng);
        let settings = settings_text(can_raw, base.md5());
        let mut prefix = Vec::with_capacity(34 + usize::from(pad) + FRAME_HEAD + settings.len());
        prefix.extend_from_slice(token);
        prefix.extend_from_slice(&pad.to_be_bytes());
        prefix.resize(prefix.len() + usize::from(pad), 0);
        append_frame(&mut prefix, Kind::Settings, &settings);
        LaneWriter {
            prefix,
            scheme,
            sent: 0,
            side: Side::Client,
        }
    }

    /// The authentication header has not been written yet.
    pub fn unauthed(&self) -> bool {
        !self.prefix.is_empty()
    }

    /// A scheme the server pushed; it shapes the packets still to come.
    pub fn set_scheme(&mut self, scheme: Scheme) {
        self.scheme = scheme;
    }

    /// The lane's next packet (a few encoded frames). Only the lane's first
    /// packets are shaped, whatever stream they belong to.
    pub fn packet<R: Rng + ?Sized>(&mut self, frames: &[u8], rng: &mut R) -> Vec<Vec<u8>> {
        self.sent = self.sent.saturating_add(1);
        let sizes = if self.sent < self.scheme.stop() {
            self.scheme.sizes(self.sent, rng)
        } else {
            Vec::new()
        };
        let mut out = Vec::new();
        let mut rest = frames;
        for size in sizes {
            let Size::Bytes(size) = size else {
                if rest.is_empty() {
                    break;
                }
                continue;
            };
            if size <= FRAME_HEAD || size >= MAX_SHAPED_RECORD {
                break;
            }
            if rest.len() > size {
                let (head, tail) = rest.split_at(size);
                out.push(self.write(head.to_vec()));
                rest = tail;
            } else if !rest.is_empty() {
                let mut record = rest.to_vec();
                let pad = size.saturating_sub(rest.len() + FRAME_HEAD);
                if pad > 0 {
                    append_frame(&mut record, Kind::Pad, &vec![0; pad]);
                }
                out.push(self.write(record));
                rest = &[];
            } else {
                let mut record = Vec::with_capacity(FRAME_HEAD + size);
                append_frame(&mut record, Kind::Pad, &vec![0; size]);
                out.push(self.write(record));
            }
        }
        if !rest.is_empty() {
            out.push(self.write(rest.to_vec()));
        }
        out
    }

    /// Frames outside the shaped packets (END, RESET, a short DATA), padded when small.
    pub fn unshaped<R: Rng + ?Sized>(&mut self, frames: Vec<u8>, rng: &mut R) -> Vec<u8> {
        let padded = pad_small(self.prefix.len(), frames, self.side, rng);
        self.write(padded)
    }

    /// Record announcing a raw segment of `raw_len` bytes that follows directly on TCP.
    pub fn raw_header<R: Rng + ?Sized>(&mut self, raw_len: u32, rng: &mut R) -> Vec<u8> {
        let mut frame = Vec::with_capacity(FRAME_HEAD + 4);
        append_frame(&mut frame, Kind::Raw, &raw_len.to_be_bytes());
        self.unshaped(frame, rng)
    }

    /// The pending prefix on its own, when nothing else came to carry it.
    pub fn flush_prefix<R: Rng + ?Sized>(&mut self, rng: &mut R) -> Option<Vec<u8>> {
        self.unauthed().then(|| self.unshaped(Vec::new(), rng))
    }

    fn write(&mut self, record: Vec<u8>) -> Vec<u8> {
        if self.prefix.is_empty() {
            return record;
        }
        let mut out = std::mem::take(&mut self.prefix);
        out.extend_from_slice(&record);
        out
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum DecodeError {
    #[error("miu: unexpected frame type {0}")]
    UnexpectedFrame(u8),
    #[error("miu: invalid RAW length {0}")]
    InvalidRawLen(usize),
}

/// What a client lane reads.
#[derive(Debug, PartialEq, Eq)]
pub enum Event<'a> {
    /// Some of the payload of a DATA frame, in order.
    Data(&'a [u8]),
    /// `n` raw bytes follow directly on the outer TCP socket outside TLS.
    Raw(usize),
    /// The server has finished this direction of the stream.
    End,
    /// The server's settings: whether it takes raw segments, and how long it keeps an idle lane.
    ServerSettings { raw: bool, idle: Option<i64> },
    /// A scheme for the lanes to come and this one's remaining packets.
    UpdatePadding(Scheme),
}

/// Frames out of the bytes the outer TLS layer delivers.
#[derive(Default)]
pub struct Decoder {
    buf: Vec<u8>,
    start: usize,
    data_left: usize,
}

impl Decoder {
    pub fn feed(&mut self, bytes: &[u8]) {
        if self.start > 0 {
            self.buf.drain(..self.start);
            self.start = 0;
        }
        self.buf.extend_from_slice(bytes);
    }

    /// The next event, or `None` until more bytes arrive. PAD frames are skipped.
    pub fn next_event(&mut self) -> Result<Option<Event<'_>>, DecodeError> {
        loop {
            let buffered = self.buf.get(self.start..).unwrap_or_default();
            if self.data_left > 0 {
                if buffered.is_empty() {
                    return Ok(None);
                }
                let n = buffered.len().min(self.data_left);
                let at = self.start;
                self.start += n;
                self.data_left -= n;
                return Ok(self.buf.get(at..at + n).map(Event::Data));
            }
            let Some(&[kind, hi, lo]) = buffered.first_chunk::<FRAME_HEAD>() else {
                return Ok(None);
            };
            let len = usize::from(u16::from_be_bytes([hi, lo]));
            if let Some(Kind::Data) = Kind::from_byte(kind) {
                self.start += FRAME_HEAD;
                self.data_left = len;
                continue;
            }
            let Some(body) = buffered.get(FRAME_HEAD..FRAME_HEAD + len) else {
                return Ok(None);
            };
            let event = match Kind::from_byte(kind) {
                Some(Kind::Pad) => None,
                Some(Kind::End) => Some(Event::End),
                Some(Kind::Raw) => {
                    let Some(&[b0, b1, b2, b3]) = body.first_chunk::<4>() else {
                        return Err(DecodeError::InvalidRawLen(len));
                    };
                    if len != 4 {
                        return Err(DecodeError::InvalidRawLen(len));
                    }
                    let n = usize::try_from(u32::from_be_bytes([b0, b1, b2, b3]))
                        .map_err(|_| DecodeError::InvalidRawLen(len))?;
                    if n == 0 || n > MAX_SEG {
                        return Err(DecodeError::InvalidRawLen(n));
                    }
                    Some(Event::Raw(n))
                }
                Some(Kind::ServerSettings) => {
                    let kv = parse_kv(&String::from_utf8_lossy(body));
                    let raw = kv.get("raw").is_some_and(|v| v == "1");
                    let idle = kv_int(&kv, "idle").filter(|&idle| idle > 0);
                    Some(Event::ServerSettings { raw, idle })
                }
                Some(Kind::UpdatePadding) => Scheme::parse(body).map(Event::UpdatePadding),
                _ => return Err(DecodeError::UnexpectedFrame(kind)),
            };
            self.start += FRAME_HEAD + len;
            if let Some(event) = event {
                return Ok(Some(event));
            }
        }
    }
}

#[cfg(test)]
#[path = "lane_tests.rs"]
mod tests;
