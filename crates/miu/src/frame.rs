use std::collections::HashMap;

/// Frames travel inside outer TLS records as `kind(1) · len(u16 BE) · payload`.
pub const FRAME_HEAD: usize = 3;
/// Keeps one DATA frame, header included, inside a single TLS record.
pub const MAX_DATA: usize = 16000;
/// The largest batch of payload sent as one packet while a stream is in its DATA phase.
pub const MAX_BATCH: usize = 2 * MAX_DATA;
/// The upper bound of one raw segment.
pub const MAX_SEG: usize = 1 << 20;
/// In the raw phase a batch smaller than this still goes out as DATA: a RAW frame
/// needs a record of its own, which doubles the packet count for small writes.
pub const RAW_MIN: usize = 4096;
/// How far into a direction the inner TLS handshake is looked for.
pub const SNIFF_LIMIT: usize = 64 << 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    Pad = 0,
    /// Client to server, settings text.
    Settings = 1,
    /// Server to client, settings text.
    ServerSettings = 2,
    /// Server to client, a padding scheme.
    UpdatePadding = 3,
    /// Client to server, the destination as a SOCKS address.
    Open = 4,
    Data = 5,
    /// `u32` BE N: N bytes follow on TCP outside the outer TLS. Last frame of its record.
    Raw = 6,
    /// This direction is finished.
    End = 7,
    /// Client to server: the uplink ends here, stop the downlink and send END.
    Reset = 8,
}

impl Kind {
    pub fn from_byte(byte: u8) -> Option<Kind> {
        Some(match byte {
            0 => Kind::Pad,
            1 => Kind::Settings,
            2 => Kind::ServerSettings,
            3 => Kind::UpdatePadding,
            4 => Kind::Open,
            5 => Kind::Data,
            6 => Kind::Raw,
            7 => Kind::End,
            8 => Kind::Reset,
            _ => return None,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Frame<'a> {
    /// The raw kind byte; a peer may send one this side does not know.
    pub kind: u8,
    pub payload: &'a [u8],
}

/// Appends one frame. A payload longer than `u16::MAX` is the caller's bug.
pub fn append_frame(dst: &mut Vec<u8>, kind: Kind, payload: &[u8]) {
    debug_assert!(payload.len() <= usize::from(u16::MAX));
    let len = u16::try_from(payload.len()).unwrap_or(u16::MAX);
    dst.push(kind as u8);
    dst.extend_from_slice(&len.to_be_bytes());
    dst.extend_from_slice(payload.get(..usize::from(len)).unwrap_or(payload));
}

/// Appends `payload` as DATA frames of at most [`MAX_DATA`] bytes each.
pub fn append_data(dst: &mut Vec<u8>, payload: &[u8]) {
    for chunk in payload.chunks(MAX_DATA) {
        append_frame(dst, Kind::Data, chunk);
    }
}

/// Splits the first whole frame off `buf`, or `None` while it is incomplete.
pub fn split_frame(buf: &[u8]) -> Option<(Frame<'_>, &[u8])> {
    let (&[kind, hi, lo], rest) = buf.split_first_chunk::<FRAME_HEAD>()?;
    let len = usize::from(u16::from_be_bytes([hi, lo]));
    if rest.len() < len {
        return None;
    }
    let (payload, rest) = rest.split_at(len);
    Some((Frame { kind, payload }, rest))
}

/// Parses settings text: newline separated `key=value` pairs, each line trimmed.
pub fn parse_kv(text: &str) -> HashMap<String, String> {
    text.split('\n')
        .filter_map(|line| line.trim().split_once('='))
        .map(|(key, value)| (key.to_string(), value.to_string()))
        .collect()
}

pub fn kv_int(map: &HashMap<String, String>, key: &str) -> Option<i64> {
    let value = map.get(key)?.trim();
    let digits = value.strip_prefix(['+', '-']).unwrap_or(value);
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_round_trip() {
        let mut buf = Vec::new();
        append_frame(&mut buf, Kind::Open, b"dest");
        append_frame(&mut buf, Kind::End, b"");
        assert_eq!(buf, b"\x04\x00\x04dest\x07\x00\x00");
        let (open, rest) = split_frame(&buf).unwrap();
        assert_eq!((open.kind, open.payload), (Kind::Open as u8, &b"dest"[..]));
        let (end, rest) = split_frame(rest).unwrap();
        assert_eq!(Kind::from_byte(end.kind), Some(Kind::End));
        assert!(rest.is_empty());
    }

    #[test]
    fn an_incomplete_frame_waits() {
        assert!(split_frame(b"\x05\x00").is_none());
        assert!(split_frame(b"\x05\x00\x03ab").is_none());
        assert_eq!(Kind::from_byte(9), None);
    }

    #[test]
    fn data_is_cut_at_max_data() {
        let payload = vec![7u8; MAX_DATA * 2 + 5];
        let mut buf = Vec::new();
        append_data(&mut buf, &payload);
        let mut lens = Vec::new();
        let mut rest = &buf[..];
        while let Some((frame, tail)) = split_frame(rest) {
            assert_eq!(frame.kind, Kind::Data as u8);
            lens.push(frame.payload.len());
            rest = tail;
        }
        assert_eq!(lens, [MAX_DATA, MAX_DATA, 5]);
    }

    #[test]
    fn settings_keep_go_semantics() {
        let map = parse_kv("  v=2 \nbad\npadding-md5=abc\n a = b\nv=3");
        assert_eq!(map.get("v").map(String::as_str), Some("3"));
        assert_eq!(map.get("a ").map(String::as_str), Some(" b"));
        assert!(!map.contains_key("bad"));
        assert_eq!(kv_int(&map, "v"), Some(3));
        assert_eq!(kv_int(&map, "padding-md5"), None);
        assert_eq!(kv_int(&parse_kv("n= -4 "), "n"), Some(-4));
        assert_eq!(kv_int(&parse_kv("n=1_0"), "n"), None);
    }
}
