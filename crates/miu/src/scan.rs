//! Inner TLS 1.3 record-boundary scanner for Miu v2 raw segments (`Kind::Raw`).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::frame::SNIFF_LIMIT;

/// Shared between the uplink and downlink scanners of one Miu stream.
#[derive(Clone, Default)]
pub struct StreamTlsState {
    tls13: Arc<AtomicBool>,
}

impl StreamTlsState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_tls13(&self) -> bool {
        self.tls13.load(Ordering::Acquire)
    }

    fn mark_tls13(&self) {
        self.tls13.store(true, Ordering::Release);
    }
}

/// Follows inner TLS record boundaries along one direction of a stream.
pub struct RecScan {
    state: StreamTlsState,
    hdr: [u8; 5],
    hdr_len: usize,
    need: usize,
    sh: Vec<u8>,
    in_sh: bool,
    seen: usize,
    dead: bool,
    ready: bool,
    follow: bool,
    lost: bool,
}

impl RecScan {
    pub fn new(state: StreamTlsState, follow: bool) -> Self {
        RecScan {
            state,
            hdr: [0; 5],
            hdr_len: 0,
            need: 0,
            sh: Vec::new(),
            in_sh: false,
            seen: 0,
            dead: false,
            ready: false,
            follow,
            lost: false,
        }
    }

    pub fn dead(state: StreamTlsState) -> Self {
        let mut s = Self::new(state, false);
        s.dead = true;
        s
    }

    pub fn is_ready(&self) -> bool {
        self.ready
    }

    pub fn is_lost(&self) -> bool {
        self.lost
    }

    pub fn is_dead(&self) -> bool {
        self.dead
    }

    pub fn at_boundary(&self) -> bool {
        self.need == 0 && self.hdr_len == 0
    }

    /// Consumes the next bytes of the direction and reports whether raw segments may start.
    pub fn feed(&mut self, bytes: &[u8]) -> bool {
        if self.ready && !self.follow {
            return true;
        }
        if self.dead {
            return false;
        }
        if !self.ready {
            self.seen = self.seen.saturating_add(bytes.len());
            if self.seen > SNIFF_LIMIT {
                self.dead = true;
                return false;
            }
        }
        self.walk(bytes);
        self.ready
    }

    /// Advances over `bytes` and returns offsets just past the first and last inner TLS
    /// record that ended within `bytes`.
    pub fn walk(&mut self, bytes: &[u8]) -> (Option<usize>, Option<usize>) {
        let mut first = None;
        let mut last = None;
        let mut off = 0;
        while off < bytes.len() && !self.dead && !self.lost {
            if self.need > 0 {
                let k = self.need.min(bytes.len() - off);
                if self.in_sh
                    && let Some(slice) = bytes.get(off..off + k)
                {
                    self.sh.extend_from_slice(slice);
                }
                self.need -= k;
                off += k;
                if self.need == 0 {
                    if self.in_sh {
                        self.in_sh = false;
                        if is_tls13_server_hello(&self.sh) {
                            self.state.mark_tls13();
                        }
                        self.sh.clear();
                    }
                    if first.is_none() {
                        first = Some(off);
                    }
                    last = Some(off);
                }
                continue;
            }
            let k = (5 - self.hdr_len).min(bytes.len() - off);
            if let (Some(dst), Some(src)) = (
                self.hdr.get_mut(self.hdr_len..self.hdr_len + k),
                bytes.get(off..off + k),
            ) {
                dst.copy_from_slice(src);
            }
            self.hdr_len += k;
            off += k;
            if self.hdr_len < 5 {
                break;
            }
            let [typ, ver_maj, _, len_hi, len_lo] = self.hdr;
            if ver_maj != 3 || !(0x14..=0x17).contains(&typ) {
                if self.ready {
                    self.lost = true;
                } else {
                    self.dead = true;
                }
                break;
            }
            if typ == 0x17 && self.state.is_tls13() {
                self.ready = true;
            }
            self.need = usize::from(u16::from_be_bytes([len_hi, len_lo]));
            self.in_sh = typ == 0x16 && !self.ready && !self.state.is_tls13();
            self.hdr_len = 0;
            if self.need == 0 {
                if first.is_none() {
                    first = Some(off);
                }
                last = Some(off);
            }
        }
        (first, last)
    }
}

/// Reports whether `b` is a TLS `ServerHello` handshake message whose
/// `supported_versions` extension selects TLS 1.3 (`0x0304`).
pub fn is_tls13_server_hello(b: &[u8]) -> bool {
    if b.len() < 39 || b.first() != Some(&2) {
        return false;
    }
    let Some(p) = b.get(38..) else {
        return false;
    };
    let Some(&sid_u8) = p.first() else {
        return false;
    };
    let sid = usize::from(sid_u8);
    let Some(p) = p.get(1 + sid + 3..) else {
        return false;
    };
    let Some(&[hi, lo]) = p.first_chunk::<2>() else {
        return false;
    };
    let ext_len = usize::from(u16::from_be_bytes([hi, lo]));
    let rest = p.get(2..).unwrap_or_default();
    let mut exts = rest.get(..ext_len).unwrap_or(rest);
    while let Some(&[t0, t1, l0, l1]) = exts.first_chunk::<4>() {
        let typ = u16::from_be_bytes([t0, t1]);
        let len = usize::from(u16::from_be_bytes([l0, l1]));
        let Some(body) = exts.get(4..4 + len) else {
            return false;
        };
        if typ == 0x002b && body == [3, 4] {
            return true;
        }
        exts = exts.get(4 + len..).unwrap_or_default();
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tls_record(typ: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![typ, 3, 3];
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    fn server_hello(version: [u8; 2]) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend_from_slice(&[0u8; 32]);
        body.push(0);
        body.extend_from_slice(&[0x13, 0x01, 0x00]);
        let ext = [0x00, 0x2b, 0x00, 0x02, version[0], version[1]];
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);
        let mut msg = vec![2, 0, (body.len() >> 8) as u8, body.len() as u8];
        msg.extend_from_slice(&body);
        msg
    }

    #[test]
    fn tls13_server_hello_arms_application_data_raw_switch() {
        let state = StreamTlsState::new();
        let mut down = RecScan::new(state.clone(), false);
        let mut up = RecScan::new(state, true);

        let sh_rec = tls_record(0x16, &server_hello([3, 4]));
        assert!(!down.feed(sh_rec.get(..10).unwrap_or_default()));
        assert!(!down.feed(sh_rec.get(10..).unwrap_or_default()));
        assert!(down.state.is_tls13());

        let app1 = tls_record(0x17, &[1; 64]);
        let app2 = tls_record(0x17, &[2; 128]);
        let mut combined = app1.clone();
        combined.extend_from_slice(&app2);
        assert!(up.feed(&app1));
        assert!(up.is_ready());
        assert!(up.at_boundary());

        let split = app1.len() + 20;
        let (first, last) = up.walk(combined.get(..split).unwrap_or_default());
        assert_eq!(first, Some(app1.len()));
        assert_eq!(last, Some(app1.len()));
        assert!(!up.at_boundary());

        let (first2, last2) = up.walk(combined.get(split..).unwrap_or_default());
        assert_eq!(first2, Some(app2.len() - 20));
        assert_eq!(last2, Some(app2.len() - 20));
        assert!(up.at_boundary());
    }

    #[test]
    fn tls12_and_non_tls_never_enter_raw_mode() {
        let state = StreamTlsState::new();
        let mut down = RecScan::new(state.clone(), false);
        let mut up = RecScan::new(state, true);
        assert!(!down.feed(&tls_record(0x16, &server_hello([3, 3]))));
        assert!(!down.state.is_tls13());
        assert!(!up.feed(&tls_record(0x17, &[0; 32])));
        assert!(!up.is_ready());

        let mut plain = RecScan::new(StreamTlsState::new(), true);
        assert!(!plain.feed(b"GET / HTTP/1.1\r\n\r\n"));
        assert!(plain.is_dead());
    }
}
