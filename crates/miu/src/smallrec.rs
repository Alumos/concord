//! Small records. Whatever a lane sends outside the shaped packets (END, RESET,
//! ServerSettings, the record announcing a raw segment, a short DATA) would have a
//! length that is a fixed function of what it carries: END alone is always 20
//! bytes on the wire. Real HTTPS has small records with their own lengths, so a
//! small record is padded to a length drawn from those, at or above what it needs.

use std::sync::LazyLock;

use rand::{Rng, RngExt};

use crate::frame::{FRAME_HEAD, Kind, append_frame};
use crate::smallrec_table::{SMALL_DOWN, SMALL_UP};

/// What TLS 1.3 adds to a record's plaintext: the content type and the AEAD tag.
pub const RECORD_OVERHEAD: usize = 17;
/// Records shorter than this on the wire (the length field) get padded.
pub const SMALL_LIMIT: usize = 300;

const PICK_TRIES: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    Client,
    Server,
}

struct Sampler {
    lens: Vec<usize>,
    /// `cum[i]` is the count of `lens[..=i]`.
    cum: Vec<usize>,
}

impl Sampler {
    fn new(table: &[(u16, u16)]) -> Sampler {
        let mut total = 0;
        let (lens, cum) = table
            .iter()
            .map(|&(len, count)| {
                total += usize::from(count);
                (usize::from(len), total)
            })
            .unzip();
        Sampler { lens, cum }
    }

    /// A length from the distribution conditioned on being at least `min`; 0 when none is.
    fn pick<R: Rng + ?Sized>(&self, min: usize, rng: &mut R) -> usize {
        let i = self.lens.partition_point(|&len| len < min);
        let (Some(&total), Some(_)) = (self.cum.last(), self.lens.get(i)) else {
            return 0;
        };
        let base = i
            .checked_sub(1)
            .and_then(|j| self.cum.get(j))
            .copied()
            .unwrap_or(0);
        let r = base + rng.random_range(0..total - base);
        let j = self.cum.partition_point(|&c| c < r + 1);
        self.lens.get(j).copied().unwrap_or(0)
    }
}

static UP: LazyLock<Sampler> = LazyLock::new(|| Sampler::new(SMALL_UP));
static DOWN: LazyLock<Sampler> = LazyLock::new(|| Sampler::new(SMALL_DOWN));

/// Puts a PAD frame before `frames` so the record (the pending `prefix` bytes
/// and `frames`) gets a length drawn from real small records; records that are
/// not small come back as they are. PAD goes first: END has to stay the last
/// byte of its direction and RAW the last frame of its record.
pub fn pad_small<R: Rng + ?Sized>(
    prefix: usize,
    frames: Vec<u8>,
    side: Side,
    rng: &mut R,
) -> Vec<u8> {
    let have = prefix + frames.len() + RECORD_OVERHEAD;
    if have >= SMALL_LIMIT {
        return frames;
    }
    let sampler = match side {
        Side::Client => &*UP,
        Side::Server => &*DOWN,
    };
    // A PAD frame takes at least its header, so a length 1 or 2 bytes above `have` cannot be met.
    let want = (0..PICK_TRIES)
        .map(|_| sampler.pick(have, rng))
        .find(|&w| w == have || w >= have + FRAME_HEAD)
        .unwrap_or_else(|| sampler.pick(have + FRAME_HEAD, rng));
    if want <= have {
        return frames;
    }
    let pad = want - have - FRAME_HEAD;
    let mut out = Vec::with_capacity(want - RECORD_OVERHEAD - prefix);
    append_frame(&mut out, Kind::Pad, &vec![0; pad]);
    out.extend_from_slice(&frames);
    out
}

#[cfg(test)]
mod tests {
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    use super::*;
    use crate::frame::split_frame;

    #[test]
    fn small_records_land_on_captured_lengths() {
        let mut rng = StdRng::seed_from_u64(7);
        let mut end = Vec::new();
        append_frame(&mut end, Kind::End, b"");
        for side in [Side::Client, Side::Server] {
            let table = if side == Side::Client {
                SMALL_UP
            } else {
                SMALL_DOWN
            };
            for prefix in [0, 40, 200] {
                for _ in 0..200 {
                    let out = pad_small(prefix, end.clone(), side, &mut rng);
                    let wire = prefix + out.len() + RECORD_OVERHEAD;
                    assert!(
                        table.iter().any(|&(len, _)| usize::from(len) == wire),
                        "{wire}"
                    );
                    assert!(out.ends_with(&end));
                    if out.len() > end.len() {
                        let (pad, rest) = split_frame(&out).unwrap();
                        assert_eq!(pad.kind, Kind::Pad as u8);
                        assert!(pad.payload.iter().all(|&b| b == 0));
                        assert_eq!(rest, &end[..]);
                    }
                }
            }
        }
    }

    #[test]
    fn large_records_stay_as_they_are() {
        let frames = vec![1u8; SMALL_LIMIT - RECORD_OVERHEAD];
        let out = pad_small(0, frames.clone(), Side::Client, &mut rand::rng());
        assert_eq!(out, frames);
        let near = vec![1u8; 298 - RECORD_OVERHEAD];
        // 298 is taken as it is; 299 is one byte above, which no PAD frame can fill.
        for _ in 0..100 {
            let out = pad_small(0, near.clone(), Side::Client, &mut rand::rng());
            assert_eq!(out, near);
        }
    }

    #[test]
    fn pick_respects_the_minimum() {
        let mut rng = StdRng::seed_from_u64(1);
        assert_eq!(UP.pick(300, &mut rng), 0);
        assert_eq!(UP.pick(299, &mut rng), 299);
        for _ in 0..1000 {
            assert!(DOWN.pick(100, &mut rng) >= 100);
        }
        assert_eq!(UP.lens.len(), SMALL_UP.len());
        assert_eq!(UP.cum.last(), Some(&8272));
        assert_eq!(DOWN.cum.last(), Some(&9310));
    }
}
