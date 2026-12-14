use std::collections::HashMap;

use md5::{Digest, Md5};
use rand::{Rng, RngExt};

use crate::frame::parse_kv;

/// The scheme both sides start from, in AnyTLS's text format: `stop=N` shapes the
/// first N packets; `<idx>=<a>-<b>[,c,<a>-<b>...]` cuts packet idx into records
/// with a random length in each range, `c` stopping once the payload has run out.
pub const DEFAULT_SCHEME: &str = "stop=8\n0=30-30\n1=100-400\n2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000";

const DEFAULT_PADDING0: u16 = 30;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Size {
    Bytes(usize),
    /// Stops the record plan once the payload is spent.
    Check,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scheme {
    raw: Vec<u8>,
    rules: HashMap<String, String>,
    stop: u32,
    md5: String,
}

impl Scheme {
    /// `None` when `raw` is not a usable scheme.
    pub fn parse(raw: &[u8]) -> Option<Scheme> {
        let rules = parse_kv(&String::from_utf8_lossy(raw));
        if rules.is_empty() {
            return None;
        }
        let stop = rules.get("stop")?.trim();
        if stop.is_empty() || !stop.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        Some(Scheme {
            raw: raw.to_vec(),
            stop: stop.parse().ok()?,
            md5: hex::encode(Md5::digest(raw)),
            rules,
        })
    }

    pub fn default_scheme() -> Scheme {
        Scheme::parse(DEFAULT_SCHEME.as_bytes()).unwrap_or_else(|| Scheme {
            raw: Vec::new(),
            rules: HashMap::new(),
            stop: 0,
            md5: String::new(),
        })
    }

    pub fn raw(&self) -> &[u8] {
        &self.raw
    }

    /// The scheme's md5 in lower-case hex, which Settings carries.
    pub fn md5(&self) -> &str {
        &self.md5
    }

    /// Packets from this index on go out unshaped.
    pub fn stop(&self) -> u32 {
        self.stop
    }

    /// The record lengths planned for packet `packet`.
    pub fn sizes<R: Rng + ?Sized>(&self, packet: u32, rng: &mut R) -> Vec<Size> {
        let Some(spec) = self.rules.get(&packet.to_string()) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for part in spec.split(',').map(str::trim) {
            if part == "c" {
                out.push(Size::Check);
                continue;
            }
            let Some((low, high)) = part.split_once('-') else {
                continue;
            };
            let (Ok(mut low), Ok(mut high)) = (low.parse::<i64>(), high.parse::<i64>()) else {
                continue;
            };
            if low > high {
                std::mem::swap(&mut low, &mut high);
            }
            if low <= 0 {
                continue;
            }
            let size = if low == high {
                low
            } else {
                rng.random_range(low..high)
            };
            if let Ok(size) = usize::try_from(size) {
                out.push(Size::Bytes(size));
            }
        }
        out
    }

    /// The length of the padding after the authentication token (item 0).
    pub fn padding0<R: Rng + ?Sized>(&self, rng: &mut R) -> u16 {
        match self.sizes(0, rng).first() {
            Some(&Size::Bytes(n)) => u16::try_from(n).unwrap_or(DEFAULT_PADDING0),
            _ => DEFAULT_PADDING0,
        }
    }

    /// The sum of every range's upper bound: no shaped prefix is longer.
    pub fn budget(&self) -> usize {
        self.rules
            .iter()
            .filter(|(key, _)| key.as_str() != "stop")
            .flat_map(|(_, spec)| spec.split(','))
            .filter_map(|part| part.split_once('-'))
            .filter_map(|(_, high)| high.parse::<usize>().ok())
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_scheme_parses() {
        let scheme = Scheme::default_scheme();
        let mut rng = rand::rng();
        assert_eq!(scheme.stop(), 8);
        assert_eq!(scheme.sizes(0, &mut rng), [Size::Bytes(30)]);
        assert_eq!(scheme.padding0(&mut rng), 30);
        assert_eq!(scheme.md5().len(), 32);
        let plan = scheme.sizes(2, &mut rng);
        assert_eq!(plan.len(), 9);
        assert_eq!(plan.get(1), Some(&Size::Check));
        assert!(matches!(plan.first(), Some(Size::Bytes(400..=499))));
        assert!(scheme.sizes(8, &mut rng).is_empty());
    }

    #[test]
    fn stop_must_be_a_plain_u32() {
        for text in [
            "",
            "0=1-2",
            "stop=x",
            "stop=+5",
            "stop=-1",
            "stop=4294967296",
        ] {
            assert!(Scheme::parse(text.as_bytes()).is_none(), "{text}");
        }
        assert_eq!(Scheme::parse(b"stop= 7 ").map(|s| s.stop()), Some(7));
    }

    #[test]
    fn ranges_follow_go_parsing() {
        let scheme = Scheme::parse(b"stop=2\n1=9-3, c ,0-5,100 - 200,x-1,4-4").unwrap();
        let plan = scheme.sizes(1, &mut rand::rng());
        assert!(matches!(plan.first(), Some(Size::Bytes(3..=8))));
        assert_eq!(plan.get(1..), Some(&[Size::Check, Size::Bytes(4)][..]));
    }

    #[test]
    fn padding0_falls_back_to_30() {
        let mut rng = rand::rng();
        let check = Scheme::parse(b"stop=1\n0=c").unwrap();
        assert_eq!(check.padding0(&mut rng), 30);
        let huge = Scheme::parse(b"stop=1\n0=70000-70000").unwrap();
        assert_eq!(huge.padding0(&mut rng), 30);
    }

    #[test]
    fn the_budget_sums_upper_bounds() {
        let scheme = Scheme::parse(b"stop=3\n0=30-60\n1=128-200,c,140-150\n2=9-9").unwrap();
        assert_eq!(scheme.budget(), 60 + 200 + 150 + 9);
    }
}
