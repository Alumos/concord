use hmac::{KeyInit, Mac};
use sha2::{Digest, Sha256};

use crate::padding::Scheme;

const PROFILE_SALT: &str = "miu/v2/padding-profile/salt";
const PROFILE_INFO: &str = "miu/v2/padding-profile/v1/psk-only";
const LANE_INFO: &str = "miu/v2/padding-profile/v1/psk-only/lane/";
const PROFILE_BLOCK: usize = 128;
const PROFILE_BUDGET: usize = 1984;
const PSK_MIN_LEN: usize = 16;

type HmacSha256 = hmac::Hmac<Sha256>;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("miu: psk too short (need at least {PSK_MIN_LEN} characters)")]
    PskTooShort,
    #[error("miu: invalid derived range {0}-{1}")]
    InvalidRange(usize, usize),
    #[error("miu: derived profile budget exceeded: {0}")]
    BudgetExceeded(usize),
    #[error("miu: generated invalid padding scheme")]
    InvalidScheme,
}

/// The authentication token: SHA-256 of the PSK with its boundary whitespace trimmed.
pub fn psk_token(psk: &str) -> Result<[u8; 32], Error> {
    let psk = psk.trim();
    if psk.len() < PSK_MIN_LEN {
        return Err(Error::PskTooShort);
    }
    Ok(Sha256::digest(psk.as_bytes()).into())
}

/// The deterministic v1 profile of a PSK. It shapes traffic; it is not a secret.
pub fn derive_scheme(token: &[u8; 32]) -> Result<Scheme, Error> {
    generate(&mut Reader::new(token, PROFILE_INFO.to_string()))
}

/// One lane's own scheme from the same family, keyed by a random per-lane nonce.
/// The sender shapes what it sends with it and tells nobody; Settings still
/// carries the md5 of the PSK-derived scheme.
pub fn derive_lane_scheme(token: &[u8; 32], nonce: &[u8; 16]) -> Result<Scheme, Error> {
    generate(&mut Reader::new(
        token,
        format!("{LANE_INFO}{}", hex::encode(nonce)),
    ))
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).unwrap_or_else(|_| unreachable!());
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

fn hkdf_expand(prk: &[u8; 32], info: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(PROFILE_BLOCK + 32);
    let mut previous: Vec<u8> = Vec::new();
    for counter in 1u8.. {
        if out.len() >= PROFILE_BLOCK {
            break;
        }
        let block = hmac(prk, &[&previous, info.as_bytes(), &[counter]]);
        out.extend_from_slice(&block);
        previous = block.to_vec();
    }
    out.truncate(PROFILE_BLOCK);
    out
}

struct Reader {
    prk: [u8; 32],
    info: String,
    block: Vec<u8>,
    pos: usize,
    counter: u32,
}

impl Reader {
    fn new(token: &[u8; 32], info: String) -> Reader {
        let prk = hmac(PROFILE_SALT.as_bytes(), &[token]);
        let block = hkdf_expand(&prk, &info);
        Reader {
            prk,
            info,
            block,
            pos: 0,
            counter: 0,
        }
    }

    fn uint16(&mut self) -> u16 {
        if self.pos + 2 > self.block.len() {
            self.counter += 1;
            let info = format!("{}/counter/{}", self.info, self.counter);
            self.block = hkdf_expand(&self.prk, &info);
            self.pos = 0;
        }
        let pair = self.block.get(self.pos..self.pos + 2).unwrap_or(&[0, 0]);
        self.pos += 2;
        u16::from_be_bytes([
            pair.first().copied().unwrap_or(0),
            pair.get(1).copied().unwrap_or(0),
        ])
    }

    /// Uniform in `lo..hi` by rejection sampling over big-endian `u16`s.
    fn sample(&mut self, lo: usize, hi: usize) -> Result<usize, Error> {
        if lo >= hi {
            return Err(Error::InvalidRange(lo, hi));
        }
        let span = hi - lo;
        let limit = (1 << 16) - (1 << 16) % span;
        loop {
            let x = usize::from(self.uint16());
            if x < limit {
                return Ok(lo + x % span);
            }
        }
    }

    fn bit(&mut self) -> Result<bool, Error> {
        Ok(self.sample(0, 2)? == 1)
    }

    fn range(&mut self, cap: usize, min_width: usize) -> Result<(usize, usize), Error> {
        let lo = self.sample(128, (cap + 1).saturating_sub(2 * min_width))?;
        let hi = self.sample(lo + min_width, cap + 1)?;
        Ok((lo, hi))
    }
}

fn generate(r: &mut Reader) -> Result<Scheme, Error> {
    let count = r.sample(4, 10)?;
    let auth_lo = r.sample(24, 41)?;
    let auth_hi = r.sample(auth_lo + 16, 65)?;
    let cap = (PROFILE_BUDGET - auth_hi) / count;
    let mut lines = vec![
        format!("stop={}", count + 1),
        format!("0={auth_lo}-{auth_hi}"),
    ];
    let mut upper = auth_hi;
    for packet in 1..=count {
        if cap >= 384 && r.bit()? {
            let (lo1, hi1) = r.range(cap / 2, 8)?;
            let (lo2, hi2) = r.range(cap / 2, 8)?;
            lines.push(format!("{packet}={lo1}-{hi1},c,{lo2}-{hi2}"));
            upper += hi1 + hi2;
        } else {
            let (lo, hi) = r.range(cap, 16)?;
            lines.push(format!("{packet}={lo}-{hi}"));
            upper += hi;
        }
    }
    if upper > PROFILE_BUDGET {
        return Err(Error::BudgetExceeded(upper));
    }
    Scheme::parse(lines.join("\n").as_bytes()).ok_or(Error::InvalidScheme)
}

#[cfg(test)]
#[path = "derive_tests.rs"]
mod tests;
