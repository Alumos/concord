use serde_json::Value;

use super::*;

const VECTORS: &str = include_str!("../testdata/miu-padding-profile-v1.json");

fn field<'a>(value: &'a Value, path: &[&str]) -> &'a Value {
    path.iter().fold(value, |v, key| &v[*key])
}

fn text<'a>(value: &'a Value, path: &[&str]) -> &'a str {
    field(value, path).as_str().unwrap()
}

fn number(value: &Value, path: &[&str]) -> usize {
    usize::try_from(field(value, path).as_u64().unwrap()).unwrap()
}

#[test]
fn derived_schemes_match_the_go_vectors() {
    let file: Value = serde_json::from_str(VECTORS).unwrap();
    let vectors = file["vectors"].as_array().unwrap();
    assert_eq!(vectors.len(), 4);
    for vector in vectors {
        let id = text(vector, &["id"]);
        let psk = text(vector, &["psk"]);
        let canonical = hex::encode(psk.trim().as_bytes());
        assert_eq!(canonical, text(vector, &["canonical_psk_utf8_hex"]), "{id}");
        let token = psk_token(psk).unwrap();
        assert_eq!(
            hex::encode(token),
            text(vector, &["auth_token_sha256_hex"]),
            "{id}"
        );
        let prk = hmac(PROFILE_SALT.as_bytes(), &[&token]);
        assert_eq!(hex::encode(prk), text(vector, &["hkdf", "prk_hex"]), "{id}");
        let okm = hkdf_expand(&prk, PROFILE_INFO);
        assert_eq!(
            hex::encode(okm),
            text(vector, &["hkdf", "okm_128_hex"]),
            "{id}"
        );

        let scheme = derive_scheme(&token).unwrap();
        let raw = std::str::from_utf8(scheme.raw()).unwrap();
        assert_eq!(raw, text(vector, &["scheme", "text"]), "{id}");
        assert_eq!(scheme.md5(), text(vector, &["scheme", "md5"]), "{id}");
        let stop = number(vector, &["scheme", "stop"]);
        assert_eq!(scheme.stop() as usize, stop, "{id}");
        assert_eq!(
            stop - 1,
            number(vector, &["scheme", "shaped_packet_count"]),
            "{id}"
        );
        let budget = number(
            vector,
            &["scheme", "conservative_padding_budget_upper_bound"],
        );
        assert_eq!(scheme.budget(), budget, "{id}");
    }
}

#[test]
fn a_scheme_is_per_token_and_deterministic() {
    let first: [u8; 32] = Sha256::digest(b"first-derived-profile").into();
    let second: [u8; 32] = Sha256::digest(b"second-derived-profile").into();
    let a = derive_scheme(&first).unwrap();
    assert_ne!(a.raw(), derive_scheme(&second).unwrap().raw());
    assert_eq!(a.raw(), derive_scheme(&first).unwrap().raw());
}

#[test]
fn lanes_draw_their_own_schemes_within_the_budget() {
    let token = psk_token("miu-test-psk-alpha-2026").unwrap();
    let base = derive_scheme(&token).unwrap();
    let mut seen = std::collections::HashSet::new();
    for n in 0u8..32 {
        let lane = derive_lane_scheme(&token, &[n; 16]).unwrap();
        assert!(lane.budget() <= PROFILE_BUDGET);
        assert!((5..=10).contains(&lane.stop()));
        assert_ne!(lane.raw(), base.raw());
        seen.insert(lane.raw().to_vec());
    }
    assert!(seen.len() > 28, "{} distinct of 32", seen.len());
    let again = derive_lane_scheme(&token, &[3; 16]).unwrap();
    assert_eq!(
        again.raw(),
        derive_lane_scheme(&token, &[3; 16]).unwrap().raw()
    );
}

#[test]
fn the_psk_is_trimmed_before_its_length_is_checked() {
    assert_eq!(psk_token("  short-psk-1234  "), Err(Error::PskTooShort));
    assert_eq!(
        psk_token(" exactly-16-bytes\n").unwrap(),
        psk_token("exactly-16-bytes").unwrap()
    );
}

#[test]
fn hkdf_runs_past_one_block() {
    let mut reader = Reader::new(&[7; 32], PROFILE_INFO.to_string());
    let first: Vec<u16> = (0..64).map(|_| reader.uint16()).collect();
    assert_eq!(reader.counter, 0);
    let next = reader.uint16();
    assert_eq!(reader.counter, 1);
    let refill = hkdf_expand(&reader.prk, &format!("{PROFILE_INFO}/counter/1"));
    assert_eq!(next, u16::from_be_bytes([refill[0], refill[1]]));
    assert_eq!(first.len(), 64);
    assert_eq!(reader.sample(5, 5), Err(Error::InvalidRange(5, 5)));
}
