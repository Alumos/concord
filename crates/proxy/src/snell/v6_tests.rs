#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "tests assert fixed wire shapes"
)]
use super::codec::{Decode, Encode};
use super::frame::Chunk;
use super::v6_frame::{Mode, Opener, Sealer};
use super::v6_profile::Profile;
use bytes::BytesMut;

const PSK: &[u8] = b"snell-v6-test-psk-0123456789";
fn codecs(mode: &str) -> (Sealer, Opener) {
    let mode = Mode::new(std::str::from_utf8(PSK).unwrap(), mode).unwrap();
    (
        Sealer::new(mode.clone(), PSK).unwrap(),
        Opener::new(mode, PSK),
    )
}

#[test]
fn v6_stream_and_packet_boundaries_survive_fragmentation() {
    for mode in ["default", "unshaped", "unsafe-raw"] {
        let (mut sealer, mut opener) = codecs(mode);
        let data: Vec<u8> = (0..300_000).map(|i| (i % 251) as u8).collect();
        let packet = vec![42; 0xffff];
        let mut wire = Vec::new();
        sealer.seal_stream(&mut wire, &data).unwrap();
        sealer.seal_chunk(&mut wire, &packet).unwrap();
        sealer.seal_zero(&mut wire).unwrap();
        let (mut input, mut plain) = (BytesMut::new(), BytesMut::new());
        let mut got = Vec::new();
        let mut last = Vec::new();
        let mut zero = false;
        for piece in wire.chunks(131) {
            input.extend_from_slice(piece);
            while let Some(chunk) = opener.open(&mut input, &mut plain).unwrap() {
                match chunk {
                    Chunk::Data => {
                        got.extend_from_slice(&plain);
                        last = plain.split().to_vec();
                    }
                    Chunk::Zero => zero = true,
                }
            }
        }
        assert!(zero, "{mode:?}");
        assert_eq!(last, packet);
        assert_eq!(&got[..data.len()], data);
        assert_eq!(&got[data.len()..], packet);
        assert!(input.is_empty());
    }
}

#[test]
fn v6_client_id_request_bytes_match_upstream() {
    use concord_common::Address;
    let dst = Address::Domain("example.com".into(), 443);
    for cmd in [1, 5] {
        let mut expected = vec![1, cmd, 9];
        expected.extend_from_slice(b"alice-key\x0bexample.com\x01\xbb");
        assert_eq!(
            super::v6::header(cmd, b"alice-key", Some(&dst)).unwrap(),
            expected
        );
    }
    assert_eq!(
        super::v6::header(6, b"alice-key", None).unwrap(),
        b"\x01\x06\x09alice-key"
    );
    assert!(super::v6::header(6, &[0; 256], None).is_err());
}

#[test]
fn v6_raw_header_bytes_and_validation() {
    let (mut sealer, mut opener) = codecs("unsafe-raw");
    let mut wire = Vec::new();
    sealer.seal_chunk(&mut wire, b"hello").unwrap();
    assert_eq!(wire, b"\x04\0\0\0\0\0\x05hello");
    for bad in [
        vec![3, 0, 0, 0, 0, 0, 1, 42],
        vec![4, 1, 0, 0, 0, 0, 1, 42],
        vec![4, 0, 0, 0, 1, 0, 1, 42],
    ] {
        assert!(
            opener
                .open(&mut BytesMut::from(&bad[..]), &mut BytesMut::new())
                .is_err()
        );
    }
    assert!(sealer.seal_chunk(&mut Vec::new(), &vec![0; 65536]).is_err());
}

#[test]
fn v6_authentication_rejects_modified_records() {
    for mode in ["default", "unshaped"] {
        let (mut sealer, _) = codecs(mode);
        let mut wire = Vec::new();
        sealer.seal_chunk(&mut wire, b"hello").unwrap();
        for at in [
            wire.len() - 1,
            if mode == "default" {
                Profile::new(PSK).salt_len
            } else {
                16
            },
        ] {
            let (_, mut opener) = codecs(mode);
            let mut changed = wire.clone();
            changed[at] ^= 1;
            assert!(
                opener
                    .open(&mut BytesMut::from(&changed[..]), &mut BytesMut::new())
                    .is_err(),
                "{mode:?}"
            );
        }
    }
}

#[test]
fn v6_adapter_options_follow_upstream() {
    use serde_json::json;
    let build = |extra: serde_json::Value| {
        let mut base = json!({"version":6,"psk":"snell-v6-test-psk-0123456789","udp":true});
        base.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        super::tests::build(base)
    };
    for mode in ["", "default", "unshaped", "unsafe-raw"] {
        assert!(build(json!({"mode":mode,"userkey":"alice-key","reuse":true})).is_ok());
    }
    for extra in [
        json!({"mode":"bogus"}),
        json!({"psk":"short"}),
        json!({"psk":"a".repeat(256)}),
        json!({"obfs-opts":{"mode":"tls"}}),
        json!({"obfs-opts":{"mode":"http"}}),
    ] {
        assert!(build(extra.clone()).is_err(), "{extra}");
    }
    for version in [2, 3] {
        assert!(build(json!({"obfs-opts":{"mode":"shadow-tls","host":"a.test","password":"pw","version":version}})).is_ok());
    }
}

#[tokio::test]
async fn v6_partial_records_fail_at_eof_and_split_halves_keep_reading() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    for mode in ["default", "unshaped", "unsafe-raw"] {
        let (mut sealer, _) = codecs(mode);
        let mut wire = Vec::new();
        sealer.seal_stream(&mut wire, b"\0hello").unwrap();
        for cut in [wire.len(), wire.len() - 1] {
            let (io, mut peer) = tokio::io::duplex(65536);
            peer.write_all(&wire[..cut]).await.unwrap();
            drop(peer);
            let (sealer, opener) = codecs(mode);
            let mut stream = super::stream::SnellStream::with_codecs(io, sealer, opener);
            let mut got = Vec::new();
            let result = stream.read_to_end(&mut got).await;
            if cut == wire.len() {
                result.unwrap();
                assert_eq!(got, b"hello");
            } else {
                assert_eq!(
                    result.unwrap_err().kind(),
                    std::io::ErrorKind::UnexpectedEof
                );
            }
        }
        let (io, mut peer) = tokio::io::duplex(65536);
        let (sealer, opener) = codecs(mode);
        let stream: concord_common::BoxStream =
            Box::new(super::stream::SnellStream::with_codecs(io, sealer, opener));
        let (mut read, mut write) = stream.into_split();
        write.write_all(b"up").await.unwrap();
        write.shutdown().await.unwrap();
        let mut incoming = Vec::new();
        peer.read_to_end(&mut incoming).await.unwrap();
        let (_, mut opener) = codecs(mode);
        let mut plain = BytesMut::new();
        let mut input = BytesMut::from(&incoming[..]);
        assert!(matches!(
            opener.open(&mut input, &mut plain).unwrap(),
            Some(Chunk::Data)
        ));
        assert_eq!(&plain[..], b"up");
        assert!(matches!(
            opener.open(&mut input, &mut plain).unwrap(),
            Some(Chunk::Zero)
        ));
        peer.write_all(&wire).await.unwrap();
        drop(peer);
        let mut got = Vec::new();
        read.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"hello");
    }
}

#[test]
fn v6_fixed_salt_wire_matches_upstream_alpha() {
    use sha2::{Digest, Sha256};
    // Go 1.27.3, mihomo 3c0d10a5 transport/snell, salt 00..0f: each PSK and mode's v6 record
    // writer (newV6Profile, v6AEAD) writes the same packets and stream, then a zero chunk.
    let vectors: serde_json::Value = serde_json::from_str(include_str!("v6_vectors.json")).unwrap();
    for vector in vectors.as_array().unwrap() {
        let psk = vector["psk"].as_str().unwrap().as_bytes();
        let name = vector["mode"].as_str().unwrap();
        let mode = Mode::new(std::str::from_utf8(psk).unwrap(), name).unwrap();
        let mut sealer = Sealer::new(mode.clone(), psk).unwrap();
        sealer
            .set_test_salt(psk, std::array::from_fn(|i| i as u8))
            .unwrap();
        let mut wire = Vec::new();
        sealer.seal_chunk(&mut wire, b"hello\0world").unwrap();
        sealer.seal_stream(&mut wire, &vec![0x43; 3000]).unwrap();
        sealer.seal_chunk(&mut wire, &vec![0x42; 2000]).unwrap();
        for round in 0..12 {
            sealer
                .seal_chunk(&mut wire, &vec![round as u8; 5 + round * 31])
                .unwrap();
        }
        sealer.seal_zero(&mut wire).unwrap();
        assert_eq!(
            hex::encode(Sha256::digest(&wire)),
            vector["hash"].as_str().unwrap(),
            "PSK {} mode {name}",
            String::from_utf8_lossy(psk)
        );
        if let Some(upstream) = vector["wire"].as_str() {
            let upstream = hex::decode(upstream).unwrap();
            assert_eq!(wire, upstream);
            let mut opener = Opener::new(mode, psk);
            let mut input = BytesMut::from(&upstream[..]);
            let mut plain = BytesMut::new();
            let mut zero = false;
            while let Some(chunk) = opener.open(&mut input, &mut plain).unwrap() {
                zero |= matches!(chunk, Chunk::Zero);
            }
            assert!(zero);
            assert!(input.is_empty());
            let mut expected = b"hello\0world".to_vec();
            expected.extend_from_slice(&vec![0x43; 3000]);
            expected.extend_from_slice(&vec![0x42; 2000]);
            for round in 0..12 {
                expected.extend_from_slice(&vec![round as u8; 5 + round * 31]);
            }
            assert_eq!(&plain[..], expected);
        }
    }
}

#[test]
fn v6_fixed_salt_wire_matches_sing_snell() {
    use sha2::{Digest, Sha256};
    // meowx-core transport/snell/v6_golden_test.go, pinned to sing-snell: salt 0x10..0x1f.
    const CASES: &[(&str, usize, &str, &str)] = &[
        (
            "snell-lab-psk-0123456789abcdef",
            357791,
            "baee15cf97f10931ac9da455bd163abf507916e6e24f5295c8c9dac2092ef86c",
            "9a8532edbb943c639288d036a821f02f9fa9a74774ff2a81a3ce481d7c20a93f",
        ),
        (
            "password",
            354762,
            "a1af3bde488275ae6bd83dc7f1400aab374e2a608b957b2cc6cfd5cd23033e59",
            "0bda02bae50e98561f5dc5880cf80825425c8b207bad6b90305b2477adbcc8bc",
        ),
        (
            "a",
            356890,
            "111633002288e09f9633824de09bf99d4da406b688cead6c6d123ca291a614bf",
            "c2a8ee1007d0faa950c1db7ac0563945509d10e50a32733b4b652bcf5e1182a3",
        ),
        (
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            361397,
            "d33fb0b86d5740b750501f9ad553e4d24b314643d25e1d6a52c51394aa4bfc97",
            "70b1a66b0a3398d3be5e518a627fafb4c20a9af104d7c6ba48e27f1a72cf2084",
        ),
        (
            "psk-1",
            357517,
            "cba03599428dbcc93ffcc177049a42dc0675dda342a133b1a3983468c49e7b20",
            "b873fba5fad9883aff8cab2340ee9ba49d6883a5126c3e96c617b19a0c48b1b6",
        ),
        (
            "psk-2",
            353417,
            "ba628c02e9881262f7790e8c9c63e00ec3c37585f81eaeeda120f82bdb34ed88",
            "e547555e41e14cc6dd69f873fc83ceb630da9fd5d20394d9cb019034f7fd8e60",
        ),
        (
            "psk-3",
            354404,
            "b1408c4b0b53d253aafca7005171e9f39ac06695d54f18b1934b17ee33dc0f46",
            "63d70d4c439847be89f581e2bafdf10505fe2056d60f35cd0370f61c17da2be3",
        ),
        (
            "psk-4",
            352898,
            "cca3448f80848e4066460c31e4768ed7d290ac75dc9bbfe584709ac025304253",
            "6bbc6ce3a82591579a436536d8e16499eb19b7fc53901c0dc0d6727fba18548b",
        ),
        (
            "psk-5",
            358449,
            "aa4cb097610f1bf82b951a5849d8565ac5c198b776caa3ed2a44669a0d52dbdf",
            "a249ba971e76a4babc122974997a1fa7418c2183809ab2ae9b8dcb7a1da8776f",
        ),
        (
            "psk-6",
            358378,
            "fe872498e42138c2ce8b5015229819184f3fc09b9418a3d443f1ed119f1407c2",
            "ab79acc9058fec693ed2a73b532f24cee0053564d6071fbf543e3e5ba7d86664",
        ),
        (
            "psk-7",
            359285,
            "60c8a766173a04a8e2f5211222da38985eddabfd8355ee952111a0dc77771bbe",
            "cf413b4e34aae0b445ba8922e75667015b9011b9684317cadb03e14d05cdc4b2",
        ),
        (
            "psk-8",
            356341,
            "42cfabcd05fceca0e3019b6056d5c83603dd80f67f86e7642208641dcd2a8df0",
            "ede69a88aa13d05b1dccafafe245eb658c62dedaad853b7148979faf2f7e112a",
        ),
        (
            "psk-9",
            356699,
            "8bd0872658e35bd7dc9cb34770a52a92c97d82b0fe261748aff0e1e0684acc0f",
            "a3a9def8486705cc0b9e58d4eca9e039b62a732e4e9d2c900a1fc41baa3fb7ed",
        ),
        (
            "psk-10",
            353163,
            "7a156e71e1ba9438475a5e4d6cfd5920e1dd1817da23a8c25cd90eddc32c534a",
            "5c9e9a0c15ed77aa0db819b0a76ec8f5c68b0ccc179f565a880eb6a8b11240b8",
        ),
        (
            "psk-11",
            356861,
            "5698964de9f9d8e8095a80e22e2d08218091680bba22db1ad75b50c6903a0f4b",
            "802e0427c4daeea6000ad03b0c05c3d2536b854910ba82fa6756012fc110081d",
        ),
        (
            "psk-12",
            354471,
            "621676067506a990aeba718abae1c1464090d0c4cb2e18b0773a7cc2d2c559b1",
            "56f18909a9baa36ad0bd8954e9b69342dda704b347b03b8001867864ebb1367a",
        ),
        (
            "psk-13",
            354314,
            "a4c2fb50cfb160dd69334021644952e1a6e3df702327b5731f5739aeae09e916",
            "ca44d700086715453458a5634d0b886c8a45dc48a38fd285d4a0a870e1fd3aac",
        ),
        (
            "psk-14",
            356725,
            "ec6abf0554b5a22529d132b745dc9ee25fb3a5b863540cf1bdbacaf5e8a489a0",
            "cf08b9c32e7a7006d831186a0b29c304e4f13d241a66e943391f6182c42bf072",
        ),
        (
            "psk-15",
            363255,
            "a31b721a6189853d6aac649e5340abac7d7f82a5a4f1e3e867cedf72b83056c6",
            "e3433f72c036aee6490c4ad71d5786c0d9b95490ecec9b4112a539c63878e996",
        ),
        (
            "psk-16",
            356087,
            "b8ff2a2d61a9edaa34c9ca82db4928fedfa11531f37dca31a97b5bba14f84ce4",
            "6a1b135a1aa4f1b2965242a576a0870be5c6d214d9dedb82e4f7ff43569d2435",
        ),
    ];
    let write = |psk: &str, name: &str| {
        let mode = Mode::new(psk, name).unwrap();
        let mut sealer = Sealer::new(mode, psk.as_bytes()).unwrap();
        sealer
            .set_test_salt(psk.as_bytes(), std::array::from_fn(|i| 0x10 + i as u8))
            .unwrap();
        let payload =
            |n: usize, seed: usize| -> Vec<u8> { (0..n).map(|i| (i * 31 + seed) as u8).collect() };
        let mut wire = Vec::new();
        for (n, seed) in [(21, 1), (1, 2), (100, 3), (5000, 4), (70_000, 5)] {
            sealer.seal_stream(&mut wire, &payload(n, seed)).unwrap();
        }
        for (n, seed) in [(1200, 6), (1, 7), (65_535, 8)] {
            sealer.seal_chunk(&mut wire, &payload(n, seed)).unwrap();
        }
        sealer.seal_zero(&mut wire).unwrap();
        sealer.seal_stream(&mut wire, &payload(300, 9)).unwrap();
        sealer
            .seal_stream(&mut wire, &payload(200_000, 10))
            .unwrap();
        sealer.seal_zero(&mut wire).unwrap();
        sealer.seal_zero(&mut wire).unwrap();
        (wire.len(), hex::encode(Sha256::digest(&wire)))
    };
    for &(psk, shaped_len, shaped, unshaped) in CASES {
        // sing-snell seals with any PSK; Concord takes 12 to 255 bytes (`concord_config::protocol::snell_v6`).
        if psk.len() < 12 {
            assert!(Mode::new(psk, "default").is_err(), "{psk}");
            continue;
        }
        assert_eq!(
            write(psk, "default"),
            (shaped_len, shaped.into()),
            "default {psk}"
        );
        assert_eq!(
            write(psk, "unshaped"),
            (342789, unshaped.into()),
            "unshaped {psk}"
        );
    }
    assert_eq!(
        write(CASES[0].0, "unsafe-raw"),
        (
            342277,
            "e71073acaa190a9f20aa6dc4fbd4705f5fd53359fe48e66c30e3e9287cc70ba1".into()
        )
    );
}

#[test]
fn v6_options_warn_for_older_versions_and_quarantine_oversized_id() {
    use concord_config::{Capabilities, ProxyParse, parse_proxy};
    use serde_json::json;
    for version in [0, 1, 2, 3, 4, 5] {
        for extra in [json!({"mode":"default"}), json!({"userkey":"alice-key"})] {
            let mut node = json!({"name":"s","type":"snell","server":"a.test","port":443,
                "psk":"snell-v6-test-psk-0123456789","version":version});
            node.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            let parsed = parse_proxy(node.as_object().unwrap(), &Capabilities::full()).unwrap();
            let ProxyParse::Ok(def) = parsed else {
                panic!("{node}");
            };
            let concord_config::proxy::ProxyKind::Snell(opts) = &def.kind else {
                unreachable!();
            };
            assert!(opts.mode.is_empty() && opts.userkey.is_empty());
            let key = extra.as_object().unwrap().keys().next().unwrap();
            assert!(
                def.ignored.iter().any(|note| note.to_string()
                    == format!("{key} is ignored: only snell version 6 reads it")),
                "{node}"
            );
        }
    }
    let node = json!({"name":"s","type":"snell","server":"a.test","port":443,
        "psk":"snell-v6-test-psk-0123456789","version":6,"userkey":"a".repeat(256)});
    assert!(matches!(
        parse_proxy(node.as_object().unwrap(), &Capabilities::full()).unwrap(),
        ProxyParse::Quarantined { .. }
    ));
}
