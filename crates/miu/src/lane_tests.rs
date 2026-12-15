use super::*;

const TOKEN: [u8; 32] = [9; 32];

fn lane(scheme: &str) -> LaneWriter {
    let scheme = Scheme::parse(scheme.as_bytes()).unwrap();
    LaneWriter::client(&TOKEN, &scheme.clone(), scheme, false, &mut rand::rng())
}

fn prefix_of(scheme: &str) -> Vec<u8> {
    let scheme = Scheme::parse(scheme.as_bytes()).unwrap();
    let mut prefix = TOKEN.to_vec();
    prefix.extend_from_slice(&30u16.to_be_bytes());
    prefix.extend_from_slice(&[0; 30]);
    append_frame(
        &mut prefix,
        Kind::Settings,
        &settings_text(false, scheme.md5()),
    );
    prefix
}

#[test]
fn the_header_rides_on_the_first_write() {
    let scheme = "stop=2\n0=30-30\n1=100-100";
    let prefix = prefix_of(scheme);
    let mut lane = lane(scheme);
    assert!(lane.unauthed());
    let frames = vec![5u8; 250];
    let writes = lane.packet(&frames, &mut rand::rng());
    assert!(!lane.unauthed());
    assert_eq!(writes.len(), 2);
    assert_eq!(writes[0].get(..prefix.len()), Some(&prefix[..]));
    assert_eq!(writes[0].len(), prefix.len() + 100);
    assert_eq!(writes[1], vec![5u8; 150]);
    assert!(lane.flush_prefix(&mut rand::rng()).is_none());
}

#[test]
fn packets_are_cut_and_filled_as_the_go_client_does() {
    let mut lane = lane("stop=3\n0=30-30\n1=10-10\n2=50-50,c,40-40");
    lane.flush_prefix(&mut rand::rng()).unwrap();
    let mut rng = rand::rng();

    let first = lane.packet(&[1; 4], &mut rng);
    assert_eq!(first, [vec![1, 1, 1, 1, 0, 0, 3, 0, 0, 0]]);

    let second = lane.packet(&[2; 10], &mut rng);
    assert_eq!(second.len(), 1, "c stops once the payload is spent");
    assert_eq!(second[0].len(), 50);
    let (data, pad) = second[0].split_at(10);
    assert_eq!(data, [2; 10]);
    assert_eq!(pad.get(..3), Some(&[Kind::Pad as u8, 0, 37][..]));

    let third = lane.packet(&[3; 9000], &mut rng);
    assert_eq!(third, [vec![3; 9000]], "past stop a packet goes whole");
}

#[test]
fn an_empty_slot_sends_a_pad_frame_of_its_size() {
    let mut lane = lane("stop=2\n0=30-30\n1=60-60,70-70");
    lane.flush_prefix(&mut rand::rng()).unwrap();
    let writes = lane.packet(&[7; 20], &mut rand::rng());
    assert_eq!(writes.len(), 2);
    assert_eq!(writes[0].len(), 60);
    assert_eq!(writes[1].len(), 73);
    assert_eq!(writes[1].get(..3), Some(&[Kind::Pad as u8, 0, 70][..]));
}

#[test]
fn a_broken_size_sends_the_rest_unshaped() {
    for scheme in [
        "stop=2\n0=30-30\n1=3-3,100-100",
        "stop=2\n0=30-30\n1=9000-9000",
    ] {
        let mut lane = lane(scheme);
        lane.flush_prefix(&mut rand::rng()).unwrap();
        assert_eq!(lane.packet(&[4; 500], &mut rand::rng()), [vec![4; 500]]);
    }
}

#[test]
fn small_unshaped_records_are_padded() {
    let mut lane = lane("stop=1\n0=30-30");
    lane.flush_prefix(&mut rand::rng()).unwrap();
    let mut end = Vec::new();
    append_frame(&mut end, Kind::End, b"");
    let out = lane.unshaped(end.clone(), &mut rand::rng());
    assert!(out.ends_with(&end));
    assert!(out.len() + crate::smallrec::RECORD_OVERHEAD >= 26);
}

fn frames() -> Vec<u8> {
    let mut b = Vec::new();
    append_frame(&mut b, Kind::ServerSettings, b"v=2\nraw=0\nidle=30");
    append_frame(&mut b, Kind::Pad, &[0; 12]);
    append_frame(&mut b, Kind::Data, b"");
    append_frame(&mut b, Kind::Data, b"hello world");
    append_frame(&mut b, Kind::UpdatePadding, b"stop=2\n0=31-31\n1=128-160");
    append_frame(&mut b, Kind::UpdatePadding, b"not a scheme");
    append_frame(&mut b, Kind::End, b"");
    b
}

fn drain(decoder: &mut Decoder, data: &mut Vec<u8>, seen: &mut Vec<String>) {
    while let Some(event) = decoder.next_event().unwrap() {
        match event {
            Event::Data(chunk) => data.extend_from_slice(chunk),
            Event::Raw(n) => seen.push(format!("raw {n}")),
            Event::ServerSettings { raw, idle } => seen.push(format!("settings {raw} {idle:?}")),
            Event::UpdatePadding(scheme) => seen.push(format!("padding {}", scheme.stop())),
            Event::End => seen.push("end".into()),
        }
    }
}

#[test]
fn frames_decode_whether_whole_or_byte_by_byte() {
    let want = ["settings false Some(30)", "padding 2", "end"];
    let mut whole = Decoder::default();
    whole.feed(&frames());
    let (mut data, mut seen) = (Vec::new(), Vec::new());
    drain(&mut whole, &mut data, &mut seen);
    assert_eq!(data, b"hello world");
    assert_eq!(seen, want);

    let mut split = Decoder::default();
    let (mut data, mut seen) = (Vec::new(), Vec::new());
    for byte in frames() {
        split.feed(&[byte]);
        drain(&mut split, &mut data, &mut seen);
    }
    assert_eq!(data, b"hello world");
    assert_eq!(seen, want);
}

#[test]
fn a_client_decodes_raw_frames_and_refuses_bad_lengths() {
    let mut lane = lane("stop=1\n0=30-30");
    lane.flush_prefix(&mut rand::rng()).unwrap();
    let rec = lane.raw_header(8192, &mut rand::rng());
    let mut dec = Decoder::default();
    dec.feed(&rec);
    assert_eq!(dec.next_event(), Ok(Some(Event::Raw(8192))));

    for payload in [
        &[0u8; 0][..],
        &[0u8; 4][..],
        &((crate::MAX_SEG as u32) + 1).to_be_bytes()[..],
    ] {
        let mut decoder = Decoder::default();
        let mut b = Vec::new();
        append_frame(&mut b, Kind::Raw, payload);
        decoder.feed(&b);
        assert!(matches!(
            decoder.next_event(),
            Err(DecodeError::InvalidRawLen(_))
        ));
    }
}

#[test]
fn a_client_refuses_frames_only_a_server_takes() {
    for (kind, error) in [
        (Kind::Open, DecodeError::UnexpectedFrame(4)),
        (Kind::Settings, DecodeError::UnexpectedFrame(1)),
    ] {
        let mut decoder = Decoder::default();
        let mut b = Vec::new();
        append_frame(&mut b, kind, &[0; 4]);
        decoder.feed(&b);
        assert_eq!(decoder.next_event(), Err(error));
    }
}
