use std::time::Duration;

use concord_common::Address;
use concord_miu::{Kind, LaneWriter, MAX_BATCH, Scheme, append_frame, split_frame};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio_util::sync::CancellationToken;

use super::pool::{Lane, Pool};
use super::pump::{Shared, run};
use super::{Base, WARM_LANE_IDLE};
use crate::addr_codec::SOCKS;

const TOKEN: [u8; 32] = [7; 32];

fn lane(conn: DuplexStream) -> Lane {
    let scheme = Scheme::default_scheme();
    let writer = LaneWriter::client(&TOKEN, &scheme, scheme.clone(), false, &mut rand::rng());
    let mut lane = Lane::new(Box::new(conn), writer);
    lane.scale = 1.0;
    lane
}

fn shared() -> Shared {
    Shared::new(
        Pool::new(Duration::from_secs(30)),
        Base {
            scheme: Scheme::default_scheme(),
            derived: false,
        },
    )
}

fn open_payload() -> Vec<u8> {
    let dst = Address::Socket("1.2.3.4:80".parse().unwrap());
    let mut open = Vec::new();
    SOCKS.write(&dst, &mut open).unwrap();
    open
}

/// What the server has read off the lane so far.
#[derive(Default)]
struct ServerView {
    buf: Vec<u8>,
}

impl ServerView {
    /// Reads until a frame of `until` has arrived; returns every frame but PAD,
    /// past the authentication header it checks.
    async fn until(&mut self, conn: &mut DuplexStream, until: Kind) -> Vec<(u8, Vec<u8>)> {
        let mut chunk = [0u8; 4096];
        loop {
            if let Some(frames) = self.frames()
                && frames.iter().any(|(kind, _)| *kind == until as u8)
            {
                return frames;
            }
            let n = conn.read(&mut chunk).await.unwrap();
            assert!(n > 0, "the client closed the lane");
            self.buf.extend_from_slice(&chunk[..n]);
        }
    }

    fn frames(&self) -> Option<Vec<(u8, Vec<u8>)>> {
        let head = self.buf.get(..34)?;
        assert_eq!(head[..32], TOKEN);
        let pad = usize::from(u16::from_be_bytes([head[32], head[33]]));
        let mut rest = self.buf.get(34 + pad..)?;
        let mut frames = Vec::new();
        while let Some((frame, tail)) = split_frame(rest) {
            if frame.kind != Kind::Pad as u8 {
                frames.push((frame.kind, frame.payload.to_vec()));
            }
            rest = tail;
        }
        Some(frames)
    }
}

#[tokio::test]
async fn a_stream_opens_relays_and_returns_its_lane() {
    let (client, mut server) = tokio::io::duplex(1 << 20);
    let shared = shared();
    let (mut app, pipe) = tokio::io::duplex(MAX_BATCH);
    let pump = run(
        shared.clone(),
        lane(client),
        pipe,
        CancellationToken::new(),
        open_payload(),
        true,
    );
    let app_side = async {
        app.write_all(b"ping").await.unwrap();
        app.shutdown().await.unwrap();
        let mut got = Vec::new();
        app.read_to_end(&mut got).await.unwrap();
        got
    };
    let server_side = async {
        let frames = ServerView::default().until(&mut server, Kind::End).await;
        let mut reply = Vec::new();
        append_frame(&mut reply, Kind::ServerSettings, b"v=2\nraw=0\nidle=60");
        append_frame(&mut reply, Kind::Data, b"pong");
        append_frame(&mut reply, Kind::End, b"");
        server.write_all(&reply).await.unwrap();
        frames
    };
    let ((), got, frames) = tokio::join!(pump, app_side, server_side);
    assert_eq!(got, b"pong");
    let kinds: Vec<u8> = frames.iter().map(|(kind, _)| *kind).collect();
    assert_eq!(
        kinds,
        [Kind::Settings, Kind::Open, Kind::Data, Kind::End].map(|k| k as u8)
    );
    assert_eq!(frames[1].1, open_payload());
    assert_eq!(frames[2].1, b"ping");
    assert_eq!(shared.pool.len(), 1);
    let pooled = shared.pool.take().unwrap();
    assert_eq!(pooled.peer_idle, Some(60));
    drop(server);
}

#[tokio::test]
async fn a_dropped_stream_is_reset_and_drained_before_its_lane_returns() {
    let (client, mut server) = tokio::io::duplex(1 << 20);
    let shared = shared();
    let (app, pipe) = tokio::io::duplex(MAX_BATCH);
    let gone = CancellationToken::new();
    let pump = run(
        shared.clone(),
        lane(client),
        pipe,
        gone.clone(),
        open_payload(),
        true,
    );
    let server_side = async {
        let mut view = ServerView::default();
        view.until(&mut server, Kind::Open).await;
        drop(app);
        gone.cancel();
        let frames = view.until(&mut server, Kind::Reset).await;
        let mut reply = Vec::new();
        append_frame(&mut reply, Kind::Data, b"late");
        append_frame(&mut reply, Kind::End, b"");
        server.write_all(&reply).await.unwrap();
        frames
    };
    let ((), frames) = tokio::join!(pump, server_side);
    assert!(frames.iter().any(|(kind, _)| *kind == Kind::Reset as u8));
    assert_eq!(shared.pool.len(), 1);
    drop(server);
}

#[test]
fn a_lane_keeps_the_warm_time_unless_the_server_keeps_it_less() {
    let (client, _server) = tokio::io::duplex(64);
    let mut lane = lane(client);
    let idle = Duration::from_secs(30);
    assert_eq!(lane.ttl(idle, 0), WARM_LANE_IDLE);
    assert_eq!(lane.ttl(idle, 8), idle);
    lane.peer_idle = Some(60);
    assert_eq!(lane.ttl(idle, 0), Duration::from_secs(55));
    lane.peer_idle = Some(5);
    assert_eq!(lane.ttl(idle, 8), idle);
}
