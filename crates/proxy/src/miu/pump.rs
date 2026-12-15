//! One stream's task: it carries the application's bytes over its lane and the
//! lane's back, then returns the lane to the pool when both directions ended.

use std::io;
use std::sync::Arc;

use arc_swap::ArcSwap;
use concord_miu::{DecodeError, Event, Kind, LaneWriter, MAX_BATCH, append_data, append_frame};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf};
use tokio_util::sync::CancellationToken;

use super::pool::{Lane, Pool};
use super::{ABORT_DRAIN, Base, FIRST_PAYLOAD_WAIT};

#[derive(Clone)]
pub(super) struct Shared {
    pub(super) pool: Arc<Pool>,
    pub(super) base: Arc<ArcSwap<Base>>,
}

impl Shared {
    pub(super) fn new(pool: Pool, base: Base) -> Shared {
        Shared {
            pool: Arc::new(pool),
            base: Arc::new(ArcSwap::from_pointee(base)),
        }
    }
}

enum Outcome {
    Done,
    AppGone { up_done: bool, down_done: bool },
}

enum Delivered {
    More,
    End,
    AppGone,
}

pub(super) async fn run(
    shared: Shared,
    mut lane: Lane,
    pipe: DuplexStream,
    gone: CancellationToken,
    open: Vec<u8>,
    pooled: bool,
) {
    let (mut app_r, mut app_w) = tokio::io::split(pipe);
    let reusable = match relay(&shared, &mut lane, &mut app_r, &mut app_w, &gone, open).await {
        Ok(Outcome::Done) => true,
        Ok(Outcome::AppGone { up_done, down_done }) => {
            tokio::time::timeout(ABORT_DRAIN, abort(&shared, &mut lane, up_done, down_done))
                .await
                .is_ok_and(|done| done.is_ok())
        }
        Err(_) => false,
    };
    if reusable && pooled {
        shared.pool.put(lane);
    }
}

async fn relay(
    shared: &Shared,
    lane: &mut Lane,
    app_r: &mut ReadHalf<DuplexStream>,
    app_w: &mut WriteHalf<DuplexStream>,
    gone: &CancellationToken,
    open: Vec<u8>,
) -> io::Result<Outcome> {
    let mut up = vec![0; MAX_BATCH];
    let mut down = vec![0; MAX_BATCH];
    let mut up_done = first_packet(lane, app_r, &mut up, &open).await?;
    let mut down_done = false;
    let mut frames = Vec::with_capacity(MAX_BATCH + 2 * concord_miu::FRAME_HEAD);
    while !(up_done && down_done) {
        tokio::select! {
            () = gone.cancelled() => return Ok(Outcome::AppGone { up_done, down_done }),
            read = app_r.read(&mut up), if !up_done => match read {
                Ok(0) | Err(_) => {
                    up_done = true;
                    send_unshaped(lane, end_frame(Kind::End)).await?;
                }
                Ok(n) => {
                    frames.clear();
                    append_data(&mut frames, up.get(..n).unwrap_or_default());
                    send_packet(lane, &frames).await?;
                }
            },
            read = lane.conn.read(&mut down), if !down_done => {
                let n = read?;
                if n == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                lane.decoder.feed(down.get(..n).unwrap_or_default());
                match deliver(shared, lane, app_w).await? {
                    Delivered::More => {}
                    Delivered::End => {
                        down_done = true;
                        let _ = app_w.shutdown().await;
                    }
                    Delivered::AppGone => return Ok(Outcome::AppGone { up_done, down_done }),
                }
            }
        }
    }
    Ok(Outcome::Done)
}

/// OPEN leaves with whatever the application writes within `FIRST_PAYLOAD_WAIT`, or
/// alone after it: a protocol in which the server speaks first must not wait.
/// Reports whether the uplink already ended.
async fn first_packet(
    lane: &mut Lane,
    app_r: &mut ReadHalf<DuplexStream>,
    up: &mut [u8],
    open: &[u8],
) -> io::Result<bool> {
    let mut frames = Vec::with_capacity(open.len() + up.len() + 4 * concord_miu::FRAME_HEAD);
    append_frame(&mut frames, Kind::Open, open);
    match tokio::time::timeout(FIRST_PAYLOAD_WAIT, app_r.read(up)).await {
        Ok(Ok(0) | Err(_)) => {
            append_frame(&mut frames, Kind::End, &[]);
            send_unshaped(lane, frames).await?;
            Ok(true)
        }
        Ok(Ok(n)) => {
            append_data(&mut frames, up.get(..n).unwrap_or_default());
            send_packet(lane, &frames).await?;
            Ok(false)
        }
        Err(_) => {
            send_packet(lane, &frames).await?;
            Ok(false)
        }
    }
}

async fn deliver(
    shared: &Shared,
    lane: &mut Lane,
    app_w: &mut WriteHalf<DuplexStream>,
) -> io::Result<Delivered> {
    loop {
        match lane.decoder.next_event().map_err(invalid)? {
            None => return Ok(Delivered::More),
            Some(Event::Data(chunk)) => {
                if app_w.write_all(chunk).await.is_err() {
                    return Ok(Delivered::AppGone);
                }
            }
            Some(Event::End) => return Ok(Delivered::End),
            Some(control) => apply(shared, &mut lane.writer, &mut lane.peer_idle, control),
        }
    }
}

/// The application left before the stream ended: RESET while the downlink still
/// runs, then read up to the server's END; a plain END when only the uplink was open.
async fn abort(shared: &Shared, lane: &mut Lane, up_done: bool, down_done: bool) -> io::Result<()> {
    if !down_done {
        send_unshaped(lane, end_frame(Kind::Reset)).await?;
        return drain(shared, lane).await;
    }
    if !up_done {
        send_unshaped(lane, end_frame(Kind::End)).await?;
    }
    Ok(())
}

async fn drain(shared: &Shared, lane: &mut Lane) -> io::Result<()> {
    let mut buf = vec![0; MAX_BATCH];
    loop {
        while let Some(event) = lane.decoder.next_event().map_err(invalid)? {
            match event {
                Event::End => return Ok(()),
                Event::Data(_) => {}
                control => apply(shared, &mut lane.writer, &mut lane.peer_idle, control),
            }
        }
        let n = lane.conn.read(&mut buf).await?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        lane.decoder.feed(buf.get(..n).unwrap_or_default());
    }
}

/// ServerSettings and UpdatePadding, which may come at any point of a lane.
fn apply(shared: &Shared, writer: &mut LaneWriter, peer_idle: &mut Option<u64>, event: Event<'_>) {
    match event {
        Event::ServerSettings { idle, .. } => {
            *peer_idle = idle.and_then(|seconds| u64::try_from(seconds).ok());
        }
        Event::UpdatePadding(scheme) => {
            writer.set_scheme(scheme.clone());
            shared.base.store(Arc::new(Base {
                scheme,
                derived: false,
            }));
        }
        Event::Data(_) | Event::End => {}
    }
}

async fn send_packet(lane: &mut Lane, frames: &[u8]) -> io::Result<()> {
    let records = lane.writer.packet(frames, &mut rand::rng());
    for record in records {
        lane.conn.write_all(&record).await?;
    }
    lane.conn.flush().await
}

async fn send_unshaped(lane: &mut Lane, frames: Vec<u8>) -> io::Result<()> {
    let record = lane.writer.unshaped(frames, &mut rand::rng());
    lane.conn.write_all(&record).await?;
    lane.conn.flush().await
}

fn end_frame(kind: Kind) -> Vec<u8> {
    let mut frame = Vec::with_capacity(concord_miu::FRAME_HEAD);
    append_frame(&mut frame, kind, &[]);
    frame
}

fn invalid(err: DecodeError) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, err)
}
