//! One stream's task: it carries the application's bytes over its lane and the
//! lane's back, then returns the lane to the pool when both directions ended.

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;

use arc_swap::ArcSwap;
use concord_miu::{
    DecodeError, Event, Kind, MAX_BATCH, MAX_SEG, RAW_MIN, RecScan, StreamTlsState, append_data,
    append_frame,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf};
use tokio::time::Instant as TokioInstant;
use tokio_util::sync::CancellationToken;

use super::pool::{Lane, Pool};
use super::{ABORT_DRAIN, Base, FIRST_PAYLOAD_WAIT, HOLD_WAIT, REPLAY_LIMIT};

pub(super) type Redial =
    Box<dyn FnOnce() -> Pin<Box<dyn Future<Output = io::Result<Lane>> + Send>> + Send>;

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

struct ReplayState {
    buf: Vec<u8>,
    up_eof: bool,
    redial: Redial,
}

impl ReplayState {
    fn new(redial: Redial) -> Self {
        ReplayState {
            buf: Vec::new(),
            up_eof: false,
            redial,
        }
    }

    fn record(&mut self, bytes: &[u8]) -> bool {
        if self.buf.len().saturating_add(bytes.len()) > REPLAY_LIMIT {
            return false;
        }
        self.buf.extend_from_slice(bytes);
        true
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn run(
    shared: Shared,
    mut lane: Lane,
    pipe: DuplexStream,
    gone: CancellationToken,
    open: Vec<u8>,
    pooled: bool,
    allow_raw: bool,
    redial: Option<Redial>,
) {
    let (mut app_r, mut app_w) = tokio::io::split(pipe);
    let reusable = match relay_or_replay(
        &shared, &mut lane, &mut app_r, &mut app_w, &gone, &open, allow_raw, redial,
    )
    .await
    {
        Ok(Outcome::Done) => true,
        Ok(Outcome::AppGone { up_done, down_done }) => {
            tokio::time::timeout(ABORT_DRAIN, abort(&shared, &mut lane, up_done, down_done))
                .await
                .is_ok_and(|done| done.is_ok())
        }
        Err(_) => false,
    };
    if reusable && pooled {
        lane.used = true;
        shared.pool.put(lane);
    }
}

#[allow(clippy::too_many_arguments)]
async fn relay_or_replay(
    shared: &Shared,
    lane: &mut Lane,
    app_r: &mut ReadHalf<DuplexStream>,
    app_w: &mut WriteHalf<DuplexStream>,
    gone: &CancellationToken,
    open: &[u8],
    allow_raw: bool,
    redial: Option<Redial>,
) -> io::Result<Outcome> {
    let mut replay = redial.map(ReplayState::new);
    let mut up = vec![0; MAX_BATCH];
    let mut down = vec![0; MAX_BATCH];

    let (initial_len, mut up_done) = read_initial(app_r, &mut up, &mut replay).await;
    let initial = up.get(..initial_len).unwrap_or_default();

    let first_run = run_on_lane(
        shared,
        lane,
        app_r,
        app_w,
        gone,
        open,
        initial,
        up_done,
        allow_raw,
        &mut up,
        &mut down,
        &mut replay,
    )
    .await;

    let err = match first_run {
        Ok(outcome) => return Ok(outcome),
        Err(err) => err,
    };
    let Some(state) = replay.take() else {
        return Err(err);
    };
    let fresh = (state.redial)().await?;
    up_done = state.up_eof;
    *lane = fresh;
    let mut no_replay = None;
    run_on_lane(
        shared,
        lane,
        app_r,
        app_w,
        gone,
        open,
        &state.buf,
        up_done,
        allow_raw,
        &mut up,
        &mut down,
        &mut no_replay,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_on_lane(
    shared: &Shared,
    lane: &mut Lane,
    app_r: &mut ReadHalf<DuplexStream>,
    app_w: &mut WriteHalf<DuplexStream>,
    gone: &CancellationToken,
    open: &[u8],
    initial: &[u8],
    mut up_done: bool,
    allow_raw: bool,
    up: &mut [u8],
    down: &mut [u8],
    replay: &mut Option<ReplayState>,
) -> io::Result<Outcome> {
    let can_raw = allow_raw && lane.conn.can_raw();
    let tls_state = StreamTlsState::new();
    let mut up_scan = if can_raw {
        RecScan::new(tls_state.clone(), true)
    } else {
        RecScan::dead(tls_state.clone())
    };
    let mut down_scan = if can_raw {
        RecScan::new(tls_state, false)
    } else {
        RecScan::dead(tls_state)
    };
    if can_raw && !initial.is_empty() {
        up_scan.feed(initial);
    }
    send_open(lane, open, initial, up_done).await?;

    let mut down_done = false;
    let mut raw_up = can_raw && lane.peer_raw && up_scan.is_ready();
    let mut hold: Vec<u8> = Vec::new();
    let mut hold_deadline: Option<TokioInstant> = None;
    let mut frames = Vec::with_capacity(MAX_BATCH + 2 * concord_miu::FRAME_HEAD);

    while !(up_done && down_done) {
        tokio::select! {
            () = gone.cancelled() => return Ok(Outcome::AppGone { up_done, down_done }),
            () = sleep_opt(hold_deadline), if !hold.is_empty() => {
                flush_hold(lane, &mut hold, &mut hold_deadline, &mut frames).await?;
            }
            read = app_r.read(up), if !up_done => match read {
                Ok(0) | Err(_) => {
                    up_done = true;
                    if let Some(state) = replay.as_mut() {
                        state.up_eof = true;
                    }
                    flush_hold(lane, &mut hold, &mut hold_deadline, &mut frames).await?;
                    send_unshaped(lane, end_frame(Kind::End)).await?;
                }
                Ok(n) => {
                    let chunk = up.get(..n).unwrap_or_default();
                    if let Some(state) = replay.as_mut()
                        && !state.record(chunk)
                    {
                        *replay = None;
                    }
                    if raw_up {
                        send_raw_batch(
                            lane,
                            &mut up_scan,
                            &mut hold,
                            &mut hold_deadline,
                            &mut frames,
                            chunk,
                        )
                        .await?;
                    } else {
                        if can_raw {
                            up_scan.feed(chunk);
                        }
                        frames.clear();
                        append_data(&mut frames, chunk);
                        send_packet(lane, &frames).await?;
                        if can_raw && lane.peer_raw && up_scan.is_ready() {
                            raw_up = true;
                        }
                    }
                }
            },
            read = lane.conn.read(down), if !down_done => {
                let n = read?;
                if n == 0 {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                lane.decoder.feed(down.get(..n).unwrap_or_default());
                match deliver(shared, lane, app_w, &mut down_scan, can_raw, replay).await? {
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

async fn sleep_opt(deadline: Option<TokioInstant>) {
    match deadline {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending::<()>().await,
    }
}

async fn flush_hold(
    lane: &mut Lane,
    hold: &mut Vec<u8>,
    deadline: &mut Option<TokioInstant>,
    frames: &mut Vec<u8>,
) -> io::Result<()> {
    *deadline = None;
    if hold.is_empty() {
        return Ok(());
    }
    frames.clear();
    append_data(frames, hold);
    hold.clear();
    send_unshaped(lane, std::mem::take(frames)).await
}

async fn send_raw_batch(
    lane: &mut Lane,
    scan: &mut RecScan,
    hold: &mut Vec<u8>,
    deadline: &mut Option<TokioInstant>,
    frames: &mut Vec<u8>,
    mut chunk: &[u8],
) -> io::Result<()> {
    if scan.is_lost() {
        flush_hold(lane, hold, deadline, frames).await?;
        return send_data_unshaped(lane, frames, chunk).await;
    }
    let cont = hold.is_empty() && !scan.at_boundary();
    let (first, mut last) = scan.walk(chunk);
    if scan.is_lost() {
        flush_hold(lane, hold, deadline, frames).await?;
        return send_data_unshaped(lane, frames, chunk).await;
    }
    if cont {
        let Some(first_end) = first else {
            return send_data_unshaped(lane, frames, chunk).await;
        };
        send_data_unshaped(lane, frames, chunk.get(..first_end).unwrap_or_default()).await?;
        chunk = chunk.get(first_end..).unwrap_or_default();
        last = last.and_then(|l| l.checked_sub(first_end));
    }
    if let Some(end) = last
        && end > 0
    {
        let whole_tail = chunk.get(..end).unwrap_or_default();
        chunk = chunk.get(end..).unwrap_or_default();
        *deadline = None;
        let total = hold.len() + whole_tail.len();
        if (RAW_MIN..=MAX_SEG).contains(&total) && lane.conn.can_raw() {
            let held = std::mem::take(hold);
            send_raw_segment(lane, &held, whole_tail).await?;
        } else {
            frames.clear();
            if !hold.is_empty() {
                append_data(frames, hold);
                hold.clear();
            }
            append_data(frames, whole_tail);
            send_unshaped(lane, std::mem::take(frames)).await?;
        }
    }
    if !chunk.is_empty() {
        if hold.is_empty() {
            *deadline = Some(TokioInstant::now() + HOLD_WAIT);
        }
        hold.extend_from_slice(chunk);
    }
    Ok(())
}

async fn send_data_unshaped(lane: &mut Lane, frames: &mut Vec<u8>, data: &[u8]) -> io::Result<()> {
    if data.is_empty() {
        return Ok(());
    }
    frames.clear();
    append_data(frames, data);
    send_unshaped(lane, std::mem::take(frames)).await
}

async fn send_raw_segment(lane: &mut Lane, head: &[u8], tail: &[u8]) -> io::Result<()> {
    let total = u32::try_from(head.len() + tail.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "miu: raw segment too large"))?;
    let header = lane.writer.raw_header(total, &mut rand::rng());
    lane.conn.write_all(&header).await?;
    lane.conn.flush().await?;
    let raw = lane
        .conn
        .raw_mut()
        .ok_or_else(|| io::Error::other("miu: lane has no raw socket"))?;
    if !head.is_empty() {
        raw.write_all(head).await?;
    }
    if !tail.is_empty() {
        raw.write_all(tail).await?;
    }
    raw.flush().await
}

/// Waits up to `FIRST_PAYLOAD_WAIT` for the application's opening bytes so they
/// leave in the same packet as OPEN, recording them if replay is armed.
async fn read_initial(
    app_r: &mut ReadHalf<DuplexStream>,
    up: &mut [u8],
    replay: &mut Option<ReplayState>,
) -> (usize, bool) {
    match tokio::time::timeout(FIRST_PAYLOAD_WAIT, app_r.read(up)).await {
        Ok(Ok(0) | Err(_)) => {
            if let Some(state) = replay.as_mut() {
                state.up_eof = true;
            }
            (0, true)
        }
        Ok(Ok(n)) => {
            if let Some(state) = replay.as_mut()
                && !state.record(up.get(..n).unwrap_or_default())
            {
                *replay = None;
            }
            (n, false)
        }
        Err(_) => (0, false),
    }
}

async fn send_open(lane: &mut Lane, open: &[u8], payload: &[u8], up_eof: bool) -> io::Result<()> {
    let mut frames = Vec::with_capacity(open.len() + payload.len() + 4 * concord_miu::FRAME_HEAD);
    append_frame(&mut frames, Kind::Open, open);
    if !payload.is_empty() {
        append_data(&mut frames, payload);
    }
    if up_eof {
        append_frame(&mut frames, Kind::End, &[]);
        return send_unshaped(lane, frames).await;
    }
    send_packet(lane, &frames).await
}

async fn deliver(
    shared: &Shared,
    lane: &mut Lane,
    app_w: &mut WriteHalf<DuplexStream>,
    down_scan: &mut RecScan,
    can_raw: bool,
    replay: &mut Option<ReplayState>,
) -> io::Result<Delivered> {
    loop {
        let raw_len = match lane.decoder.next_event().map_err(invalid)? {
            None => return Ok(Delivered::More),
            Some(Event::Data(chunk)) => {
                *replay = None;
                if can_raw {
                    down_scan.feed(chunk);
                }
                if app_w.write_all(chunk).await.is_err() {
                    return Ok(Delivered::AppGone);
                }
                None
            }
            Some(Event::Raw(n)) => {
                *replay = None;
                Some(n)
            }
            Some(Event::End) => {
                *replay = None;
                return Ok(Delivered::End);
            }
            Some(Event::ServerSettings { raw, idle }) => {
                lane.peer_raw = raw;
                lane.peer_idle = idle.and_then(|seconds| u64::try_from(seconds).ok());
                None
            }
            Some(Event::UpdatePadding(scheme)) => {
                lane.writer.set_scheme(scheme.clone());
                shared.base.store(Arc::new(Base {
                    scheme,
                    derived: false,
                }));
                None
            }
        };
        if let Some(n) = raw_len
            && !relay_raw_down(&mut lane.conn, app_w, n).await?
        {
            return Ok(Delivered::AppGone);
        }
    }
}

async fn relay_raw_down(
    conn: &mut super::pool::LaneConn,
    app_w: &mut WriteHalf<DuplexStream>,
    mut remaining: usize,
) -> io::Result<bool> {
    let raw = conn
        .raw_mut()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "miu: unexpected raw segment"))?;
    let mut buf = vec![0u8; remaining.min(MAX_BATCH)];
    while remaining > 0 {
        let want = remaining.min(buf.len());
        let slice = buf.get_mut(..want).unwrap_or_default();
        let n = raw.read(slice).await?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        remaining -= n;
        if app_w
            .write_all(buf.get(..n).unwrap_or_default())
            .await
            .is_err()
        {
            return Ok(false);
        }
    }
    Ok(true)
}

async fn discard_raw_down(
    conn: &mut super::pool::LaneConn,
    mut remaining: usize,
) -> io::Result<()> {
    let raw = conn
        .raw_mut()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "miu: unexpected raw segment"))?;
    let mut buf = vec![0u8; remaining.min(MAX_BATCH)];
    while remaining > 0 {
        let want = remaining.min(buf.len());
        let slice = buf.get_mut(..want).unwrap_or_default();
        let n = raw.read(slice).await?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        remaining -= n;
    }
    Ok(())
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
        loop {
            let raw_len = match lane.decoder.next_event().map_err(invalid)? {
                None => break,
                Some(Event::End) => return Ok(()),
                Some(Event::Data(_)) => None,
                Some(Event::Raw(n)) => Some(n),
                Some(Event::ServerSettings { raw, idle }) => {
                    lane.peer_raw = raw;
                    lane.peer_idle = idle.and_then(|seconds| u64::try_from(seconds).ok());
                    None
                }
                Some(Event::UpdatePadding(scheme)) => {
                    lane.writer.set_scheme(scheme.clone());
                    shared.base.store(Arc::new(Base {
                        scheme,
                        derived: false,
                    }));
                    None
                }
            };
            if let Some(n) = raw_len {
                discard_raw_down(&mut lane.conn, n).await?;
            }
        }
        let n = lane.conn.read(&mut buf).await?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        lane.decoder.feed(buf.get(..n).unwrap_or_default());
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
