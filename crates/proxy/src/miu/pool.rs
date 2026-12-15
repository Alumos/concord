use std::io;
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use concord_common::BoxStream;
use concord_common::sync::lock;
use concord_miu::{Decoder, LaneWriter};
use concord_tls::TlsConn;
use rand::RngExt;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::{
    LANE_BURST_WINDOW, MAX_IDLE_LANES, PEER_IDLE_FLOOR, PEER_IDLE_MARGIN, PREAUTH_TTL,
    WARM_LANE_IDLE, WARM_LANES,
};

pub(super) enum LaneConn {
    Tls(TlsConn),
    #[cfg(test)]
    Plain {
        io: BoxStream,
        raw: Option<BoxStream>,
    },
}

impl LaneConn {
    pub(super) fn can_raw(&self) -> bool {
        match self {
            LaneConn::Tls(TlsConn::Record(_) | TlsConn::Tls13(_)) => true,
            LaneConn::Tls(_) => false,
            #[cfg(test)]
            LaneConn::Plain { raw, .. } => raw.is_some(),
        }
    }

    pub(super) fn raw_mut(&mut self) -> Option<&mut BoxStream> {
        match self {
            LaneConn::Tls(tls @ (TlsConn::Record(_) | TlsConn::Tls13(_))) => Some(tls.raw_mut()),
            LaneConn::Tls(_) => None,
            #[cfg(test)]
            LaneConn::Plain { raw, .. } => raw.as_mut(),
        }
    }
}

impl AsyncRead for LaneConn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            LaneConn::Tls(tls) => Pin::new(tls).poll_read(cx, buf),
            #[cfg(test)]
            LaneConn::Plain { io, .. } => Pin::new(io).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for LaneConn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            LaneConn::Tls(tls) => Pin::new(tls).poll_write(cx, buf),
            #[cfg(test)]
            LaneConn::Plain { io, .. } => Pin::new(io).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            LaneConn::Tls(tls) => Pin::new(tls).poll_flush(cx),
            #[cfg(test)]
            LaneConn::Plain { io, .. } => Pin::new(io).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            LaneConn::Tls(tls) => Pin::new(tls).poll_shutdown(cx),
            #[cfg(test)]
            LaneConn::Plain { io, .. } => Pin::new(io).poll_shutdown(cx),
        }
    }
}

/// One TLS connection to the server and what it has said and sent so far.
pub(super) struct Lane {
    pub(super) conn: LaneConn,
    pub(super) writer: LaneWriter,
    pub(super) decoder: Decoder,
    /// Seconds the server keeps the lane without a stream, from its settings.
    pub(super) peer_idle: Option<u64>,
    /// Whether the server advertised `raw=1` in ServerSettings.
    pub(super) peer_raw: bool,
    /// Spreads the lanes' idle times, as FlMeow's client does (`client.go:189`).
    pub(super) scale: f64,
    /// Whether this lane has already carried a stream (pre-warmed lanes start unused).
    pub(super) used: bool,
}

impl Lane {
    pub(super) fn new(conn: LaneConn, writer: LaneWriter) -> Lane {
        Lane {
            conn,
            writer,
            decoder: Decoder::default(),
            peer_idle: None,
            peer_raw: false,
            scale: rand::rng().random_range(0.8..=1.0),
            used: false,
        }
    }

    /// How long the lane may stay pooled while `rank` lanes are newer than it.
    pub(super) fn ttl(&self, idle: Duration, rank: usize) -> Duration {
        if !self.used {
            return PREAUTH_TTL.mul_f64(self.scale);
        }
        let mut ttl = idle;
        if rank < WARM_LANES && ttl < WARM_LANE_IDLE {
            ttl = WARM_LANE_IDLE;
        }
        if let Some(peer) = self.peer_idle.map(Duration::from_secs)
            && peer > PEER_IDLE_FLOOR
            && peer - PEER_IDLE_MARGIN < ttl
        {
            ttl = peer - PEER_IDLE_MARGIN;
        }
        ttl.mul_f64(self.scale)
    }
}

struct PoolState {
    idle: Vec<(Lane, Instant)>,
    pending: usize,
    last_open: Option<Instant>,
}

/// Lanes that have carried a stream or were pre-warmed and wait for the next one, newest last.
pub(super) struct Pool {
    state: Mutex<PoolState>,
    lane_idle: Duration,
    min_idle: usize,
}

impl Pool {
    pub(super) fn new(lane_idle: Duration, min_idle: usize) -> Pool {
        Pool {
            state: Mutex::new(PoolState {
                idle: Vec::new(),
                pending: 0,
                last_open: None,
            }),
            lane_idle,
            min_idle: min_idle.min(MAX_IDLE_LANES),
        }
    }

    /// The most recently returned lane still within its time.
    pub(super) fn take(&self) -> Option<Lane> {
        let mut state = lock(&self.state);
        purge(&mut state.idle, self.lane_idle, Instant::now());
        state.idle.pop().map(|(lane, _)| lane)
    }

    pub(super) fn put(&self, lane: Lane) {
        let now = Instant::now();
        let mut state = lock(&self.state);
        if state.idle.len() >= MAX_IDLE_LANES {
            state.idle.remove(0);
        }
        state.idle.push((lane, now));
        purge(&mut state.idle, self.lane_idle, now);
    }

    /// Records a stream open and returns how many pre-warm dials should start in the background.
    pub(super) fn note_open(&self) -> usize {
        self.note_open_at(Instant::now())
    }

    pub(super) fn note_open_at(&self, now: Instant) -> usize {
        let mut state = lock(&self.state);
        let burst = state
            .last_open
            .is_some_and(|prev| now.saturating_duration_since(prev) <= LANE_BURST_WINDOW);
        state.last_open = Some(now);
        if !burst || self.min_idle == 0 {
            return 0;
        }
        purge(&mut state.idle, self.lane_idle, now);
        let need = self
            .min_idle
            .saturating_sub(state.idle.len() + state.pending);
        state.pending += need;
        need
    }

    pub(super) fn finish_prewarm(&self, lane: Option<Lane>) {
        let now = Instant::now();
        let mut state = lock(&self.state);
        state.pending = state.pending.saturating_sub(1);
        if let Some(lane) = lane {
            if state.idle.len() >= MAX_IDLE_LANES {
                state.idle.remove(0);
            }
            state.idle.push((lane, now));
            purge(&mut state.idle, self.lane_idle, now);
        }
    }

    pub(super) fn close_all(&self) {
        lock(&self.state).idle.clear();
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        lock(&self.state).idle.len()
    }
}

fn purge(idle: &mut Vec<(Lane, Instant)>, lane_idle: Duration, now: Instant) {
    let mut rank = idle.len();
    idle.retain(|(lane, since)| {
        rank -= 1;
        now.saturating_duration_since(*since) < lane.ttl(lane_idle, rank)
    });
}
