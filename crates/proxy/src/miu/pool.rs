use std::sync::Mutex;
use std::time::{Duration, Instant};

use concord_common::BoxStream;
use concord_common::sync::lock;
use concord_miu::{Decoder, LaneWriter};
use rand::RngExt;

use super::{MAX_IDLE_LANES, PEER_IDLE_FLOOR, PEER_IDLE_MARGIN, WARM_LANE_IDLE, WARM_LANES};

/// One TLS connection to the server and what it has said and sent so far.
pub(super) struct Lane {
    pub(super) conn: BoxStream,
    pub(super) writer: LaneWriter,
    pub(super) decoder: Decoder,
    /// Seconds the server keeps the lane without a stream, from its settings.
    pub(super) peer_idle: Option<u64>,
    /// Spreads the lanes' idle times, as FlMeow's client does (`client.go:189`).
    pub(super) scale: f64,
}

impl Lane {
    pub(super) fn new(conn: BoxStream, writer: LaneWriter) -> Lane {
        Lane {
            conn,
            writer,
            decoder: Decoder::default(),
            peer_idle: None,
            scale: rand::rng().random_range(0.8..=1.0),
        }
    }

    /// How long the lane may stay pooled while `rank` lanes are newer than it.
    pub(super) fn ttl(&self, idle: Duration, rank: usize) -> Duration {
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

/// Lanes that have carried a stream and wait for the next one, newest last.
pub(super) struct Pool {
    idle: Mutex<Vec<(Lane, Instant)>>,
    lane_idle: Duration,
}

impl Pool {
    pub(super) fn new(lane_idle: Duration) -> Pool {
        Pool {
            idle: Mutex::new(Vec::new()),
            lane_idle,
        }
    }

    /// The most recently returned lane still within its time.
    pub(super) fn take(&self) -> Option<Lane> {
        let mut idle = lock(&self.idle);
        purge(&mut idle, self.lane_idle, Instant::now());
        idle.pop().map(|(lane, _)| lane)
    }

    pub(super) fn put(&self, lane: Lane) {
        let now = Instant::now();
        let mut idle = lock(&self.idle);
        if idle.len() >= MAX_IDLE_LANES {
            idle.remove(0);
        }
        idle.push((lane, now));
        purge(&mut idle, self.lane_idle, now);
    }

    pub(super) fn close_all(&self) {
        lock(&self.idle).clear();
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        lock(&self.idle).len()
    }
}

fn purge(idle: &mut Vec<(Lane, Instant)>, lane_idle: Duration, now: Instant) {
    let mut rank = idle.len();
    idle.retain(|(lane, since)| {
        rank -= 1;
        now.duration_since(*since) < lane.ttl(lane_idle, rank)
    });
}
