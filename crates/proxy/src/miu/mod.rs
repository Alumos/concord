//! FlMeow's Miu v2 outbound: streams over a pool of TLS lanes, one stream per lane
//! at a time, shaped by `concord-miu`. Raw segments (Phase 2) are not offered.

mod pool;
mod pump;
mod stream;
#[cfg(test)]
mod tests;

use std::io;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use async_trait::async_trait;
use concord_common::{
    Address, BoxStream, DialCx, Outbound, OutboundInfo, OutboundKind, PacketSession, Tasks,
};
use concord_config::proxy::{MiuOpts, ProxyDef};
use concord_miu::{LaneWriter, MAX_BATCH, Scheme};
use rand::RngExt;
use tokio_util::sync::CancellationToken;

use self::pool::{Lane, Pool};
use self::pump::Shared;
use self::stream::MiuStream;
use crate::addr_codec::SOCKS;
use crate::ctx::{BuildCtx, BuildError};
use crate::link::simple_link;
use crate::node::Link;
use crate::uot;

const UOT_VERSION: u8 = 2;
const LANE_IDLE: Duration = Duration::from_secs(30);
const WARM_LANE_IDLE: Duration = Duration::from_secs(120);
const WARM_LANES: usize = 8;
const MAX_IDLE_LANES: usize = 32;
const PEER_IDLE_FLOOR: Duration = Duration::from_secs(10);
const PEER_IDLE_MARGIN: Duration = Duration::from_secs(5);
const FIRST_PAYLOAD_WAIT: Duration = Duration::from_millis(10);
const ABORT_DRAIN: Duration = Duration::from_secs(3);

/// The scheme new lanes start from. `derived` while it is the PSK's own, so each
/// lane draws one of its own from that family.
struct Base {
    scheme: Scheme,
    derived: bool,
}

struct Miu {
    info: OutboundInfo,
    link: Link,
    token: [u8; 32],
    shared: Shared,
    tasks: Tasks,
}

impl Miu {
    async fn dial(&self, cx: &DialCx<'_>) -> io::Result<Lane> {
        let conn = self.link.open(cx).await?;
        let base = self.shared.base.load_full();
        let mut rng = rand::rng();
        let scheme = if base.derived {
            let nonce: [u8; 16] = rng.random();
            concord_miu::derive_lane_scheme(&self.token, &nonce)
                .unwrap_or_else(|_| base.scheme.clone())
        } else {
            base.scheme.clone()
        };
        let writer = LaneWriter::client(&self.token, &base.scheme, scheme, false, &mut rng);
        Ok(Lane::new(conn, writer))
    }

    async fn open(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        let mut open = Vec::new();
        SOCKS.write(dst, &mut open)?;
        let pooled = cx.barred().is_none();
        let lane = match pooled.then(|| self.shared.pool.take()).flatten() {
            Some(lane) => lane,
            None => self.dial(cx).await?,
        };
        let (app, pipe) = tokio::io::duplex(MAX_BATCH);
        let gone = CancellationToken::new();
        self.tasks.spawn(pump::run(
            self.shared.clone(),
            lane,
            pipe,
            gone.clone(),
            open,
            pooled,
        ));
        Ok(Box::new(MiuStream::new(app, gone)))
    }
}

#[async_trait]
impl Outbound for Miu {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        self.open(cx, dst).await
    }

    async fn associate(
        &self,
        cx: &DialCx<'_>,
        hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        let stream = self.open(cx, &uot::destination(UOT_VERSION)).await?;
        uot::session(stream, UOT_VERSION, hint, &self.tasks)
    }

    fn reset_sessions(&self) {
        self.shared.pool.close_all();
    }
}

fn base_scheme(opts: &MiuOpts, token: &[u8; 32]) -> Result<Base, BuildError> {
    if opts.padding_scheme.is_empty() {
        let scheme =
            concord_miu::derive_scheme(token).map_err(|e| BuildError::invalid(e.to_string()))?;
        return Ok(Base {
            scheme,
            derived: true,
        });
    }
    let text = opts.padding_scheme.join("\n");
    let scheme = Scheme::parse(text.as_bytes())
        .ok_or_else(|| BuildError::invalid("miu: bad padding scheme"))?;
    Ok(Base {
        scheme,
        derived: false,
    })
}

pub(crate) fn build(
    def: &ProxyDef,
    opts: &MiuOpts,
    ctx: &BuildCtx,
) -> Result<Arc<dyn Outbound>, BuildError> {
    let token =
        concord_miu::psk_token(&opts.psk).map_err(|e| BuildError::invalid(e.to_string()))?;
    let base = base_scheme(opts, &token)?;
    let mut tls = opts.tls.clone();
    tls.enabled = true;
    let link = simple_link(def, &opts.server, opts.port, &tls, ctx)?;
    let lane_idle = match opts.idle_session_timeout {
        0 => LANE_IDLE,
        seconds => Duration::from_secs(u64::from(seconds)),
    };
    Ok(Arc::new(Miu {
        info: link
            .egress
            .info(OutboundKind::Miu, &opts.server, opts.port, def.common.udp),
        link,
        token,
        shared: Shared::new(Pool::new(lane_idle), base),
        tasks: ctx.tasks.clone(),
    }))
}
