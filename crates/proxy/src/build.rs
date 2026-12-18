use std::io;
use std::sync::Arc;

use async_trait::async_trait;
use concord_common::outbound::Rematch;
use concord_common::packet::UdpTarget;
use concord_common::{
    Address, BoxStream, DialCx, Initiator, Network, Outbound, OutboundInfo, OutboundKind,
    PacketSession, UdpIp,
};
use concord_config::proxy::{ProxyDef, ProxyKind};
use concord_net::dial_tcp;

use crate::ctx::{BuildCtx, BuildError};
use crate::direct::{self, Direct};
use crate::dns::Dns;
use crate::node::Egress;
use crate::reject::Reject;

/// One arm per protocol module; a new protocol adds a module and a line here.
pub fn build_outbound(def: &ProxyDef, ctx: &BuildCtx) -> Result<Arc<dyn Outbound>, BuildError> {
    let outbound = build_kind(def, ctx)?;
    if outbound.info().kind == OutboundKind::Rematch {
        return Ok(outbound);
    }
    let outbound = match def.smux.as_ref().filter(|smux| smux.enabled) {
        Some(smux) => crate::smux::wrap(outbound, smux, &ctx.tasks)?,
        None => outbound,
    };
    Ok(maybe_wrap_tcp_ping(outbound, def))
}

fn supports_tcp_ping(kind: OutboundKind) -> bool {
    matches!(
        kind,
        OutboundKind::Shadowsocks
            | OutboundKind::ShadowsocksR
            | OutboundKind::Snell
            | OutboundKind::Socks5
            | OutboundKind::GostRelay
            | OutboundKind::Http
            | OutboundKind::Vmess
            | OutboundKind::Vless
            | OutboundKind::Trojan
            | OutboundKind::Ssh
            | OutboundKind::Mieru
            | OutboundKind::AnyTls
            | OutboundKind::Miu
            | OutboundKind::Naive
    )
}

fn parse_tcp_ping_addr(addr: &str) -> Option<Address> {
    let (host, port_str) = addr.rsplit_once(':')?;
    let port = port_str.parse::<u16>().ok().filter(|port| *port > 0)?;
    let bare = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host);
    if bare.is_empty() || (bare.contains(':') && !host.starts_with('[')) {
        return None;
    }
    Some(Address::new(host, port))
}

fn maybe_wrap_tcp_ping(outbound: Arc<dyn Outbound>, def: &ProxyDef) -> Arc<dyn Outbound> {
    if !def.common.dialer_proxy.is_empty() || !supports_tcp_ping(outbound.info().kind) {
        return outbound;
    }
    let Some(server) = parse_tcp_ping_addr(&outbound.info().addr) else {
        return outbound;
    };
    Arc::new(TcpPingOutbound {
        inner: outbound,
        egress: Egress::new(&def.name, &def.common),
        server,
    })
}

struct TcpPingOutbound {
    inner: Arc<dyn Outbound>,
    egress: Egress,
    server: Address,
}

#[async_trait]
impl Outbound for TcpPingOutbound {
    fn info(&self) -> &OutboundInfo {
        self.inner.info()
    }

    fn rematch(&self) -> Option<&Rematch> {
        self.inner.rematch()
    }

    async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        self.inner.connect(cx, dst).await
    }

    async fn associate(
        &self,
        cx: &DialCx<'_>,
        hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        self.inner.associate(cx, hint).await
    }

    async fn associate_target<'a>(
        &self,
        cx: &DialCx<'_>,
        target: UdpTarget<&'a Address>,
    ) -> io::Result<(Arc<dyn PacketSession>, UdpTarget<&'a Address>)> {
        self.inner.associate_target(cx, target).await
    }

    fn multi_destination_udp(&self) -> bool {
        self.inner.multi_destination_udp()
    }

    fn dials_here(&self, network: Network) -> bool {
        self.inner.dials_here(network)
    }

    fn reset_sessions(&self) {
        self.inner.reset_sessions();
    }

    fn link_changed(&self) {
        self.inner.link_changed();
    }

    async fn resolve_udp(&self, cx: &DialCx<'_>, host: &str) -> Option<io::Result<UdpIp>> {
        self.inner.resolve_udp(cx, host).await
    }

    async fn tcp_ping(&self, cx: &DialCx<'_>) -> Option<io::Result<()>> {
        if cx.env.mesh_policy(&self.server).is_some() {
            return None;
        }
        let proxy_cx = DialCx::new(cx.env, Initiator::Proxy, cx.deadline);
        let opts = self.egress.sock_opts(cx.env);
        Some(
            dial_tcp(&proxy_cx, &self.server, self.egress.version(), &opts)
                .await
                .map(|_| ()),
        )
    }
}

fn build_kind(def: &ProxyDef, ctx: &BuildCtx) -> Result<Arc<dyn Outbound>, BuildError> {
    match &def.kind {
        ProxyKind::Direct(_) => {
            let egress = Egress::new(&def.name, &def.common);
            Ok(Arc::new(Direct::new(
                direct::info_of(&egress),
                Some(egress),
                ctx.loopback.clone(),
                ctx.tasks.clone(),
            )))
        }
        ProxyKind::Reject(_) => Ok(Arc::new(Reject::new(&def.name, OutboundKind::Reject))),
        ProxyKind::Dns(_) => Ok(Arc::new(Dns::new(&def.name, ctx.tasks.clone()))),
        ProxyKind::Rematch(opts) => Ok(Arc::new(crate::rematch::Rematch::new(&def.name, opts))),
        ProxyKind::Socks5(opts) => crate::socks5::build(def, opts, ctx),
        ProxyKind::GostRelay(opts) => crate::gost_relay::build(def, opts, ctx),
        ProxyKind::Http(opts) => crate::http::build(def, opts, ctx),
        ProxyKind::Ss(opts) => crate::ss::build(def, opts, ctx),
        ProxyKind::Vmess(opts) => crate::vmess::build(def, opts, ctx),
        ProxyKind::Vless(opts) => crate::vless::build(def, opts, ctx),
        ProxyKind::Trojan(opts) => crate::trojan::build(def, opts, ctx),
        ProxyKind::Hysteria(opts) => crate::hysteria::build(def, opts, ctx),
        ProxyKind::Hysteria2(opts) => crate::hysteria2::build(def, opts, ctx),
        ProxyKind::Tuic(opts) => crate::tuic::build(def, opts, ctx),
        ProxyKind::AnyTls(opts) => crate::anytls::build(def, opts, ctx),
        ProxyKind::Miu(opts) => crate::miu::build(def, opts, ctx),
        ProxyKind::WireGuard(opts) => crate::wireguard::build(def, opts, ctx),
        ProxyKind::Masque(opts) => crate::masque::build(def, opts, ctx),
        ProxyKind::Naive(opts) => crate::naive::build(def, opts, ctx),
        ProxyKind::OpenVpn(opts) => crate::openvpn::build(def, opts, ctx),
        ProxyKind::Ssr(opts) => crate::ssr::build(def, opts, ctx),
        ProxyKind::Snell(opts) => crate::snell::build(def, opts, ctx),
        ProxyKind::Ssh(opts) => crate::ssh::build(def, opts, ctx),
        ProxyKind::ShadowQuic(opts) => crate::shadowquic::build(def, opts, ctx),
        ProxyKind::Mieru(opts) => crate::mieru::build(def, opts, ctx),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_ping_addr_parses_v4_v6_and_domain_and_rejects_port_zero() {
        assert!(parse_tcp_ping_addr("1.2.3.4:443").is_some());
        assert!(parse_tcp_ping_addr("[2001:db8::1]:8443").is_some());
        assert!(parse_tcp_ping_addr("node.example.com:443").is_some());
        assert!(parse_tcp_ping_addr("1.2.3.4:0").is_none());
        assert!(parse_tcp_ping_addr(":443").is_none());
        assert!(parse_tcp_ping_addr("no-port").is_none());
    }

    #[test]
    fn tcp_ping_kinds_exclude_udp_only_and_builtins() {
        assert!(supports_tcp_ping(OutboundKind::Miu));
        assert!(supports_tcp_ping(OutboundKind::Snell));
        assert!(supports_tcp_ping(OutboundKind::AnyTls));
        assert!(supports_tcp_ping(OutboundKind::Vless));
        assert!(!supports_tcp_ping(OutboundKind::Hysteria2));
        assert!(!supports_tcp_ping(OutboundKind::Tuic));
        assert!(!supports_tcp_ping(OutboundKind::WireGuard));
        assert!(!supports_tcp_ping(OutboundKind::Direct));
    }
}
