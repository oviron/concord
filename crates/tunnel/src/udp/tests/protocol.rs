use concord_common::TunnelMode;

use super::lifecycle::{GateOutbound, profile_of, test_runtime_with_profile};
use super::*;
use crate::runtime::LiveOptions;
use crate::sniff::testdata::QUIC_NGINX;
use crate::sniff::{Dispatcher, DispatcherConfig};

/// Which of the rules routed a flow that opens with `payload`.
async fn matched(payload: &[u8]) -> Option<usize> {
    let (tunnel, inner) = inner();
    let runtime = test_runtime_with_profile(
        &tunnel,
        &inner,
        GateOutbound::arc(false, []),
        Dispatcher::new(DispatcherConfig::default()),
        profile_of("rules: ['PROTOCOL,QUIC,DIRECT', 'PROTOCOL,STUN,DIRECT', 'MATCH,DIRECT']"),
    );
    runtime.program.set_stats_enabled(true);
    tunnel.set_live(LiveOptions {
        mode: TunnelMode::Rule,
        ..Default::default()
    });
    let inbound = InboundInfo::new(InboundKind::Socks5);
    let flow = UdpFlow {
        inbound: &inbound,
        src: source(),
        conn: 0,
        dst: Address::new("192.0.2.1", 3478),
        dscp: 0,
    };
    let reply: Arc<dyn UdpReply> = Arc::new(Client::default());
    handle(&inner, flow, UdpPayload::Borrowed(payload), &reply);
    sleep(QUIC_WAIT * 2).await;
    let rules = runtime.program.rules_activity();
    rules.iter().position(|rule| rule.hit_count > 0)
}

#[tokio::test(start_paused = true)]
async fn a_first_datagram_tells_quic_from_stun_from_neither() {
    let quic = hex::decode(QUIC_NGINX[0]).unwrap();
    assert_eq!(matched(&quic).await, Some(0));

    let mut stun = vec![0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42];
    stun.extend_from_slice(&[7; 12]);
    assert_eq!(matched(&stun).await, Some(1));
    assert_eq!(matched(&stun[..19]).await, Some(2), "a cut header");
    stun[4] = 0;
    assert_eq!(matched(&stun).await, Some(2), "no magic cookie");
}
