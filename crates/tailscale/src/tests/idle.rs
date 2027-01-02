//! The first packet after a quiet spell.

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use concord_common::mesh::MeshPath;
use serde_json::json;
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::time::Instant;
use tokio_util::sync::{CancellationToken, DropGuard};

use super::{Net, Running, deliver, peer, udp, within};
use crate::testing::FakeRelay;

const ALICE: &str = "100.64.0.1:40000";
const BOB: &str = "100.64.0.2:40000";
/// Less than a lost handshake takes to be sent again.
const AT_ONCE: Duration = Duration::from_secs(4);
const KEEP_ALIVE: u8 = 0x06;

/// Lets `seconds` pass on the nodes' clock in steps that keep every timer in order.
async fn quiet(relay: &FakeRelay, seconds: u64) {
    const STEP: u64 = 3;
    for step in 0..seconds / STEP {
        if step % 10 == 0 {
            relay.inject(KEEP_ALIVE, &[]);
        }
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(STEP)).await;
        tokio::time::resume();
        tokio::time::sleep(Duration::from_millis(3)).await;
    }
}

async fn first_packet(from: &Running, to: &mut Running, packet: &[u8]) -> Duration {
    let since = Instant::now();
    assert_eq!(from.send(packet), Some(1));
    within("the first packet", to.expect(packet)).await;
    since.elapsed()
}

#[expect(
    clippy::disallowed_methods,
    reason = "a loopback test socket is never protected"
)]
async fn loopback() -> io::Result<UdpSocket> {
    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await
}

#[derive(Clone, Copy, PartialEq)]
enum Way {
    Open { mapping: u32 },
    Cut,
}

/// The router between Alice and Bob: she reaches him at `addr`, and he sees her at a mapping.
struct Router {
    addr: SocketAddr,
    way: watch::Sender<Way>,
    _stop: DropGuard,
}

impl Router {
    async fn start(bob: SocketAddr) -> Self {
        let outside = Arc::new(loopback().await.unwrap());
        let addr = outside.local_addr().unwrap();
        let (way, mut now) = watch::channel(Way::Open { mapping: 0 });
        let stop = CancellationToken::new();
        let stopped = stop.clone();
        tokio::spawn(async move {
            let mut mapping = loopback().await.unwrap();
            let mut alice = None;
            let (mut out, mut back) = (vec![0; 2048], vec![0; 2048]);
            loop {
                let cut = *now.borrow() == Way::Cut;
                tokio::select! {
                    () = stopped.cancelled() => return,
                    _ = now.changed() => mapping = loopback().await.unwrap(),
                    Ok((len, from)) = outside.recv_from(&mut out) => {
                        alice = Some(from);
                        if !cut {
                            let _ = mapping.send_to(&out[..len], bob).await;
                        }
                    }
                    Ok((len, _)) = mapping.recv_from(&mut back) => {
                        if !cut && let Some(alice) = alice {
                            let _ = outside.send_to(&back[..len], alice).await;
                        }
                    }
                }
            }
        });
        Self {
            addr,
            way,
            _stop: stop.drop_guard(),
        }
    }
}

async fn path(from: &Running, to: &str) -> MeshPath {
    let to: SocketAddr = to.parse().unwrap();
    within("a ping", from.node.ping(to.ip()))
        .await
        .unwrap()
        .path
}

async fn until_direct(from: &Running, to: &str, addr: SocketAddr) {
    let direct = async {
        while path(from, to).await != MeshPath::Direct(addr.to_string()) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    within("the direct path", direct).await;
}

async fn direct_pair(net: &Net) -> (Running, Running, Router) {
    let (mut alice, mut bob) = (net.machine("alice"), net.machine("bob"));
    (alice.hears_udp, bob.hears_udp) = (true, true);
    let (a, b) = net.connect(&alice, &bob).await;
    let router = Router::start(SocketAddr::new(
        Ipv4Addr::LOCALHOST.into(),
        bob.env.udp_port(),
    ))
    .await;
    let mut there = peer(&net.device(&b.id()));
    there["Endpoints"] = json!([router.addr.to_string()]);
    net.control
        .set_peers(json!([peer(&net.device(&a.id())), there]));
    net.control.refresh();
    until_direct(&a, BOB, router.addr).await;
    (a, b, router)
}

#[tokio::test]
async fn the_first_packet_after_a_quiet_spell_arrives_though_the_direct_path_is_gone() {
    // The trust in the path has run out, and then the session too.
    for seconds in [60, 600] {
        let net = Net::start().await;
        let (mut a, mut b, router) = direct_pair(&net).await;
        deliver(&a, &mut b, &udp(ALICE, BOB, b"before")).await;
        quiet(&net.relay, seconds).await;

        router.way.send_replace(Way::Cut);
        let out = first_packet(&a, &mut b, &udp(ALICE, BOB, b"out")).await;
        let back = first_packet(&b, &mut a, &udp(BOB, ALICE, b"back")).await;
        assert!(out < AT_ONCE && back < AT_ONCE, "{out:?}, {back:?}");
        a.stop().await;
        b.stop().await;
    }
}

#[tokio::test]
async fn a_direct_path_comes_back_after_the_router_forgot_it() {
    let net = Net::start().await;
    let (mut a, mut b, router) = direct_pair(&net).await;
    deliver(&a, &mut b, &udp(ALICE, BOB, b"before")).await;
    quiet(&net.relay, 600).await;

    router.way.send_replace(Way::Open { mapping: 1 });
    let out = first_packet(&a, &mut b, &udp(ALICE, BOB, b"out")).await;
    let back = first_packet(&b, &mut a, &udp(BOB, ALICE, b"back")).await;
    until_direct(&a, BOB, router.addr).await;
    assert!(out < AT_ONCE && back < AT_ONCE, "{out:?}, {back:?}");
    a.stop().await;
    b.stop().await;
}

#[tokio::test]
async fn the_first_packet_reaches_a_relay_that_was_down_for_long() {
    let net = Net::start().await;
    let (alice, bob) = (net.machine("alice"), net.machine("bob"));
    let (a, mut b) = net.connect(&alice, &bob).await;
    deliver(&a, &mut b, &udp(ALICE, BOB, b"before")).await;
    alice.env.refuse("127.0.0.1");
    net.relay.drop_connections();
    quiet(&net.relay, 300).await;

    alice.env.unblock("127.0.0.1");
    let out = first_packet(&a, &mut b, &udp(ALICE, BOB, b"out")).await;
    assert!(out < AT_ONCE, "{out:?}");
    a.stop().await;
    b.stop().await;
}
