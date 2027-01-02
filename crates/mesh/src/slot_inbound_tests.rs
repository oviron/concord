use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use super::super::tests::stub_tunnel;
use super::super::{
    Close, DirReceipts, ExitReason, GenerationEnv, SlotEvent, StartLease, StartRequest,
    TailnetSlot, TunnelUpdate,
};
use crate::launch::Attempt;
use crate::tailnet::Tailnet;
use crate::testing::{AdmissionProbe, Tracked, test_env};
use crate::tunnel::Tunnel;
use concord_common::mesh::{HttpsPermit, MeshLogin};
use concord_common::{
    Address, BoxStream, FlowHandler, FlowMeta, InboundInfo, InboundKind, Network, UdpFlow,
    UdpPayload, UdpReply,
};
use concord_tailscale::Certificate;
use concord_tailscale::testing::served;
use concord_tls::{TlsConnector, TlsOptions, TrustStore};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, duplex};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

const NAME: &str = "alice.fake.test";
const HOUR: Duration = Duration::from_secs(3600);
const TO: u16 = 9191;

struct Rig {
    tracked: Tracked,
    slot: TailnetSlot,
    probe: Arc<AdmissionProbe>,
    tunnel: Arc<Tunnel>,
}

impl Rig {
    fn starting() -> Self {
        let tracked = Tracked::new();
        let slot = TailnetSlot::for_test(
            Tailnet::ephemeral(),
            PathBuf::new(),
            DirReceipts::default(),
            tracked.tasks.clone(),
        );
        let (attempt, _tasks) = Attempt::new(&tracked.tasks);
        let _ = slot.apply(SlotEvent::Start(StartRequest {
            attempt,
            gen_env: GenerationEnv::new(test_env()),
            lease: StartLease::Current,
        }));
        let tunnel = stub_tunnel(&tracked.tasks, &tracked.tasks.child_token());
        Rig {
            tracked,
            slot,
            probe: Arc::default(),
            tunnel,
        }
    }

    fn ready_with(udp: &[u16]) -> Self {
        let rig = Self::starting();
        rig.commit(udp);
        rig.ready(0);
        assert_eq!(rig.probe.open(), udp.len());
        rig
    }

    fn commit(&self, udp: &[u16]) {
        self.slot.set_inbound(Some(self.probe.inbound(udp)));
    }

    fn tunnel_to(&self, target_ver: u64, update: TunnelUpdate) {
        let _ = self.slot.apply(SlotEvent::Tunnel {
            generation: 1,
            target_ver,
            update,
        });
    }

    fn ready(&self, target_ver: u64) {
        self.tunnel_to(target_ver, TunnelUpdate::Ready(self.tunnel.clone()));
    }

    fn commit_tcp(&self, tcp: &[u16]) {
        let mut inbound = self.probe.inbound(&[]);
        inbound.ports.tcp = tcp.iter().copied().collect();
        self.slot.set_inbound(Some(inbound));
    }

    fn permit(&self, name: &str) {
        let permit = HttpsPermit {
            name: name.into(),
            to: TO,
            protected: true,
        };
        self.slot.permit_https(Some(permit));
    }

    fn certify(&self, left: Duration) {
        let certificate = Certificate {
            served: Some(served(NAME, left)),
            ..Certificate::default()
        };
        self.slot.set_certificate(1, certificate);
    }

    fn has_https(&self) -> bool {
        self.slot.lock_state().inbound.https.open.is_some()
    }
}

#[tokio::test]
async fn a_table_waits_for_the_stack_to_be_ready() {
    let rig = Rig::starting();
    rig.commit(&[53]);
    assert_eq!(rig.probe.opened(), 0);
    rig.ready(0);
    assert_eq!(rig.probe.open(), 1);
}

#[tokio::test]
async fn a_slot_without_a_table_admits_nothing() {
    let rig = Rig::starting();
    rig.ready(0);
    assert_eq!(rig.probe.opened(), 0);
}

#[tokio::test]
async fn a_cleared_target_has_revoked_by_the_time_it_is_applied() {
    let rig = Rig::ready_with(&[53]);
    rig.tunnel_to(1, TunnelUpdate::Cleared);
    assert_eq!(rig.probe.open(), 0);
    rig.ready(1);
    assert_eq!(rig.probe.open(), 1);
}

#[tokio::test]
async fn a_login_target_has_revoked_by_the_time_it_is_applied() {
    let rig = Rig::ready_with(&[53]);
    rig.tunnel_to(
        1,
        TunnelUpdate::NeedsLogin(MeshLogin::Ready("https://login.example".into())),
    );
    assert_eq!(rig.probe.open(), 0);
}

#[tokio::test]
async fn a_rejected_target_revokes_nothing() {
    let rig = Rig::ready_with(&[53]);
    rig.tunnel_to(0, TunnelUpdate::Cleared);
    assert_eq!(rig.probe.open(), 1);
}

#[tokio::test]
async fn closing_a_slot_revokes_before_it_returns() {
    let rig = Rig::ready_with(&[53]);
    let closed = rig.slot.close(Close::Stopped);
    assert_eq!(rig.probe.open(), 0);
    closed.run();
}

#[tokio::test]
async fn a_failed_attempt_revokes_before_the_event_returns() {
    let rig = Rig::ready_with(&[53]);
    let _ = rig.slot.apply(SlotEvent::Fail {
        generation: 1,
        reason: ExitReason::NodeFailed("watch".into()),
    });
    assert_eq!(rig.probe.open(), 0);
}

#[tokio::test]
async fn a_ready_that_comes_after_the_close_admits_nothing() {
    let rig = Rig::starting();
    rig.commit(&[53]);
    rig.slot.close(Close::Stopped).run();
    rig.ready(0);
    assert_eq!(rig.probe.opened(), 0);
}

#[tokio::test]
async fn a_ready_for_an_older_target_admits_nothing() {
    let rig = Rig::starting();
    rig.commit(&[53]);
    rig.tunnel_to(2, TunnelUpdate::Cleared);
    rig.ready(1);
    assert_eq!(rig.probe.opened(), 0);
}

#[tokio::test]
async fn a_new_table_changes_only_the_ports_that_differ() {
    let rig = Rig::ready_with(&[53, 123]);
    rig.commit(&[53, 5353]);
    assert_eq!((rig.probe.opened(), rig.probe.open()), (3, 2));
    rig.commit(&[53, 5353]);
    assert_eq!(rig.probe.opened(), 3);
    rig.commit(&[]);
    assert_eq!(rig.probe.open(), 0);
}

#[tokio::test]
async fn withdrawing_the_table_revokes_and_a_later_ready_admits_nothing() {
    let rig = Rig::ready_with(&[53]);
    rig.slot.set_inbound(None);
    assert_eq!(rig.probe.open(), 0);
    rig.ready(0);
    assert_eq!(rig.probe.opened(), 1);
}

#[tokio::test]
async fn a_stack_that_replaces_the_ready_one_takes_its_entries() {
    let rig = Rig::ready_with(&[53]);
    let next = stub_tunnel(&rig.tracked.tasks, &rig.tracked.tasks.child_token());
    rig.tunnel_to(0, TunnelUpdate::Ready(next));
    assert_eq!((rig.probe.opened(), rig.probe.open()), (2, 1));
}

#[tokio::test]
async fn port_443_is_open_only_while_permit_certificate_and_table_all_allow_it() {
    let rig = Rig::starting();
    rig.commit_tcp(&[]);
    rig.ready(0);
    assert!(!rig.has_https());
    rig.permit(NAME);
    assert!(!rig.has_https());
    rig.certify(HOUR);
    assert!(rig.has_https());

    rig.slot.permit_https(None);
    assert!(!rig.has_https(), "a permit taken back");
    rig.permit("bob.fake.test");
    assert!(!rig.has_https(), "a permit for another name");
    rig.permit(NAME);
    assert!(rig.has_https());

    rig.commit_tcp(&[TO, 443]);
    assert!(!rig.has_https(), "a port 443 of the user's own");
    rig.commit_tcp(&[]);
    assert!(rig.has_https(), "without the port itself");

    rig.certify(Duration::ZERO);
    assert!(!rig.has_https(), "a certificate that ended");
    rig.certify(HOUR);
    assert!(rig.has_https());
    rig.slot.set_certificate(1, Certificate::default());
    assert!(!rig.has_https(), "a certificate taken out of use");
}

#[tokio::test]
async fn port_443_leads_to_no_port_the_core_listens_on() {
    let rig = Rig::starting();
    let commit = |own_ports: &[u16]| {
        let mut inbound = rig.probe.inbound(&[]);
        inbound.own_ports = own_ports.iter().copied().collect();
        rig.slot.set_inbound(Some(inbound));
    };
    commit(&[TO]);
    rig.ready(0);
    rig.certify(HOUR);
    rig.permit(NAME);
    assert!(!rig.has_https(), "permitted after the config");
    commit(&[7890]);
    assert!(rig.has_https());
    rig.slot.set_own_ports([7890, TO].into());
    assert!(!rig.has_https(), "taken by a listener later");
    rig.slot.set_own_ports([7890].into());
    assert!(rig.has_https());
    commit(&[TO]);
    assert!(!rig.has_https(), "taken by the next config");
}

#[tokio::test]
async fn port_443_closes_with_the_node_and_with_a_logout() {
    let rig = Rig::starting();
    rig.commit_tcp(&[]);
    rig.ready(0);
    rig.permit(NAME);
    rig.certify(HOUR);
    assert!(rig.has_https());
    rig.tunnel_to(1, TunnelUpdate::Cleared);
    assert!(!rig.has_https(), "a tunnel that went");
    rig.ready(1);
    assert!(rig.has_https());
    rig.slot.set_inbound(None);
    assert!(!rig.has_https(), "a logout");
}

/// Tells of each stream it is to relay from a socket of the device's own.
struct Relay(mpsc::UnboundedSender<(Address, BoxStream)>);

impl FlowHandler for Relay {
    fn handle_tcp(&self, _: FlowMeta, _: BoxStream) {}

    fn handle_udp(&self, _: UdpFlow<'_>, _: UdpPayload<'_>, _: &Arc<dyn UdpReply>) {}

    fn handle_tcp_fixed(&self, meta: FlowMeta, stream: BoxStream, _: CancellationToken) {
        let _ = self.0.send((meta.dst, stream));
    }
}

#[tokio::test]
async fn port_443_leads_to_the_permitted_port_by_tls_alone() {
    let rig = Rig::starting();
    rig.commit_tcp(&[]);
    rig.ready(0);
    rig.permit(NAME);
    rig.certify(HOUR);
    let door = rig.slot.lock_state().inbound.https.open.clone().unwrap();
    let (told, mut relayed) = mpsc::unbounded_channel();
    let relay: Arc<dyn FlowHandler> = Arc::new(Relay(told));
    let front = door.front(&relay, &rig.tracked.tasks).unwrap();
    let visit = || {
        let (client, far) = duplex(1 << 16);
        let meta = FlowMeta {
            network: Network::Tcp,
            inbound: InboundInfo::new(InboundKind::Tailscale),
            src: "100.64.0.2:50000".parse().unwrap(),
            dst: Address::Socket("100.64.0.1:443".parse().unwrap()),
            dscp: 0,
        };
        front.handle_tcp_fixed(meta, Box::new(far), CancellationToken::new());
        client
    };

    let mut plain = visit();
    plain.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
    let mut answer = Vec::new();
    // The end of the connection comes as an error or as nothing more to read.
    let _ = plain.read_to_end(&mut answer).await;
    assert!(!answer.starts_with(b"HTTP"));
    assert!(relayed.try_recv().is_err());

    let options = TlsOptions {
        skip_cert_verify: true,
        ..TlsOptions::default()
    };
    let connector = TlsConnector::new(options, TrustStore::new(&[], Vec::new())).unwrap();
    let mut client = connector.connect(Box::new(visit()), NAME).await.unwrap();
    client.write_all(b"ping").await.unwrap();
    client.flush().await.unwrap();
    let relaying = tokio::time::timeout(Duration::from_secs(10), relayed.recv());
    let (to, mut stream) = relaying.await.expect("a relayed stream").unwrap();
    assert_eq!(to.port(), TO);
    let mut got = [0; 4];
    stream.read_exact(&mut got).await.unwrap();
    assert_eq!(&got, b"ping");
}
