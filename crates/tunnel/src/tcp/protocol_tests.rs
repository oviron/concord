use std::io;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use concord_common::packet::PacketSession;
use concord_common::{
    Address, BoxStream, DialCx, FlowMeta, InboundInfo, InboundKind, IpVersion, Network, Outbound,
    OutboundInfo, OutboundKind, TunnelMode,
};
use tokio::io::AsyncWriteExt;
use tokio::time::{Instant, sleep_until};

use super::{FIRST_BYTES_WINDOW, dial_reading_first_bytes};
use crate::flow::FlowState;
use crate::runtime::LiveOptions;
use crate::sniff::{Dispatcher, DispatcherConfig};
use crate::udp::tests::inner;
use crate::udp::tests::lifecycle::{profile_of, test_runtime_with_profile};

/// What the timer's millisecond ticks may add.
const TICKS: Duration = Duration::from_millis(5);
const HTTPS_ONLY: [&str; 2] = ["NOT,((PROTOCOL,HTTPS)),REJECT", "MATCH,DIRECT"];
const HELLO: [&[u8]; 2] = [&[0x16, 3, 1], &[0, 0x80, 1, 0, 0]];

/// Connects at once.
struct Node(OutboundInfo);

#[async_trait::async_trait]
impl Outbound for Node {
    fn info(&self) -> &OutboundInfo {
        &self.0
    }

    async fn connect(&self, _cx: &DialCx<'_>, _dst: &Address) -> io::Result<BoxStream> {
        Ok(Box::new(tokio::io::duplex(64).0))
    }

    async fn associate(
        &self,
        _cx: &DialCx<'_>,
        _hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

struct Opened {
    target: String,
    head: Bytes,
    after: Duration,
    flow: FlowState,
}

/// Dials for a client of `port` that says each of `says` that long after connecting.
async fn opened(rules: &[&str], port: u16, answering: bool, says: &[(Duration, &[u8])]) -> Opened {
    let (tunnel, inner) = inner();
    let node = Arc::new(Node(OutboundInfo {
        name: Arc::from("DIRECT"),
        kind: OutboundKind::Direct,
        addr: Arc::from(""),
        udp: false,
        provider: None,
        ip_version: IpVersion::Dual,
    }));
    let runtime = test_runtime_with_profile(
        &tunnel,
        &inner,
        node,
        Dispatcher::new(DispatcherConfig::default()),
        profile_of(&format!("rules: {rules:?}")),
    );
    tunnel.set_live(LiveOptions {
        mode: TunnelMode::Rule,
        ..Default::default()
    });
    let mut flow = FlowState::new(FlowMeta {
        dscp: 0,
        network: Network::Tcp,
        inbound: InboundInfo::new(InboundKind::Socks5),
        src: "10.0.0.1:40000".parse().unwrap(),
        dst: Address::new("192.0.2.1", port),
    });
    let (mut client, far) = tokio::io::duplex(4096);
    let mut stream: BoxStream = Box::new(far);
    let mut head = Bytes::new();
    let started = Instant::now();
    let speaking = async {
        for (at, bytes) in says {
            sleep_until(started + *at).await;
            client.write_all(bytes).await.unwrap();
        }
        std::future::pending::<()>().await;
    };
    let until = started + FIRST_BYTES_WINDOW;
    let dialed = tokio::select! {
        dialed = dial_reading_first_bytes(
            &inner, &runtime, &mut flow, &mut stream, &mut head, until, answering,
        ) => dialed,
        () = speaking => unreachable!(),
    };
    let after = started.elapsed();
    let Ok((_, decision, _)) = dialed else {
        panic!("the dial failed");
    };
    Opened {
        target: decision.target,
        head,
        after,
        flow,
    }
}

fn assert_took(opened: &Opened, want: Duration, what: &str) {
    let after = opened.after;
    assert!((want..want + TICKS).contains(&after), "{what}: {after:?}");
}

#[tokio::test(start_paused = true)]
async fn a_protocol_rule_waits_until_the_client_tells_and_no_longer_than_the_window() {
    let (first, second) = (Duration::from_millis(50), Duration::from_millis(80));
    for answering in [false, true] {
        let says = [(first, HELLO[0]), (second, HELLO[1])];
        let tls = opened(&HTTPS_ONLY, 443, answering, &says).await;
        assert_eq!(tls.target, "DIRECT", "answering {answering}");
        assert_eq!(tls.head, HELLO.concat(), "answering {answering}");
        assert_took(&tls, second, "a ClientHello in two parts");

        let request: &[u8] = b"GET / HTTP/1.1\r\n";
        let http = opened(&HTTPS_ONLY, 443, answering, &[(first, request)]).await;
        assert_eq!(http.target, "REJECT", "answering {answering}");
        assert_eq!(http.head, request, "answering {answering}");
        assert_took(&http, first, "an HTTP request");

        let silent = opened(&HTTPS_ONLY, 22, answering, &[]).await;
        assert_eq!(silent.target, "DIRECT", "answering {answering}");
        assert!(silent.head.is_empty(), "answering {answering}");
        assert_took(&silent, FIRST_BYTES_WINDOW, "a server that speaks first");
    }
}

#[tokio::test(start_paused = true)]
async fn a_protocol_rule_does_not_wait_on_a_mail_port() {
    for port in [25, 110, 143, 465, 587, 993, 995] {
        for answering in [false, true] {
            let mail = opened(&HTTPS_ONLY, port, answering, &[]).await;
            assert_eq!(mail.target, "DIRECT", "port {port}, answering {answering}");
            assert_took(&mail, Duration::ZERO, "a mail port");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn without_a_protocol_rule_to_read_for_no_client_is_waited_on_or_classified() {
    for rule in [
        "DOMAIN,a.test,REJECT",
        "PROTOCOL,UDP,REJECT",
        "PROTOCOL,QUIC,REJECT",
    ] {
        for answering in [false, true] {
            let plain = opened(&[rule, "MATCH,DIRECT"], 443, answering, &[]).await;
            assert_eq!(plain.target, "DIRECT", "{rule}");
            assert_took(&plain, Duration::ZERO, rule);
            assert!(plain.flow.opening.is_none(), "{rule}");
            assert!(plain.flow.protocol.is_none(), "{rule}");
        }
    }
}
