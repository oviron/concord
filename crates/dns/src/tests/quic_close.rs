use std::io;
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use concord_common::sync::lock;
use concord_common::waiters::Ticket;
use concord_common::{Address, BoxStream, Initiator, PacketBuf, PacketSession, Tasks};
use concord_config::hosts::HostsConfig;
use hickory_proto::rr::RecordType;
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};
use tokio_util::task::TaskTracker;

use super::query_log::Logged;
use super::support::{UdpDialer, answer_with, config, deps, serve_h3, serve_quic};
use crate::{Resolver, UpstreamDialer, UpstreamLookup, UpstreamTunnel};

/// An outbound whose UDP sessions fail once `ended`.
struct EndingNode {
    udp: Arc<UdpDialer>,
    ended: CancellationToken,
}

impl UpstreamTunnel for EndingNode {
    fn begin(self: Arc<Self>, _: concord_common::FlowProtocol) -> Arc<dyn UpstreamDialer> {
        self
    }
}

#[async_trait::async_trait]
impl UpstreamDialer for EndingNode {
    fn knows(&self, via: &str) -> bool {
        self.udp.knows(via)
    }

    async fn connect(
        &self,
        via: &str,
        target: &Address,
        lookup: &dyn UpstreamLookup,
    ) -> io::Result<BoxStream> {
        self.udp.connect(via, target, lookup).await
    }

    async fn bind_udp(&self, via: &str, target: &Address) -> io::Result<Arc<dyn PacketSession>> {
        Ok(Arc::new(Ending {
            inner: self.udp.bind_udp(via, target).await?,
            ended: Mutex::new(Box::pin(self.ended.clone().cancelled_owned())),
        }))
    }
}

struct Ending {
    inner: Arc<dyn PacketSession>,
    ended: Mutex<Pin<Box<WaitForCancellationFutureOwned>>>,
}

impl Ending {
    fn check(&self, cx: &mut Context<'_>) -> io::Result<()> {
        match lock(&self.ended).as_mut().poll(cx) {
            Poll::Ready(()) => Err(io::ErrorKind::BrokenPipe.into()),
            Poll::Pending => Ok(()),
        }
    }
}

impl PacketSession for Ending {
    fn poll_send_with(
        &self,
        cx: &mut Context<'_>,
        ticket: Option<&mut Ticket>,
        pkt: &mut PacketBuf,
        dst: &Address,
    ) -> Poll<io::Result<()>> {
        self.inner.poll_send_with(cx, ticket, pkt, dst)
    }

    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut PacketBuf) -> Poll<io::Result<Address>> {
        self.check(cx)?;
        self.inner.poll_recv(cx, buf)
    }
}

#[tokio::test]
async fn a_reset_connection_whose_outbound_ends_is_no_error() {
    for protocol in ["doq", "h3"] {
        let handler = answer_with(Ipv4Addr::new(10, 0, 2, 1));
        let url = match protocol {
            "doq" => {
                let addr = serve_quic(handler).await.addr;
                format!("quic://{addr}#node&skip-cert-verify=true")
            }
            _ => {
                let addr = serve_h3(handler).await.addr;
                format!("https://{addr}/dns-query#node&skip-cert-verify=true&h3=true")
            }
        };
        let node = Arc::new(EndingNode {
            udp: UdpDialer::new(&["node"]),
            ended: CancellationToken::new(),
        });
        let tracker = TaskTracker::new();
        let mut deps = deps(&Arc::default());
        deps.dialer = Arc::downgrade(&node) as Weak<dyn UpstreamTunnel>;
        deps.tasks = Tasks::current(tracker.clone(), CancellationToken::new());
        let resolver = Resolver::new(&config(&[url]), &HostsConfig::default(), deps).unwrap();

        let logged = Logged::default();
        let writer = logged.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::ERROR)
            .with_writer(move || writer.clone())
            .finish();
        let _other = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
        let _logging = tracing::subscriber::set_default(subscriber);
        let query = crate::msg::build_query("reset.test", RecordType::A).unwrap();
        resolver.exchange(&query, Initiator::App).await.unwrap();

        resolver.reset_connections();
        node.ended.cancel();
        drop(resolver);
        tracker.close();
        tokio::time::timeout(Duration::from_secs(5), tracker.wait())
            .await
            .expect("the connection never ended");
        let text = String::from_utf8(lock(&logged.0).clone()).unwrap();
        assert!(text.is_empty(), "{protocol}: {text}");
    }
}
