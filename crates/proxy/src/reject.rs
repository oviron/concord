use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use async_trait::async_trait;
use concord_common::{
    Address, BoxStream, DialCx, Outbound, OutboundInfo, OutboundKind, PacketBuf, PacketSession,
    Stream, UdpIp,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{Instant, Sleep, sleep_until};

const DROP_TIME: Duration = Duration::from_secs(60);

pub(crate) struct Reject {
    info: OutboundInfo,
    drop: bool,
}

impl Reject {
    pub(crate) fn new(name: &str, kind: OutboundKind) -> Self {
        Reject {
            info: crate::direct::info(name, kind),
            drop: kind == OutboundKind::RejectDrop,
        }
    }
}

#[async_trait]
impl Outbound for Reject {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    async fn connect(&self, _cx: &DialCx<'_>, _dst: &Address) -> io::Result<BoxStream> {
        Ok(Box::new(Closed {
            delay: self
                .drop
                .then(|| Box::pin(sleep_until(Instant::now() + DROP_TIME))),
            client_left: false,
        }))
    }

    async fn associate(
        &self,
        _cx: &DialCx<'_>,
        _hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        Ok(Arc::new(Blackhole))
    }

    async fn resolve_udp(&self, _cx: &DialCx<'_>, _host: &str) -> Option<io::Result<UdpIp>> {
        Some(Ok(IpAddr::V4(Ipv4Addr::UNSPECIFIED).into()))
    }
}

/// Ends at once, and for `REJECT-DROP` only after `DROP_TIME`, so the client sees a hang. Until
/// then writes are discarded, not left pending: a relay that waits to write stops reading the
/// client and would not see it leave.
struct Closed {
    delay: Option<Pin<Box<Sleep>>>,
    client_left: bool,
}

impl Closed {
    fn holds(&self) -> bool {
        self.delay
            .as_ref()
            .is_some_and(|delay| delay.deadline() > Instant::now())
    }
}

impl AsyncRead for Closed {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match &mut this.delay {
            Some(delay) if !this.client_left => {
                ready!(delay.as_mut().poll(cx));
                Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()))
            }
            _ => Poll::Ready(Ok(())),
        }
    }
}

impl AsyncWrite for Closed {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(if self.holds() {
            Ok(data.len())
        } else {
            Err(io::ErrorKind::UnexpectedEof.into())
        })
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.holds()
            && let Some(delay) = &mut this.delay
        {
            this.client_left = true;
            // Wakes a reader on another task.
            delay.as_mut().reset(Instant::now());
        }
        Poll::Ready(Ok(()))
    }
}

impl Stream for Closed {
    concord_common::stream_policy!(default: read_requirements, write_requirements, poll_read_buffer, poll_write_buffer, tcp, peer_addr, needs_handshake, direct, into_tcp, into_split, write_closed);
}

struct Blackhole;

impl PacketSession for Blackhole {
    fn poll_send_with(
        &self,
        _cx: &mut Context<'_>,
        _ticket: Option<&mut concord_common::waiters::Ticket>,
        _pkt: &mut PacketBuf,
        _dst: &Address,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_recv(&self, _cx: &mut Context<'_>, _buf: &mut PacketBuf) -> Poll<io::Result<Address>> {
        Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()))
    }
}

#[cfg(test)]
mod tests {
    use concord_common::{Initiator, send_packet};
    use concord_net::{Meter, RelayOutcome, relay};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
    use tokio::task::JoinHandle;
    use tokio::time::timeout;
    use tokio_util::sync::CancellationToken;

    use super::*;
    use crate::testing::test_env;

    const SOON: Duration = Duration::from_secs(1);

    struct Unmetered;

    impl Meter for Unmetered {
        fn on_upload(&self, _bytes: u64) {}
        fn on_download(&self, _bytes: u64) {}
    }

    async fn dropped() -> BoxStream {
        let env = test_env();
        let cx = DialCx::new(&env, Initiator::Other, None);
        let drop = Reject::new("REJECT-DROP", OutboundKind::RejectDrop);
        let dst = Address::new("a.test", 80);
        drop.connect(&cx, &dst).await.unwrap()
    }

    async fn relayed_client() -> (DuplexStream, JoinHandle<RelayOutcome>) {
        let (mut client, near) = duplex(64);
        let remote = dropped().await;
        let relaying = tokio::spawn(async move {
            relay(
                Box::new(near),
                remote,
                &Unmetered,
                &CancellationToken::new(),
            )
            .await
        });
        // Longer than the pipe holds, so that it returns only once the relay has read some.
        timeout(SOON, client.write_all(&[b'x'; 100]))
            .await
            .expect("the relay stopped reading")
            .unwrap();
        (client, relaying)
    }

    #[tokio::test]
    async fn reject_reads_eof_and_refuses_writes() {
        let env = test_env();
        let cx = DialCx::new(&env, Initiator::Other, None);
        let reject = Reject::new("REJECT", OutboundKind::Reject);
        let mut stream = reject
            .connect(&cx, &Address::new("a.test", 80))
            .await
            .unwrap();
        assert!(stream.write_all(b"x").await.is_err());
        let mut buf = [0u8; 1];
        assert_eq!(stream.read(&mut buf).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn reject_halves_read_eof_and_refuse_writes() {
        let env = test_env();
        let cx = DialCx::new(&env, Initiator::Other, None);
        let reject = Reject::new("REJECT", OutboundKind::Reject);
        let stream = reject
            .connect(&cx, &Address::new("a.test", 80))
            .await
            .unwrap();
        let (mut read, mut write) = stream.into_split();
        assert!(write.write_all(b"x").await.is_err());
        assert!(write.shutdown().await.is_ok());
        let mut buf = [0u8; 1];
        assert_eq!(read.read(&mut buf).await.unwrap(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn reject_drop_hangs_before_it_ends() {
        let mut stream = dropped().await;
        let mut buf = [0u8; 1];
        let early = timeout(DROP_TIME - SOON, stream.read(&mut buf)).await;
        assert!(early.is_err());
        let end = timeout(2 * SOON, stream.read(&mut buf)).await;
        assert!(end.expect("held past its time").is_err());
    }

    #[tokio::test(start_paused = true)]
    async fn reject_drop_holds_a_client_that_speaks_first_until_its_time_is_up() {
        let (mut client, relaying) = relayed_client().await;
        let mut buf = [0u8; 1];
        let early = timeout(DROP_TIME - 2 * SOON, client.read(&mut buf)).await;
        assert!(early.is_err(), "cut off early: {early:?}");
        let end = timeout(3 * SOON, relaying).await;
        end.expect("held past its time").unwrap();
        assert_eq!(client.read(&mut buf).await.unwrap(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn reject_drop_lets_go_of_a_client_that_leaves_after_it_spoke() {
        let (client, relaying) = relayed_client().await;
        drop(client);
        let end = timeout(SOON, relaying).await;
        end.expect("held after the client left").unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn reject_drop_halves_end_together() {
        let (mut read, mut write) = dropped().await.into_split();
        write.write_all(b"x").await.unwrap();
        let mut buf = [0u8; 1];
        let early = timeout(DROP_TIME - SOON, read.read(&mut buf)).await;
        assert!(early.is_err());
        write.write_all(b"x").await.unwrap();
        let end = timeout(2 * SOON, read.read(&mut buf)).await;
        assert!(end.expect("held past its time").is_err());
        assert!(write.write_all(b"x").await.is_err());

        let (mut read, mut write) = dropped().await.into_split();
        let reading = tokio::spawn(async move { read.read(&mut [0u8; 1]).await });
        tokio::task::yield_now().await;
        write.shutdown().await.unwrap();
        let end = timeout(SOON, reading).await;
        assert_eq!(end.expect("the reader was not woken").unwrap().unwrap(), 0);
    }

    #[tokio::test]
    async fn reject_resolves_udp_names_without_a_lookup() {
        let env = test_env();
        let cx = DialCx::new(&env, Initiator::Other, None);
        for kind in [
            OutboundKind::Reject,
            OutboundKind::RejectDrop,
            OutboundKind::PassRule,
        ] {
            let reject = Reject::new("R", kind);
            let ip = reject.resolve_udp(&cx, "a.test").await.unwrap().unwrap();
            assert_eq!(ip.addr, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        }
    }

    #[tokio::test]
    async fn reject_udp_swallows_packets() {
        let env = test_env();
        let cx = DialCx::new(&env, Initiator::Other, None);
        let reject = Reject::new("REJECT", OutboundKind::Reject);
        let session = reject
            .associate(&cx, &Address::new("a.test", 53))
            .await
            .unwrap();
        let mut packet = PacketBuf::from_slice(b"hello");
        send_packet(session.as_ref(), &mut packet, &Address::new("a.test", 53))
            .await
            .unwrap();
        assert!(concord_common::recv_packet(session.as_ref()).await.is_err());
    }
}
