//! What a client sends first, read before its connection is decrypted or left to the tunnel.

use std::time::Duration;

use concord_common::Undecrypted;
use concord_common::http_text::opens_http1;
use concord_common::intercept::{InterceptFlow, ModuleName, SERVER_NAME_WAIT};
use tokio::time::{Instant, timeout, timeout_at};

use super::HEAD_WAIT;
use crate::clienthello::{
    ClientHello, HelloError, MAX_OPENING_LEN, Peeker, RECORD_TYPE_HANDSHAKE, peek_client_hello,
};

const FIRST_BYTE_WAIT: Duration = Duration::from_secs(5);

pub(super) enum Sniffed {
    /// A TLS record, whose ClientHello is due by the deadline.
    Tls(Instant),
    Http,
    Other(Option<Undecrypted>),
}

/// False for a failed read, which is left to whoever reads next.
pub(super) async fn is_silent(peeker: &mut Peeker, listed: bool, flow: &InterceptFlow) -> bool {
    // A client that said nothing to the read for modules was waited for longer than this already.
    let wait = if flow.module_name == ModuleName::Missing {
        Duration::ZERO
    } else {
        SERVER_NAME_WAIT
    };
    let first = async {
        if listed {
            peeker.fill(1).await
        } else {
            peeker.read_ahead().await
        }
    };
    let read = timeout(wait, first).await;
    if peeker.buf.is_empty() {
        peeker.buf = Vec::new();
    }
    read.is_err()
}

/// What a connection's first bytes begin: a TLS record, an HTTP request, or neither.
pub(super) async fn sniff(peeker: &mut Peeker) -> Sniffed {
    match timeout(FIRST_BYTE_WAIT, peeker.fill(1)).await {
        Ok(Ok(())) => {}
        Ok(Err(_)) => return Sniffed::Other(None),
        Err(_) => return Sniffed::Other(Some(Undecrypted::Silent)),
    }
    let deadline = Instant::now() + HEAD_WAIT;
    if peeker.buf.first() == Some(&RECORD_TYPE_HANDSHAKE) {
        return Sniffed::Tls(deadline);
    }
    let request = async {
        let mut passed = 0;
        loop {
            match opens_http1(&peeker.buf, &mut passed) {
                Some(true) if !peeker.buf.starts_with(b"CONNECT ") => return Sniffed::Http,
                None if peeker.buf.len() < MAX_OPENING_LEN => {}
                _ => return Sniffed::Other(Some(Undecrypted::Foreign)),
            }
            if peeker.read_more().await.is_err() {
                return Sniffed::Other(None);
            }
        }
    };
    timeout_at(deadline, request)
        .await
        .unwrap_or(Sniffed::Other(Some(Undecrypted::Silent)))
}

pub(super) async fn read_hello(
    peeker: &mut Peeker,
    served: &[&str],
    deadline: Instant,
) -> Result<ClientHello<'static>, Undecrypted> {
    match timeout_at(deadline, peek_client_hello(peeker, served)).await {
        Ok(Ok(hello)) => Ok(hello),
        Ok(Err(HelloError::NotClientHello | HelloError::Io(_))) => Err(Undecrypted::Malformed),
        Err(_) => Err(Undecrypted::Silent),
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::engine::ALPN_HTTP1;

    fn peeker() -> (tokio::io::DuplexStream, Peeker) {
        let (far, near) = tokio::io::duplex(1 << 16);
        (far, Peeker::new(Box::new(near), Vec::new()))
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_first_byte_and_a_slow_hello_are_still_read() {
        let wire = crate::engine_tests::hello("slow.example.test", &["http/1.1"]);
        let (mut far, mut peeker) = peeker();
        let writer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(4900)).await;
            far.write_all(wire.get(..1).unwrap()).await.unwrap();
            tokio::time::sleep(Duration::from_secs(9)).await;
            far.write_all(wire.get(1..).unwrap()).await.unwrap();
            far
        });
        let Sniffed::Tls(deadline) = sniff(&mut peeker).await else {
            panic!("the first byte was not read");
        };
        let hello = read_hello(&mut peeker, &[ALPN_HTTP1], deadline).await;
        assert_eq!(hello.unwrap().server_name, "slow.example.test");
        drop(writer.await.unwrap());
    }

    #[tokio::test(start_paused = true)]
    async fn a_silent_client_is_given_up_on_after_five_seconds() {
        let (_far, mut peeker) = peeker();
        let started = Instant::now();
        assert!(matches!(sniff(&mut peeker).await, Sniffed::Other(_)));
        assert_eq!(started.elapsed(), Duration::from_secs(5));
    }

    #[tokio::test]
    async fn a_request_is_taken_whatever_its_method() {
        let wire = b"PROPFIND /dav/ HTTP/1.1\r\nHost: example.test\r\n\r\n";
        let (mut far, mut peeker) = peeker();
        far.write_all(wire).await.unwrap();
        assert!(matches!(sniff(&mut peeker).await, Sniffed::Http));
        drop(far);
        let mut replayed = Vec::new();
        peeker
            .into_replay()
            .read_to_end(&mut replayed)
            .await
            .unwrap();
        assert_eq!(replayed, wire);
    }

    #[tokio::test(start_paused = true)]
    async fn bytes_no_request_starts_with_are_relayed_at_once() {
        for wire in [
            &b"\x00\x01"[..],
            b"SSH-2.0-OpenSSH_9.9\r\n",
            b"CONNECT example.test:443 HTTP/1.1\r\n",
            b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
        ] {
            let (mut far, mut peeker) = peeker();
            far.write_all(wire).await.unwrap();
            let started = Instant::now();
            assert!(matches!(sniff(&mut peeker).await, Sniffed::Other(_)));
            assert_eq!(started.elapsed(), Duration::ZERO, "{wire:?}");
        }
        let (mut far, mut peeker) = peeker();
        far.write_all(b"GET").await.unwrap();
        let started = Instant::now();
        assert!(matches!(sniff(&mut peeker).await, Sniffed::Other(_)));
        assert_eq!(
            started.elapsed(),
            Duration::from_secs(10),
            "a method still arriving"
        );
    }
}
