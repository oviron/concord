use super::*;

/// Windows fails the receive of a datagram longer than the buffer; elsewhere it is cut short.
#[tokio::test]
async fn a_datagram_longer_than_the_buffer_leaves_the_sessions_open() {
    let pattern = plain_pattern();
    let mut peer = Peer::new(&pattern).await;
    let (_underlay, mut stream) = client(&peer, pattern, 5).await;
    let reading = tokio::spawn(async move {
        stream.handshake().await.unwrap();
        let mut got = [0; 4];
        stream.read_exact(&mut got).await.unwrap();
        got
    });
    open(&mut peer, 5).await;
    peer.send(&[0xc3; 4000]).await;
    peer.send(&peer.data(meta::DATA_S2C, 5, 1, 1, b"pong"))
        .await;
    let got = tokio::time::timeout(Duration::from_secs(5), reading)
        .await
        .expect("the session is read within 5 s of the long datagram");
    assert_eq!(&got.unwrap(), b"pong");
}
