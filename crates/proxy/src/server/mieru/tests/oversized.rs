use super::*;

/// Windows fails the receive of a datagram longer than the buffer; elsewhere it is cut short.
#[tokio::test]
async fn a_datagram_longer_than_the_buffer_leaves_the_listener_serving() {
    let cfg = server_cfg(MieruTransport::Udp, &[("alice", "pw-alice")], "", false, 0);
    let Some(OnUdp::Endpoint(endpoint)) = build(&cfg, &Arc::new(Replays::default())).unwrap().udp
    else {
        panic!("expected OnUdp::Endpoint");
    };
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let local = socket.local_addr().unwrap();
    let tasks = crate::testing::test_tasks();
    let cx = Arc::new(InboundCx {
        name: "mieru-udp-oversized".into(),
        special: None,
        handler: Arc::new(EchoHandler::default()),
        tasks: tasks.clone(),
    });
    let (_running, serve) = endpoint.start(socket, cx.clone(), cx).unwrap();
    let _stopped = crate::server::spawn_udp(serve, &tasks);

    let client = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    client.send_to(&[0xc3; 4000], local).await.unwrap();
    send_open(&client, local, &user_cipher("alice", "pw-alice"), 7).await;
    let mut answer = [0; 2048];
    tokio::time::timeout(Duration::from_secs(5), client.recv(&mut answer))
        .await
        .expect("the listener answers within 5 s of the long datagram")
        .unwrap();
}
