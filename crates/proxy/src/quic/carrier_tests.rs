//! What a node over a `dialer-proxy` logs when the session that carries it ends.
#![allow(clippy::unwrap_used, reason = "assertions on a loopback connection")]

use std::sync::Arc;
use std::time::Duration;

use concord_common::{DialCx, Initiator};
use concord_config::proxy::CommonOpts;
use concord_quic::QuicConn;

use super::tests::loopback_link;
use crate::node::Egress;
use crate::testing::{Cut, LoopbackHop, Tracked, capture_errors, quic_server, test_env_with};
use crate::util::lock;

const DRAINED: Duration = Duration::from_secs(5);

struct Dialed {
    conn: QuicConn,
    carrier: Arc<Cut>,
    tracked: Tracked,
}

async fn dialed() -> Dialed {
    let hop = LoopbackHop::default();
    let carrier = hop.cut.clone();
    let env = test_env_with(Arc::new(hop));
    let (server, port) = quic_server(b"h3", |socket| socket);
    tokio::spawn(async move {
        let conn = server.accept().await.unwrap().await.unwrap();
        conn.closed().await;
    });
    let tracked = Tracked::new();
    let mut link = loopback_link(port, None, tracked.tasks.clone());
    let common = CommonOpts {
        dialer_proxy: "hop".to_string(),
        ..Default::default()
    };
    link.egress = Egress::new("q", &common);
    let cx = DialCx::new(&env, Initiator::Other, None);
    let conn = link.connect(&cx).await.unwrap();
    Dialed {
        conn,
        carrier,
        tracked,
    }
}

#[tokio::test]
async fn a_carrier_that_ends_under_a_closed_connection_is_no_error() {
    let _other = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
    let (errors, _guard) = capture_errors();
    let dialed = dialed().await;
    drop(dialed.conn);
    dialed.carrier.set();
    assert!(dialed.tracked.ended_within(DRAINED).await);
    assert!(lock(&errors).is_empty(), "{:?}", lock(&errors));
}

#[tokio::test]
async fn a_carrier_that_ends_under_a_running_connection_is_logged() {
    let _other = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
    let (errors, _guard) = capture_errors();
    let dialed = dialed().await;
    dialed.carrier.set();
    let closed = tokio::time::timeout(DRAINED, dialed.conn.conn.closed()).await;
    assert!(closed.is_ok(), "the connection outlived its carrier");
    let errors = lock(&errors);
    assert!(
        errors.iter().any(|err| err == "I/O error: broken pipe"),
        "{errors:?}"
    );
}
