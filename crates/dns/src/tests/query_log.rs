use std::io;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use concord_common::sync::lock;
use concord_common::{CoreEvent, EventSink, HostResolver, Initiator, IpVersion};
use concord_config::hosts::HostsConfig;
use tracing::Level;

use super::support::{answer_with, config, deps, serve_udp};
use crate::Resolver;

struct NoSubscriber;

impl EventSink for NoSubscriber {
    fn enabled(&self) -> bool {
        false
    }

    fn publish(&self, _event: CoreEvent) {}
}

#[derive(Clone, Default)]
pub(super) struct Logged(pub(super) Arc<Mutex<Vec<u8>>>);

impl io::Write for Logged {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        lock(&self.0).extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// What a core nobody subscribes to logs of one name asked twice, and its upstream.
async fn asked_twice(level: Level) -> (String, String) {
    let server = serve_udp(answer_with(Ipv4Addr::new(10, 0, 0, 1)), Duration::ZERO).await;
    let mut deps = deps(&Arc::default());
    deps.events = Arc::new(NoSubscriber);
    let config = config(&[server.udp_url()]);
    let resolver = Resolver::new(&config, &HostsConfig::default(), deps).unwrap();
    let logged = Logged::default();
    let writer = logged.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(level)
        .with_writer(move || writer.clone())
        .finish();
    // With one subscriber alive, a callsite another thread reaches first is cached as unwanted.
    let _other = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
    let _logging = tracing::subscriber::set_default(subscriber);
    for _ in 0..2 {
        resolver
            .lookup("one.test", IpVersion::Ipv4, Initiator::App)
            .await
            .unwrap();
    }
    let text = String::from_utf8(lock(&logged.0).clone()).unwrap();
    (text, server.udp_url())
}

#[tokio::test]
async fn at_debug_level_alone_a_query_names_its_upstream_and_a_cache_hit() {
    let (text, upstream) = asked_twice(Level::DEBUG).await;
    let answer = format!("one.test --> [10.0.0.1] A NOERROR from {upstream} (");
    let lines: Vec<_> = text.lines().filter(|line| line.contains("[DNS]")).collect();
    assert_eq!(lines.len(), 2, "{text}");
    assert!(lines[0].contains(&format!("[DNS] {answer}")), "{text}");
    assert!(
        lines[1].contains(&format!("[DNS] cache hit {answer}")),
        "{text}"
    );

    let (text, _) = asked_twice(Level::INFO).await;
    assert!(!text.contains("[DNS]"), "{text}");
}
