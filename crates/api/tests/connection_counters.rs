#![allow(
    clippy::disallowed_methods,
    reason = "the peers here stand for the outside world, not the core's own sockets"
)]

use std::net::Ipv4Addr;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use concord_api::{Control, ControlOptions, ControlService, Delivery, EventBus, EventStream};
use concord_engine::{Engine, EngineConfig, EventCapacities, HostProfile};
use concord_platform::NativePlatform;
use concord_proto::types::*;
use concord_test_support::{eventually, port_to_bind_later, tcp_echo};
use futures_util::StreamExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

const PATIENCE: Duration = Duration::from_secs(20);

struct Rig {
    control: Arc<Control>,
    engine: Arc<Engine>,
    proxy: u16,
    target: u16,
    _home: tempfile::TempDir,
}

type Watch = concord_api::Subscription<ConnectionSnapshot, ConnectionDelta>;

impl Rig {
    async fn new(connections: usize) -> Rig {
        let home = tempfile::tempdir().unwrap();
        let bus = EventBus::with_capacities(EventCapacities {
            connections: NonZeroUsize::new(connections).unwrap(),
            ..EventCapacities::default()
        });
        let engine = Engine::new(EngineConfig {
            sink: bus.clone(),
            host: HostProfile::native(),
            platform: Arc::new(NativePlatform::new()),
        });
        let control = Control::new(engine.clone(), bus, ControlOptions::default());
        control
            .core_init(CoreInitParams {
                home: home.path().to_str().unwrap().to_string(),
                sdk_int: None,
            })
            .await
            .unwrap();
        let proxy = port_to_bind_later();
        let config = home.path().join("config.yaml");
        let text = format!("mixed-port: {proxy}\nrules:\n  - MATCH,DIRECT\n");
        std::fs::write(&config, text).unwrap();
        control
            .config_apply(ConfigApplyParams {
                source: ApplySource::Whole {
                    sha256: None,
                    path: config.to_str().unwrap().to_string(),
                    setup: Default::default(),
                },
                generation: None,
                keep_on_reject: false,
            })
            .await
            .unwrap();
        control.engine_start(Default::default()).await.unwrap();
        Rig {
            control,
            engine,
            proxy,
            target: tcp_echo().await.port(),
            _home: home,
        }
    }

    async fn watch(&self, counters_only: bool) -> Watch {
        self.control
            .connection_watch(ConnectionWatchParams {
                counters_only,
                ..Default::default()
            })
            .await
            .unwrap()
    }

    async fn open(&self) -> TcpStream {
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, self.proxy))
            .await
            .unwrap();
        let target = self.target;
        stream
            .write_all(format!("CONNECT 127.0.0.1:{target} HTTP/1.1\r\n\r\n").as_bytes())
            .await
            .unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(stream.read_u8().await.unwrap());
        }
        assert!(head.starts_with(b"HTTP/1.1 200"));
        stream
    }

    /// Returns once the core has counted `sum` bytes each way over all open connections.
    async fn counted(&self, sum: u64) {
        let all = || {
            let records = self.control.connection_records();
            let infos = records.iter().map(|it| concord_api::connection_info(it));
            infos.fold((0, 0), |(up, down), it| {
                (up + it.upload, down + it.download)
            })
        };
        assert!(eventually(|| all() == (sum, sum)).await, "{:?}", all());
    }
}

async fn echo(stream: &mut TcpStream, text: &[u8]) {
    stream.write_all(text).await.unwrap();
    let mut back = vec![0; text.len()];
    stream.read_exact(&mut back).await.unwrap();
}

fn totals(counters: &[ConnectionCounter]) -> Vec<(u64, u64, u64)> {
    let mut totals: Vec<_> = counters
        .iter()
        .map(|it| (it.id, it.upload, it.download))
        .collect();
    totals.sort_unstable();
    totals
}

fn listed(connections: &[ConnectionInfo]) -> Vec<(u64, u64, u64)> {
    let mut totals: Vec<_> = connections
        .iter()
        .map(|it| (it.id, it.upload, it.download))
        .collect();
    totals.sort_unstable();
    totals
}

async fn next(events: &mut EventStream<ConnectionDelta>) -> ConnectionDelta {
    match timeout(PATIENCE, events.next()).await {
        Ok(Some(Delivery::Event { data, .. })) => data,
        other => panic!("no change came: {:?}", other.map(|it| it.is_some())),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_counters_only_watch_has_the_totals_of_the_whole_one_and_no_connection() {
    let rig = Rig::new(4096).await;
    let mut first = rig.open().await;
    echo(&mut first, b"ping").await;
    rig.counted(4).await;

    let (mut whole, mut counting) = (rig.watch(false).await, rig.watch(true).await);
    let (rows, counts) = (
        whole.snapshot.take().unwrap(),
        counting.snapshot.take().unwrap(),
    );
    assert!(counts.connections.is_empty(), "{counts:?}");
    assert!(rows.counters.is_empty(), "{rows:?}");
    assert_eq!(totals(&counts.counters), listed(&rows.connections));
    let known = rows.connections[0].id;
    assert_eq!(totals(&counts.counters), [(known, 4, 4)]);

    let mut second = rig.open().await;
    echo(&mut second, b"ping-pong").await;
    rig.counted(4 + 9).await;
    let (row, count) = (
        next(&mut whole.events).await,
        next(&mut counting.events).await,
    );
    let id = row.opened[0].id;
    assert_eq!(listed(&row.opened), [(id, 9, 9)]);
    assert!(count.opened.is_empty(), "{count:?}");
    assert!(totals(&count.counters).contains(&(id, 9, 9)), "{count:?}");

    echo(&mut first, b"more").await;
    drop((first, second));
    for (watch, ends) in [(&mut whole, true), (&mut counting, false)] {
        let (mut closed, mut last) = (Vec::new(), Vec::new());
        while closed.len() < 2 {
            let delta = next(&mut watch.events).await;
            assert!(delta.opened.is_empty(), "{delta:?}");
            assert_eq!(delta.ended.len(), if ends { delta.closed.len() } else { 0 });
            let finals = totals(&delta.counters).into_iter();
            last.extend(finals.filter(|it| delta.closed.contains(&it.0)));
            closed.extend(delta.closed);
        }
        last.sort_unstable();
        assert_eq!(last, [(known, 8, 8), (id, 9, 9)]);
    }
    rig.control.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_counters_only_watch_past_its_queue_starts_over_with_every_total() {
    let rig = Rig::new(8).await;
    let mut watch = rig.watch(true).await;
    let mut held = Vec::new();
    for _ in 0..9 {
        let mut stream = rig.open().await;
        echo(&mut stream, b"ping").await;
        held.push(stream);
    }
    rig.counted(9 * 4).await;
    assert!(eventually(|| rig.engine.connection_count() == 9).await);
    let told = timeout(PATIENCE, watch.events.next()).await.unwrap();
    assert!(matches!(told, Some(Delivery::Resync)));

    let again = rig.watch(true).await.snapshot.unwrap();
    assert!(again.connections.is_empty(), "{again:?}");
    let counts = totals(&again.counters);
    assert_eq!(counts.len(), 9);
    assert!(counts.iter().all(|it| (it.1, it.2) == (4, 4)), "{counts:?}");
    rig.control.shutdown().await;
}
