use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use concord_common::packet::PacketSession;
use concord_common::sync::lock;
use concord_common::{
    Address, Answer, AnswerGate, BoxStream, DialCx, FlowMeta, InboundInfo, InboundKind, IpVersion,
    Network, Outbound, OutboundInfo, OutboundKind, TunnelMode,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::time::{Instant, sleep_until, timeout};

use super::handle;
use crate::intercept::{ConnInterceptor, InterceptFlow, ModuleName, Offer, SERVER_NAME_WAIT};
use crate::runtime::LiveOptions;
use crate::sniff::testkit::{IpFn, MatchFn, make_client_hello, make_tls_records};
use crate::sniff::{Dispatcher, DispatcherConfig, SnifferEntry, SnifferKind};
use crate::udp::tests::inner;
use crate::udp::tests::lifecycle::{profile_of, test_runtime_with_profile};

const ADDRESS: &str = "192.0.2.1";
const NAMED: &str = "DOMAIN-SUFFIX,ads.test,REJECT";
const OTHER: &str = "DOMAIN-SUFFIX,other.test,REJECT";
const OWN: [&str; 2] = ["DOMAIN-SUFFIX,ads.test,DIRECT", "MATCH,DIRECT"];
const TICKS: Duration = Duration::from_millis(5);
const READ: Duration = Duration::from_secs(1);

struct Node {
    info: OutboundInfo,
    dialed: Mutex<Vec<(Address, Instant)>>,
    servers: Mutex<Vec<DuplexStream>>,
}

#[async_trait::async_trait]
impl Outbound for Node {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    async fn connect(&self, _cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        lock(&self.dialed).push((dst.clone(), Instant::now()));
        let (near, far) = tokio::io::duplex(4096);
        lock(&self.servers).push(far);
        Ok(Box::new(near))
    }

    async fn associate(
        &self,
        _cx: &DialCx<'_>,
        _hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// Waits for the client as the MITM engine does on port 443, and takes nothing.
struct Waits;

#[async_trait::async_trait]
impl ConnInterceptor for Waits {
    async fn offer(&self, flow: &InterceptFlow, mut stream: BoxStream, mut head: Vec<u8>) -> Offer {
        if head.is_empty() {
            let wait = match flow.module_name {
                ModuleName::Missing => Duration::ZERO,
                _ => SERVER_NAME_WAIT,
            };
            match timeout(wait, stream.read_buf(&mut head)).await {
                Ok(read) => read.map(drop).unwrap(),
                Err(_) => return Offer::Silent { stream },
            }
        }
        Offer::Declined {
            stream,
            head: head.into(),
            why: None,
        }
    }

    fn drop_quic(&self, _: &InterceptFlow) -> bool {
        false
    }
}

struct Told;

impl Answer for Told {
    fn refuse(&self, _: &io::Error) {}

    fn answer_through(&self, _: AnswerGate) {}
}

struct Client<'a> {
    module: &'a [&'a str],
    rules: &'a [&'a str],
    sniffer: DispatcherConfig,
    port: u16,
    /// What it says, and how many milliseconds after connecting.
    says: Vec<(u64, Vec<u8>)>,
    intercepted: bool,
    answered: bool,
}

#[derive(Debug, PartialEq)]
struct Seen {
    /// The place of the rule that matched, those of the module first.
    matched: Vec<usize>,
    dialed: Option<Address>,
    after: Option<Duration>,
}

impl<'a> Client<'a> {
    fn new(module: &'a [&'a str], rules: &'a [&'a str], port: u16) -> Self {
        Client {
            module,
            rules,
            sniffer: DispatcherConfig::default(),
            port,
            says: Vec::new(),
            intercepted: false,
            answered: false,
        }
    }

    fn sniffed(self, sniffer: DispatcherConfig) -> Self {
        Client { sniffer, ..self }
    }

    fn says(mut self, after: u64, bytes: impl Into<Vec<u8>>) -> Self {
        self.says.push((after, bytes.into()));
        self
    }

    async fn seen(self) -> Seen {
        let mut yaml = format!("rules: {:?}\n", self.rules);
        if !self.module.is_empty() {
            yaml.push_str("mitm:\n  enable: true\n  modules:\n    - name: ads\n      text: |\n");
            for line in ["[Rule]"].iter().chain(self.module) {
                yaml.push_str(&format!("        {line}\n"));
            }
        }
        let (tunnel, inner) = inner();
        let node = Arc::new(Node {
            info: OutboundInfo {
                name: Arc::from("DIRECT"),
                kind: OutboundKind::Direct,
                addr: Arc::from(""),
                udp: false,
                provider: None,
                ip_version: IpVersion::Dual,
            },
            dialed: Mutex::default(),
            servers: Mutex::default(),
        });
        let sniffer = Dispatcher::new(self.sniffer);
        let runtime =
            test_runtime_with_profile(&tunnel, &inner, node.clone(), sniffer, profile_of(&yaml));
        assert_eq!(runtime.program.len(), self.module.len() + self.rules.len());
        runtime.program.set_stats_enabled(true);
        tunnel.set_live(LiveOptions {
            mode: TunnelMode::Rule,
            ..Default::default()
        });
        if self.intercepted {
            tunnel.set_interceptor(Arc::new(Waits));
        }
        let meta = FlowMeta {
            dscp: 0,
            network: Network::Tcp,
            inbound: InboundInfo::new(InboundKind::Socks5),
            src: "10.0.0.1:40000".parse().unwrap(),
            dst: Address::new(ADDRESS, self.port),
        };
        let (mut client, far) = tokio::io::duplex(4096);
        let answer = self.answered.then(|| Box::new(Told) as Box<dyn Answer>);
        let started = Instant::now();
        let flow = tokio::spawn(handle(inner.clone(), meta, Box::new(far), None, answer));
        for (after, bytes) in self.says {
            sleep_until(started + Duration::from_millis(after)).await;
            client.write_all(&bytes).await.unwrap();
        }
        sleep_until(started + Duration::from_secs(4)).await;
        flow.abort();
        let hits = runtime.program.rules_activity();
        let dialed = lock(&node.dialed).pop();
        Seen {
            matched: (0..hits.len())
                .filter(|at| hits[*at].hit_count > 0)
                .collect(),
            after: dialed.as_ref().map(|(_, at)| *at - started),
            dialed: dialed.map(|(dst, _)| dst),
        }
    }

    async fn matched(self) -> Vec<usize> {
        self.seen().await.matched
    }
}

fn hello() -> Vec<u8> {
    make_tls_records(&make_client_hello("ads.test", 0), &[])
}

fn request() -> Vec<u8> {
    b"GET / HTTP/1.1\r\nHost: ads.test\r\n\r\n".to_vec()
}

fn sniffing(ports: [u16; 2]) -> DispatcherConfig {
    let kinds = [SnifferKind::Tls, SnifferKind::Http];
    let entries = kinds.into_iter().zip(ports);
    DispatcherConfig {
        enable: true,
        parse_pure_ip: true,
        sniffers: entries
            .map(|(kind, port)| SnifferEntry {
                kind,
                ports: vec![(port, port)],
                override_dest: false,
            })
            .collect(),
        ..Default::default()
    }
}

#[tokio::test(start_paused = true)]
async fn a_name_the_profile_does_not_sniff_is_matched_by_modules_alone() {
    let left_out: [fn() -> DispatcherConfig; 5] = [
        DispatcherConfig::default,
        || DispatcherConfig {
            enable: false,
            ..sniffing([443, 80])
        },
        || sniffing([8443, 8080]),
        || DispatcherConfig {
            skip_dst: vec![Arc::new(IpFn(|_| true))],
            ..sniffing([443, 80])
        },
        || DispatcherConfig {
            skip_domain: vec![Arc::new(MatchFn(|_: &str| true))],
            ..sniffing([443, 80])
        },
    ];
    for (case, sniffer) in left_out.into_iter().enumerate() {
        for (port, says) in [(443, hello()), (80, request())] {
            let matched = Client::new(&[NAMED], &OWN, port)
                .sniffed(sniffer())
                .says(0, says.clone())
                .matched()
                .await;
            assert_eq!(matched, [0], "case {case}, port {port}");

            let seen = Client::new(&[OTHER], &OWN, port)
                .sniffed(sniffer())
                .says(0, says)
                .seen()
                .await;
            assert_eq!(seen.matched, [2], "case {case}, port {port}");
            let target = Some(Address::new(ADDRESS, port));
            assert_eq!(seen.dialed, target, "case {case}, port {port}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_name_the_profile_sniffs_is_matched_by_both() {
    for (port, says) in [(443, hello()), (80, request())] {
        for (module, matched) in [(NAMED, 0), (OTHER, 1)] {
            let seen = Client::new(&[module], &OWN, port)
                .sniffed(sniffing([443, 80]))
                .says(0, says.clone())
                .matched()
                .await;
            assert_eq!(seen, [matched], "{module}, port {port}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn the_profiles_rules_do_not_see_the_name_when_there_are_many_of_each() {
    let of = |kind: &str| -> Vec<String> {
        let names = (0..40).map(|n| format!("DOMAIN-SUFFIX,{kind}{n}.test,DIRECT"));
        names.collect()
    };
    let (module, mut own) = (of("module"), of("own"));
    own.extend(OWN.map(String::from));
    let module: Vec<&str> = module.iter().map(String::as_str).collect();
    let own: Vec<&str> = own.iter().map(String::as_str).collect();
    let client = Client::new(&module, &own, 443).says(0, hello());
    assert_eq!(client.matched().await, [81]);
}

#[tokio::test(start_paused = true)]
async fn a_silent_client_is_waited_on_only_for_a_module_that_matches_names() {
    let address = "IP-CIDR,198.51.100.0/24,REJECT,no-resolve";
    let cases: [(&[&str], u16, Duration); 6] = [
        (&[], 443, Duration::ZERO),
        (&[address], 443, Duration::ZERO),
        (&[NAMED], 22, Duration::ZERO),
        (&[NAMED], 25, Duration::ZERO),
        (&[NAMED], 443, READ),
        (&[NAMED], 80, READ),
    ];
    for (module, port, wait) in cases {
        let seen = Client::new(module, &OWN, port).seen().await;
        assert_eq!(seen.matched, [module.len() + 1], "{module:?}, port {port}");
        assert_eq!(seen.dialed, Some(Address::new(ADDRESS, port)));
        let after = seen.after.unwrap();
        assert!(
            (wait..wait + TICKS).contains(&after),
            "{module:?}, port {port}: {after:?}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn a_client_without_a_name_to_read_goes_by_its_address() {
    let unnamed = make_tls_records(&make_client_hello("", 0), &[]);
    for says in [unnamed, b"SSH-2.0-OpenSSH_9.9\r\n".to_vec()] {
        let seen = Client::new(&[NAMED], &OWN, 443).says(0, says).seen().await;
        assert_eq!(seen.matched, [2]);
        assert_eq!(seen.dialed, Some(Address::new(ADDRESS, 443)));
    }
}

#[tokio::test(start_paused = true)]
async fn a_protocol_rule_is_told_by_what_was_read_for_modules() {
    let rules = ["PROTOCOL,HTTPS,DIRECT", "MATCH,DIRECT"];
    let modules: [(&[&str], usize); 2] = [(&[], 1), (&[OTHER], 0)];
    for (module, late) in modules {
        for answered in [false, true] {
            for (after, rule) in [(100, 0), (400, late), (1100, 1)] {
                let client = Client {
                    answered,
                    ..Client::new(module, &rules, 443)
                };
                let matched = client.says(after, hello()).matched().await;
                let what = format!("{module:?}, answered {answered}, after {after} ms");
                assert_eq!(matched, [module.len() + rule], "{what}");
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn mitm_does_not_wait_again_for_a_client_read_for_modules() {
    let rules = ["PROTOCOL,HTTPS,DIRECT", "MATCH,DIRECT"];
    let modules: [(&[&str], Duration); 2] = [(&[], SERVER_NAME_WAIT), (&[OTHER], READ)];
    for (module, wait) in modules {
        for after in [100, 250, 450, 1100].map(Duration::from_millis) {
            let client = Client {
                intercepted: true,
                ..Client::new(module, &rules, 443)
            };
            let seen = client.says(after.as_millis() as u64, hello()).seen().await;
            let what = format!("{module:?}, after {after:?}");
            let rule = usize::from(after > wait);
            assert_eq!(seen.matched, [module.len() + rule], "{what}");
            assert!(
                seen.after.unwrap() < wait.min(after) + TICKS,
                "{what}: {seen:?}"
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_client_that_speaks_after_half_a_second_is_read_for_the_profile_and_for_modules() {
    for (port, says) in [(443, hello()), (80, request())] {
        let own = Client::new(&[], &OWN, port).sniffed(sniffing([443, 80]));
        let seen = own.says(500, says.clone()).matched().await;
        assert_eq!(seen, [0], "the profile, port {port}");
        let modules = Client::new(&[NAMED], &OWN, port).says(500, says);
        assert_eq!(modules.matched().await, [0], "modules, port {port}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_mail_port_is_neither_waited_on_nor_sniffed_though_the_profile_lists_it() {
    for port in [25, 465, 587, 143, 993, 110, 995] {
        let client = || Client::new(&[], &OWN, port).sniffed(sniffing([port, port]));
        let silent = client().seen().await;
        assert!(silent.after.unwrap() < TICKS, "port {port}: {silent:?}");
        let spoke = client().says(0, hello()).matched().await;
        assert_eq!(spoke, [1], "port {port}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_protocol_rule_does_not_wait_again_for_a_client_that_was_read_before() {
    let rules = ["PROTOCOL,HTTPS,DIRECT", "MATCH,DIRECT"];
    let modules: [&[&str]; 2] = [&[], &[OTHER]];
    for module in modules {
        for answered in [false, true] {
            let sniffer = match module {
                [] => sniffing([443, 80]),
                _ => DispatcherConfig::default(),
            };
            let client = Client {
                answered,
                ..Client::new(module, &rules, 443).sniffed(sniffer)
            };
            let seen = client.says(1100, hello()).seen().await;
            let what = format!("{module:?}, answered {answered}: {seen:?}");
            assert_eq!(seen.matched, [module.len() + 1], "{what}");
            let after = seen.after.unwrap();
            assert!((READ..READ + TICKS).contains(&after), "{what}");
        }
    }
}
