use concord_common::{FlowProtocol, Network, RouteState};

use crate::testkit::{Flow, Kit};
use crate::{Behavior, MatchCtx, RouteProgram, RuleSet, Step};

const NAMES: [&str; 13] = [
    "HTTP", "HTTPS", "TCP", "UDP", "QUIC", "STUN", "DOH", "DOH3", "DOQ", "DOT", "DNS", "MTProto",
    "mtproto",
];

/// The target for a flow to `x.test:443` that carries `known`, or tells `read` once asked, and
/// whether it was asked.
fn routed(
    rules: &[&str],
    network: Network,
    known: Option<FlowProtocol>,
    read: Option<FlowProtocol>,
) -> (String, bool) {
    let kit = Kit::new();
    let program = kit.compile(rules, 8);
    let flow = Flow {
        network,
        ..Flow::domain("x.test")
    };
    let meta = flow.meta();
    let ctx = MatchCtx::new(&kit.geo);
    let mut state = RouteState::seed(&meta.dst);
    state.protocol = known;
    let mut run = program.start();
    loop {
        match run.step(&meta, &state, &ctx) {
            Step::NeedProtocol => {
                assert!(!state.protocol_looked_up, "asked twice");
                state.protocol = read;
                state.protocol_looked_up = true;
            }
            Step::Candidate { target, .. } => {
                return (target.to_string(), state.protocol_looked_up);
            }
            step => panic!("{step:?}"),
        }
    }
}

#[test]
fn each_protocol_matches_what_carries_it_alone_and_under_not() {
    use FlowProtocol::{Dns, Doh, Doh3, Doq, Dot, Http, Https, Other, Quic, Stun};
    let carried: [(FlowProtocol, Network, &[&str]); 11] = [
        (Http, Network::Tcp, &["TCP", "HTTP"]),
        (Https, Network::Tcp, &["TCP", "HTTPS"]),
        (Dns, Network::Tcp, &["TCP", "DNS"]),
        (Dot, Network::Tcp, &["TCP", "DOT", "HTTPS"]),
        (Doh, Network::Tcp, &["TCP", "DOH", "HTTPS"]),
        (Other, Network::Tcp, &["TCP"]),
        (Quic, Network::Udp, &["UDP", "QUIC"]),
        (Stun, Network::Udp, &["UDP", "STUN"]),
        (Doh3, Network::Udp, &["UDP", "DOH3", "QUIC"]),
        (Doq, Network::Udp, &["UDP", "DOQ", "QUIC"]),
        (Other, Network::Udp, &["UDP"]),
    ];
    for (protocol, network, matching) in carried {
        for name in NAMES {
            let want = if matching.contains(&name) {
                "HIT"
            } else {
                "MISS"
            };
            let alone = format!("PROTOCOL,{name},HIT");
            let under_not = format!("NOT,((PROTOCOL,{name})),MISS");
            for rules in [
                [alone.as_str(), "MATCH,MISS"],
                [under_not.as_str(), "MATCH,HIT"],
            ] {
                let (target, _) = routed(&rules, network, Some(protocol), None);
                assert_eq!(target, want, "{protocol:?} over {network:?}: {rules:?}");
            }
        }
    }
}

#[test]
fn a_flow_that_does_not_tell_matches_neither_a_protocol_nor_its_negation() {
    let rules = ["PROTOCOL,HTTPS,A", "NOT,((PROTOCOL,HTTPS)),B", "MATCH,C"];
    let tells = |read| routed(&rules, Network::Tcp, None, read).0;
    assert_eq!(tells(Some(FlowProtocol::Https)), "A");
    assert_eq!(tells(Some(FlowProtocol::Other)), "B");
    assert_eq!(tells(None), "C");
}

#[test]
fn the_two_rules_of_a_quic_and_https_module_reject_only_what_they_name() {
    use FlowProtocol::{Http, Https, Other, Quic};
    let no_quic = [
        "AND,((DOMAIN,x.test),(PROTOCOL,QUIC)),REJECT",
        "MATCH,DIRECT",
    ];
    let only_https = [
        "AND,((DOMAIN,x.test),(DST-PORT,443),(NOT,((PROTOCOL,HTTPS)))),REJECT",
        "MATCH,DIRECT",
    ];
    for (rules, network, carries, want) in [
        (&no_quic, Network::Udp, Some(Quic), "REJECT"),
        (&no_quic, Network::Udp, Some(Other), "DIRECT"),
        (&no_quic, Network::Tcp, Some(Https), "DIRECT"),
        (&only_https, Network::Tcp, Some(Https), "DIRECT"),
        (&only_https, Network::Tcp, Some(Http), "REJECT"),
        (&only_https, Network::Tcp, Some(Other), "REJECT"),
        (&only_https, Network::Tcp, None, "DIRECT"),
        (&only_https, Network::Udp, Some(Quic), "REJECT"),
    ] {
        let (target, _) = routed(rules, network, None, carries);
        assert_eq!(target, want, "{network:?} {carries:?}: {rules:?}");
    }
}

#[test]
fn a_client_is_asked_only_when_matching_turns_on_what_it_opens_with() {
    for (rule, asked) in [
        ("PROTOCOL,HTTP,A", true),
        ("AND,((DOMAIN,x.test),(PROTOCOL,HTTP)),A", true),
        ("AND,((DOMAIN,other.test),(PROTOCOL,HTTP)),A", false),
        ("PROTOCOL,QUIC,A", false),
        ("PROTOCOL,DOH,A", false),
        ("PROTOCOL,MTProto,A", false),
    ] {
        let want = ("B".to_string(), asked);
        let rules = [rule, "MATCH,B"];
        assert_eq!(routed(&rules, Network::Tcp, None, None), want, "{rule}");
    }
}

#[test]
fn only_a_rule_on_what_a_client_opens_with_has_its_network_read() {
    let kit = Kit::new();
    let reads = |program: &RouteProgram| {
        [Network::Tcp, Network::Udp].map(|network| program.reads_protocol(network))
    };
    for (rule, want) in [
        ("DOMAIN,a.test,A", [false, false]),
        ("PROTOCOL,TCP,A", [false, false]),
        ("PROTOCOL,DOH,A", [false, false]),
        ("NOT,((PROTOCOL,HTTPS)),A", [true, false]),
        ("PROTOCOL,STUN,A", [false, true]),
    ] {
        let program = kit.compile(&[rule, "MATCH,B"], 8);
        assert_eq!(reads(&program), want, "{rule}");
    }

    let set = kit.sets.declare("set", Behavior::Classical);
    let program = kit.compile(&["RULE-SET,set,A", "MATCH,B"], 8);
    assert_eq!(reads(&program), [false, false]);
    let loaded = RuleSet::from_entries(Behavior::Classical, ["PROTOCOL,HTTP"], &kit.env(8));
    assert!(set.store(loaded.set));
    assert_eq!(reads(&program), [true, false]);
    let other = kit.compile(&["DOMAIN,a.test,A", "MATCH,B"], 8);
    assert_eq!(reads(&other), [false, false], "a set it does not use");
    let plain = RuleSet::from_entries(Behavior::Classical, ["DOMAIN,a.test"], &kit.env(8));
    assert!(set.store(plain.set));
    assert_eq!(reads(&program), [false, false], "the set dropped its rule");
}
