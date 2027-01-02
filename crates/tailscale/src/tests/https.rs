//! The certificate of a node's own name, against a certificate authority on loopback.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use concord_common::mesh::{HttpsPermit, MeshHttpsFault, MeshHttpsState};
use serde_json::json;

use super::{KEY, Machine, Running, STATE_DIR, within};
use crate::testing::{CA_HOST, FakeCa, FakeControl, Manner, TestEnv};
use crate::{Certificate, Env as _, HttpsAccess, Served};

const NAME: &str = "alice.fake.test";
const DAY: Duration = Duration::from_secs(24 * 3600);
/// Long enough for a request that must not be made to be seen, were it made.
const QUIET: Duration = Duration::from_millis(500);

struct Bench {
    control: FakeControl,
    ca: FakeCa,
    machine: Machine,
}

impl Bench {
    /// A device whose tailnet offers certificates, with an authority it trusts.
    async fn new() -> Self {
        let control = FakeControl::start(&[KEY]).await;
        control.set_dns(json!({ "CertDomains": [NAME] }));
        let ca = FakeCa::start().await;
        let mut machine = Machine::new(&control, "alice").with_key(KEY);
        machine.env = Arc::new(TestEnv::trusting(ca.root()));
        machine.env.redirect(CA_HOST, ca.addr());
        Self {
            control,
            ca,
            machine,
        }
    }

    async fn start(&self) -> Running {
        let mut node = self.machine.start();
        node.running().await;
        node
    }

    fn file(&self, name: &str) -> PathBuf {
        let home = self.machine.home.path();
        home.join(STATE_DIR).join("certs").join(name)
    }

    fn permit(&self, permit: Option<HttpsPermit>) {
        self.machine.https.set(permit);
    }

    /// The certificate clock moves alone: no timer of the node sees it.
    fn set_ahead(&self, by: Duration) {
        let nanos = i64::try_from(by.as_nanos()).unwrap();
        self.machine.env.trust().clock().set(nanos);
    }

    /// How often the authority was dialled, and the control server asked for a record.
    fn asked(&self) -> (usize, usize) {
        let dials = self.machine.env.dials(CA_HOST);
        (dials, self.control.dns_records().len())
    }
}

fn permit(name: &str) -> HttpsPermit {
    HttpsPermit {
        name: name.into(),
        to: 9191,
        protected: true,
    }
}

async fn until(node: &Running, what: &str, done: impl FnMut(&Certificate) -> bool) -> Certificate {
    let mut told = node.node.certificate();
    let found = within(what, told.wait_for(done)).await;
    found.expect("the node's certificate").clone()
}

async fn served(node: &Running) -> Served {
    let ready = |told: &Certificate| told.served.is_some() && told.state == MeshHttpsState::Idle;
    let told = until(node, "a certificate", ready).await;
    told.served.unwrap()
}

async fn failed(node: &Running) -> (MeshHttpsFault, i64) {
    let has_failed = |told: &Certificate| matches!(told.state, MeshHttpsState::Failed { .. });
    match until(node, "a failure", has_failed).await.state {
        MeshHttpsState::Failed { fault, retry_at } => (fault, retry_at),
        other => panic!("not a failure: {other:?}"),
    }
}

async fn idle(node: &Running) {
    let is_idle = |told: &Certificate| told.state == MeshHttpsState::Idle;
    until(node, "nothing to do", is_idle).await;
}

#[cfg(unix)]
fn is_private(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    fs::metadata(path).unwrap().permissions().mode() & 0o077 == 0
}

#[cfg(not(unix))]
fn is_private(path: &Path) -> bool {
    path.exists()
}

#[tokio::test]
async fn nothing_is_asked_of_anyone_without_a_permit_for_the_very_name() {
    let bench = Bench::new().await;
    let node = bench.start().await;
    let unprotected = HttpsPermit {
        protected: false,
        ..permit(NAME)
    };
    for (what, given) in [
        ("no permit", None),
        ("the name of another device", Some(permit("bob.fake.test"))),
        ("keys that a backup may take", Some(unprotected)),
        ("a permit taken back", None),
    ] {
        bench.permit(given);
        tokio::time::sleep(QUIET).await;
        assert_eq!(bench.asked(), (0, 0), "{what}");
        assert!(!bench.file("").exists(), "{what}");
    }
    node.stop().await;
}

#[tokio::test]
async fn a_certificate_is_ordered_once_and_kept_for_the_next_start() {
    let mut bench = Bench::new().await;
    bench.permit(Some(permit(NAME)));
    let node = bench.start().await;
    let first = served(&node).await;
    assert!(*first.name == *NAME && first.certs.is_live());
    let records = bench.control.dns_records();
    assert_eq!(records.len(), 1);
    let record = (&records[0]["Name"], &records[0]["Type"]);
    let expected = (json!(format!("_acme-challenge.{NAME}")), json!("TXT"));
    assert_eq!(record, (&expected.0, &expected.1));
    for file in ["acme-account.key.pem", &format!("{NAME}.key")] {
        assert!(is_private(&bench.file(file)), "{file}");
    }
    node.stop().await;

    bench.machine.https = HttpsAccess::default();
    bench.permit(Some(permit(NAME)));
    let node = bench.start().await;
    let kept = served(&node).await;
    assert_eq!(
        kept.certs.live().unwrap().cert,
        first.certs.live().unwrap().cert
    );
    assert_eq!((bench.ca.accounts(), bench.ca.requests()), (1, 1));
    node.stop().await;
}

#[tokio::test]
async fn an_ephemeral_node_leaves_no_certificate_and_no_key_behind() {
    let mut bench = Bench::new().await;
    bench.machine.ephemeral = true;
    bench.permit(Some(permit(NAME)));
    let node = bench.start().await;
    assert!(served(&node).await.certs.is_live());
    node.stop().await;
    assert!(!bench.file("").exists());
}

#[tokio::test]
async fn a_certificate_that_cannot_be_read_is_no_reason_to_order_another() {
    let bench = Bench::new().await;
    fs::create_dir_all(bench.file(&format!("{NAME}.crt"))).unwrap();
    bench.permit(Some(permit(NAME)));
    let node = bench.start().await;
    assert_eq!(failed(&node).await.0, MeshHttpsFault::Storage);
    tokio::time::sleep(QUIET).await;
    assert_eq!(bench.asked(), (0, 0));
    node.stop().await;
}

#[tokio::test]
async fn turning_https_off_and_on_does_not_shorten_the_wait_after_a_refusal() {
    const WAIT: Duration = Duration::from_secs(2 * 3600);
    let bench = Bench::new().await;
    bench.ca.limit(Some(WAIT));
    let asked_at = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    bench.permit(Some(permit(NAME)));
    let node = bench.start().await;
    let refused = failed(&node).await;
    assert_eq!(refused.0, MeshHttpsFault::RateLimited);
    let earliest = i64::try_from((asked_at + WAIT).as_millis()).unwrap();
    assert!(refused.1 >= earliest, "{refused:?}");
    let asked = bench.asked();

    bench.permit(None);
    idle(&node).await;
    bench.permit(Some(permit(NAME)));
    assert_eq!(failed(&node).await, refused);
    node.stop().await;
    let node = bench.start().await;
    assert_eq!(failed(&node).await, refused);
    tokio::time::sleep(QUIET).await;
    assert_eq!((bench.asked(), bench.ca.requests()), (asked, 1));

    bench.ca.limit(None);
    bench.set_ahead(WAIT + Duration::from_secs(60));
    bench.permit(None);
    idle(&node).await;
    bench.permit(Some(permit(NAME)));
    served(&node).await;
    node.stop().await;
}

#[tokio::test]
async fn an_authority_out_of_service_is_left_alone_for_as_long_as_it_asks() {
    const WAIT: Duration = Duration::from_secs(2 * 3600);
    let bench = Bench::new().await;
    bench.ca.close_for(WAIT);
    let asked_at = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    bench.permit(Some(permit(NAME)));
    let node = bench.start().await;
    let refused = failed(&node).await;
    assert_eq!(refused.0, MeshHttpsFault::Unreachable);
    let earliest = i64::try_from((asked_at + WAIT).as_millis()).unwrap();
    assert!(refused.1 >= earliest, "{refused:?}");
    node.stop().await;
}

#[tokio::test]
async fn a_wait_without_end_is_cut_to_a_week() {
    let bench = Bench::new().await;
    bench.ca.limit(Some(Duration::from_secs(u64::MAX)));
    bench.permit(Some(permit(NAME)));
    let node = bench.start().await;
    let refused = failed(&node).await;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let latest = i64::try_from((now + DAY * 7).as_millis()).unwrap();
    let earliest = i64::try_from((now + DAY * 6).as_millis()).unwrap();
    assert!((earliest..=latest).contains(&refused.1), "{refused:?}");
    node.stop().await;
}

#[tokio::test]
async fn a_renewal_put_off_by_the_authority_is_not_asked_for_again_at_once() {
    let bench = Bench::new().await;
    bench.permit(Some(permit(NAME)));
    let node = bench.start().await;
    served(&node).await;
    node.stop().await;

    bench.ca.close_for(DAY);
    bench.set_ahead(DAY * 61);
    let node = bench.start().await;
    assert_eq!(failed(&node).await.0, MeshHttpsFault::Unreachable);
    assert_eq!(bench.ca.requests(), 2);
    node.stop().await;
}

#[tokio::test]
async fn a_renewal_changes_the_certificate_in_place_and_one_that_ended_goes() {
    let bench = Bench::new().await;
    bench.permit(Some(permit(NAME)));
    let node = bench.start().await;
    let old = served(&node).await.certs.live().unwrap();
    node.stop().await;

    bench.ca.set_days(180);
    bench.set_ahead(DAY * 61);
    let node = bench.start().await;
    let kept = until(&node, "the one on file", |told| told.served.is_some()).await;
    let kept = kept.served.unwrap();
    let renewed = |_: &Certificate| {
        let now = kept.certs.live();
        now.is_some_and(|now| now.cert != old.cert)
    };
    until(&node, "a renewal", renewed).await;
    let next = served(&node).await;
    assert!(Arc::ptr_eq(&kept.certs, &next.certs) && next.certs.is_live());

    bench.ca.limit(Some(DAY));
    bench.set_ahead(DAY * 181);
    next.used.notify_one();
    until(&node, "its end", |told| told.served.is_none()).await;
    assert_eq!(failed(&node).await.0, MeshHttpsFault::RateLimited);
    node.stop().await;
}

#[tokio::test]
async fn an_order_takes_one_connection() {
    let bench = Bench::new().await;
    bench.permit(Some(permit(NAME)));
    let node = bench.start().await;
    served(&node).await;
    let first = bench.ca.asked().swap_remove(0);
    assert_eq!(first.first().unwrap(), "/directory");
    assert_eq!(first.last().unwrap(), "/certificate/0");
    node.stop().await;
}

#[tokio::test]
async fn an_order_goes_on_where_the_authority_closes_connections_or_falters() {
    let falters = Manner::Faltering(HashSet::new());
    for manner in [Manner::Closing, falters, Manner::NamingEndlessWaits] {
        let bench = Bench::new().await;
        bench.ca.set_manner(manner);
        bench.permit(Some(permit(NAME)));
        let node = bench.start().await;
        served(&node).await;
        assert_eq!(bench.ca.requests(), 1);
        node.stop().await;
    }
}

#[tokio::test]
async fn an_order_the_authority_may_have_taken_is_not_sent_again() {
    let bench = Bench::new().await;
    bench.ca.set_manner(Manner::HangingUp);
    bench.permit(Some(permit(NAME)));
    let node = bench.start().await;
    assert_eq!(failed(&node).await.0, MeshHttpsFault::Unreachable);
    assert_eq!(bench.ca.requests(), 1);
    node.stop().await;
}

#[tokio::test]
async fn an_order_that_fails_or_is_called_off_leaves_no_connection() {
    let bench = Bench::new().await;
    bench.ca.set_manner(Manner::Silent);
    bench.permit(Some(permit(NAME)));
    let node = bench.start().await;
    within("the order", bench.ca.until_asked("/order")).await;
    bench.permit(None);
    within("the connection to close", bench.ca.until_closed()).await;

    bench.ca.set_manner(Manner::Steady);
    bench.ca.limit(Some(DAY));
    bench.permit(Some(permit(NAME)));
    failed(&node).await;
    within("the connection to close", bench.ca.until_closed()).await;
    node.stop().await;
}

#[tokio::test]
async fn a_renewal_is_ordered_anew_only_where_the_old_certificate_was_left_out() {
    for (manner, orders) in [
        (Manner::Garbling, 2),
        (Manner::NamingAnother, 2),
        (Manner::LeavingOutLocation, 2),
        (Manner::LeavingOutReplaces(true), 3),
    ] {
        let bench = Bench::new().await;
        bench.permit(Some(permit(NAME)));
        let node = bench.start().await;
        served(&node).await;
        node.stop().await;

        let renews = matches!(manner, Manner::LeavingOutReplaces(_));
        bench.ca.set_manner(manner);
        bench.set_ahead(DAY * 61);
        let node = bench.start().await;
        if renews {
            within("a renewal", bench.ca.until_asked("/certificate/2")).await;
        } else {
            failed(&node).await;
        }
        assert_eq!(bench.ca.requests(), orders);
        node.stop().await;
    }
}
