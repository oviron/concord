use std::sync::atomic::Ordering;

use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};

use super::*;
use crate::testing::FakeGauge;

/// Very tight once the process would hold `spare` more.
fn with_spare(spare: u64) -> (Arc<FakeGauge>, Arc<Admission>) {
    let gauge = FakeGauge::new(0);
    gauge.spare.store(spare, Ordering::SeqCst);
    (gauge.clone(), Arc::new(Admission::new(gauge)))
}

/// How long each of `count` that come at once waits, in the order they go in.
async fn waits(admission: &Arc<Admission>, count: usize) -> Vec<Duration> {
    let started = Instant::now();
    let mut entering = JoinSet::new();
    for _ in 0..count {
        let admission = admission.clone();
        entering.spawn(async move {
            admission.enter().await;
            started.elapsed()
        });
    }
    let mut waited = entering.join_all().await;
    waited.sort_unstable();
    waited
}

#[tokio::test(start_paused = true)]
async fn connections_that_wait_go_in_one_after_another_within_two_seconds() {
    let (_, admission) = with_spare(0);
    let waited = waits(&admission, 60).await;
    let last = *waited.last().unwrap();
    assert!(last <= Duration::from_millis(2050), "{last:?}");
    let by = |at: Duration| waited.iter().filter(|waited| **waited <= at).count();
    for (at, fewest, most) in [(500, 8, 20), (1000, 22, 36), (1500, 38, 52)] {
        let went_in = by(Duration::from_millis(at));
        assert!((fewest..=most).contains(&went_in), "{went_in} in {at} ms");
    }
}

#[tokio::test(start_paused = true)]
async fn a_connection_goes_in_once_there_is_room() {
    let (gauge, admission) = with_spare(0);
    let eases = async {
        sleep(Duration::from_millis(50)).await;
        gauge.spare.store(u64::MAX, Ordering::SeqCst);
    };
    let (waited, ()) = tokio::join!(waits(&admission, 60), eases);
    let last = *waited.last().unwrap();
    assert!(last <= Duration::from_millis(200), "{last:?}");
}

#[tokio::test(start_paused = true)]
async fn a_connection_still_opening_takes_up_room_until_it_has_opened() {
    let (_, admission) = with_spare(CONNECTION_BYTES);
    let started = Instant::now();
    let opening = admission.enter().await;
    assert!(started.elapsed().is_zero());
    let opens = async {
        sleep(Duration::from_millis(450)).await;
        drop(opening);
    };
    let (waited, ()) = tokio::join!(waits(&admission, 1), opens);
    let waited = waited[0].as_millis();
    assert!((450..=600).contains(&waited), "{waited} ms");
}

#[tokio::test(start_paused = true)]
async fn a_connection_whose_client_leaves_gives_its_turn_back() {
    let (_, admission) = with_spare(0);
    let leaves = timeout(Duration::from_millis(50), admission.enter());
    let (left, stayed) = tokio::join!(leaves, waits(&admission, 1));
    assert!(left.is_err());
    assert!(
        stayed[0] >= Duration::from_secs(2),
        "it is still counted: {stayed:?}"
    );
    assert_eq!((admission.waiting(), others(&admission.opening)), (0, 0));
}
