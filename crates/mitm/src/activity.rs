//! Whether anything uses a connection, a script or the rules, and how long ago it last did.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use concord_common::sync::lock;
use tokio::sync::Notify;
use tokio::time::Instant;

#[derive(Default)]
pub(crate) struct Activity {
    inflight: AtomicUsize,
    last: Mutex<Option<Instant>>,
    done: Notify,
}

impl Activity {
    pub(crate) fn begin(self: &Arc<Self>) -> ActivityGuard {
        self.inflight.fetch_add(1, Ordering::Relaxed);
        ActivityGuard(self.clone())
    }

    pub(crate) fn is_idle(&self) -> bool {
        self.inflight.load(Ordering::Acquire) == 0
    }

    pub(crate) fn never_began(&self) -> bool {
        self.is_idle() && lock(&self.last).is_none()
    }
}

pub(crate) struct ActivityGuard(Arc<Activity>);

impl Drop for ActivityGuard {
    fn drop(&mut self) {
        {
            let mut last = lock(&self.0.last);
            *last = Some(Instant::now());
        }
        if self.0.inflight.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.0.done.notify_one();
        }
    }
}

/// Ends once nothing of `activity` has been under way for `idle`.
pub(crate) async fn idle_watch(activity: Arc<Activity>, idle: Duration) {
    idle_since(&activity, Instant::now(), idle).await;
}

/// As [`idle_watch`], for an activity that was idle from `started` if it never began.
pub(crate) async fn idle_since(activity: &Activity, started: Instant, idle: Duration) {
    loop {
        if !activity.is_idle() {
            activity.done.notified().await;
            continue;
        }
        let now = Instant::now();
        let since = lock(&activity.last).unwrap_or(started);
        let deadline = since + idle;
        if now >= deadline {
            return;
        }
        tokio::time::sleep_until(deadline).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IDLE: Duration = Duration::from_secs(30);

    #[test]
    fn an_activity_ends_even_after_a_holder_poisoned_its_clock() {
        let activity = Arc::new(Activity::default());
        activity.inflight.fetch_add(1, Ordering::Relaxed);
        let guard = ActivityGuard(activity.clone());
        concord_test_support::poison(&activity.last);
        drop(guard);
        assert_eq!(activity.inflight.load(Ordering::Relaxed), 0);
        assert!(lock(&activity.last).is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn idle_watch_waits_for_long_inflight_requests_then_expires_at_idle_timeout() {
        let activity = Arc::new(Activity::default());
        activity.inflight.fetch_add(1, Ordering::AcqRel);
        let guard = ActivityGuard(activity.clone());
        let watch = tokio::spawn(idle_watch(activity, IDLE));
        tokio::task::yield_now().await;

        tokio::time::advance(IDLE * 2).await;
        tokio::task::yield_now().await;
        assert!(
            !watch.is_finished(),
            "inflight request must keep session alive"
        );

        drop(guard);
        tokio::time::advance(IDLE - Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert!(
            !watch.is_finished(),
            "must wait full IDLE after request ends"
        );

        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::time::timeout(Duration::from_secs(1), watch)
            .await
            .expect("expires at IDLE")
            .unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn idle_watch_expires_a_session_that_never_received_a_request() {
        let activity = Arc::new(Activity::default());
        let watch = tokio::spawn(idle_watch(activity, IDLE));
        tokio::task::yield_now().await;

        tokio::time::advance(IDLE - Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert!(
            !watch.is_finished(),
            "zero-request session must stay alive until IDLE"
        );

        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::time::timeout(Duration::from_secs(1), watch)
            .await
            .expect("expires at IDLE")
            .unwrap();
    }
}
