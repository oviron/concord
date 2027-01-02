use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll};
use std::time::Duration;

use concord_common::sync::lock;
use tokio::time::{Instant, Sleep, sleep_until};

/// `net.utun.max_pending_input`.
const LIMIT: i64 = 512;
const HIGH_WATER: i64 = 384;
const PROBE: i64 = 8;
const PROBE_AFTER: u32 = 16;
const POLL: Duration = Duration::from_millis(1);

/// Holds back packets a netif-mode utun has no room for. The kernel refuses one past its queue
/// limit with ENOSPC, never frees it, and says nothing when the queue drains.
pub(super) struct Gate {
    index: u32,
    state: Mutex<State>,
}

struct State {
    sent: i64,
    /// The interface's own count when `sent` was 0.
    base: i64,
    taken: i64,
    sampled: Option<Instant>,
    idle: u32,
    probe_end: i64,
    wait: Option<Pin<Box<Sleep>>>,
}

impl State {
    fn room(&mut self, wanted: i64, count: impl FnOnce() -> Option<i64>) -> i64 {
        if self.sent - self.taken + wanted > HIGH_WATER
            && self.sampled.is_none_or(|at| at.elapsed() >= POLL)
        {
            let Some(count) = count() else {
                return wanted;
            };
            self.sampled = Some(Instant::now());
            let taken = count - self.base;
            if taken == self.taken {
                self.idle += 1;
            } else {
                self.idle = 0;
                self.probe_end = 0;
            }
            // Packets a failed write got through were not counted as sent.
            self.base += (taken - self.sent).max(0);
            self.taken = taken.min(self.sent);
        }
        let queued = self.sent - self.taken;
        let room = HIGH_WATER - queued;
        // The queue drains only when a packet written to it has the ring synced.
        if room <= 0 && self.idle >= PROBE_AFTER {
            self.idle = 0;
            self.probe_end = self.sent + PROBE;
        }
        let probe = (self.probe_end - self.sent).min(LIMIT - 1 - queued);
        room.max(probe).clamp(0, wanted)
    }

    fn refused(&mut self, count: i64) {
        self.taken = self.sent - (LIMIT + 1);
        self.base = count - self.taken;
        self.sampled = Some(Instant::now());
        self.idle = 0;
        self.probe_end = 0;
    }
}

impl Gate {
    pub(super) fn new(index: u32, taken: u64) -> Self {
        Gate {
            index,
            state: Mutex::new(State {
                sent: 0,
                base: taken as i64,
                taken: 0,
                sampled: None,
                idle: 0,
                probe_end: 0,
                wait: None,
            }),
        }
    }

    fn count(&self) -> Option<i64> {
        let interface = concord_platform::utun_interface(self.index).ok()?;
        Some(interface.taken as i64)
    }

    pub(super) fn room(&self, wanted: usize) -> usize {
        lock(&self.state).room(wanted as i64, || self.count()) as usize
    }

    pub(super) fn poll_room(&self, cx: &mut Context<'_>, wanted: usize) -> Poll<usize> {
        let mut state = lock(&self.state);
        let room = state.room(wanted as i64, || self.count());
        if room > 0 || wanted == 0 {
            return Poll::Ready(room as usize);
        }
        let next = state.sampled.unwrap_or_else(Instant::now) + POLL;
        let wait = state
            .wait
            .get_or_insert_with(|| Box::pin(sleep_until(next)));
        wait.as_mut().reset(next);
        if wait.as_mut().poll(cx).is_ready() {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }

    pub(super) fn sent(&self, packets: usize) {
        lock(&self.state).sent += packets as i64;
    }

    pub(super) fn refused(&self) {
        if let Some(count) = self.count() {
            lock(&self.state).refused(count);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn full() -> State {
        State {
            sent: HIGH_WATER,
            base: 100,
            taken: 0,
            sampled: None,
            idle: 0,
            probe_end: 0,
            wait: None,
        }
    }

    async fn look(state: &mut State, wanted: i64, count: i64) -> i64 {
        tokio::time::advance(POLL).await;
        state.room(wanted, || Some(count))
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_queue_takes_packets_only_as_the_interface_drains_it() {
        let mut state = full();
        assert_eq!(look(&mut state, 64, 100).await, 0);
        assert_eq!(look(&mut state, 64, 110).await, 10);
        assert_eq!(state.room(64, || panic!("read within POLL")), 10);

        state.refused(110);
        assert_eq!(look(&mut state, 64, 110).await, 0);
        assert_eq!(look(&mut state, 64, 110 + LIMIT + 1).await, 64);
    }

    #[tokio::test(start_paused = true)]
    async fn a_queue_that_stays_full_is_probed_up_to_the_limit() {
        let mut state = full();
        let mut rooms = 0;
        for _ in 0..PROBE_AFTER {
            rooms += look(&mut state, 64, 100).await;
        }
        assert_eq!(rooms, PROBE);
        for _ in 0..1000 {
            state.sent += look(&mut state, 64, 100).await;
        }
        assert_eq!(state.sent, LIMIT - 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_queue_is_probed_with_one_packet_waiting() {
        let mut state = full();
        for _ in 1..PROBE_AFTER {
            look(&mut state, 1, 100).await;
        }
        assert_eq!(look(&mut state, 1, 100).await, 1);
        // A batch of one asks again before it writes.
        assert_eq!(look(&mut state, 1, 100).await, 1);
        state.sent += PROBE;
        assert_eq!(look(&mut state, 1, 100).await, 0);
    }
}
