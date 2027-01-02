//! Where memory is very tight, new connections wait for what idle ones give up.

use std::sync::Arc;
use std::time::Duration;

use concord_common::pressure::MemoryPressure;
use tokio::sync::Mutex;
use tokio::time::{Instant, sleep_until};

use crate::shortage::MemoryGauge;

const LONGEST_WAIT: Duration = Duration::from_secs(2);
const LOOK_AGAIN: Duration = Duration::from_millis(100);
const CONNECTION_BYTES: u64 = 144 << 10;

pub(crate) struct Admission {
    gauge: Arc<dyn MemoryGauge>,
    /// Its holder alone decides who goes in next; when the last one did.
    turn: Mutex<Instant>,
    waiting: Arc<()>,
    opening: Opening,
}

pub(crate) type Opening = Arc<()>;

fn others(count: &Arc<()>) -> usize {
    Arc::strong_count(count) - 1
}

impl Admission {
    pub(crate) fn new(gauge: Arc<dyn MemoryGauge>) -> Admission {
        Admission {
            gauge,
            turn: Mutex::new(Instant::now()),
            waiting: Arc::default(),
            opening: Arc::default(),
        }
    }

    pub(crate) async fn enter(&self) -> Opening {
        let _waiting = self.waiting.clone();
        let arrived = Instant::now();
        let deadline = arrived + LONGEST_WAIT;
        let mut last = self.turn.lock().await;
        let since = arrived.max(*last);
        while !self.has_room() {
            let share = deadline.saturating_duration_since(since) / self.waiting();
            let (now, due) = (Instant::now(), since + share);
            if now >= due {
                break;
            }
            sleep_until(due.min(now + LOOK_AGAIN)).await;
        }
        *last = Instant::now();
        self.opening.clone()
    }

    fn waiting(&self) -> u32 {
        u32::try_from(others(&self.waiting)).unwrap_or(u32::MAX)
    }

    fn has_room(&self) -> bool {
        let opening = CONNECTION_BYTES.saturating_mul(others(&self.opening) as u64);
        self.gauge.pressure_with(opening) < MemoryPressure::Critical
    }
}

#[cfg(test)]
#[path = "admission_tests.rs"]
mod tests;
