//! The process's memory pressure: the host's signals and the watchdog's reading, published as
//! one value while the engine's lifetime is open.

use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use concord_common::Tasks;
use concord_common::pressure::{MemoryPressure, PressurePublisher};
use concord_common::sync::lock;
use concord_mitm::MemoryGauge;
use tokio::sync::Notify;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use super::HostBudget;
use super::host::release_shared_pools;
use crate::engine::{Claim, Lifecycle, MitmService};

/// How long a host's signal stands, as no system says when the pressure it told of is over, and
/// how long a level that rises again leaves refilled caches alone.
const PRESSURE_HOLD: Duration = Duration::from_secs(60);

/// What a host reports as `core.setPressure` takes it.
fn reported(level: i32) -> MemoryPressure {
    match level {
        ..=0 => MemoryPressure::None,
        1 => MemoryPressure::Warning,
        2.. => MemoryPressure::Critical,
    }
}

struct HostHold {
    level: MemoryPressure,
    timer: CancellationToken,
}

impl Drop for HostHold {
    fn drop(&mut self) {
        self.timer.cancel();
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Release {
    Nothing,
    Pools,
    Caches,
}

#[derive(Default)]
pub(super) struct Levels {
    host: Option<HostHold>,
    watchdog: MemoryPressure,
    published: MemoryPressure,
    caches_released: Option<Instant>,
}

impl Levels {
    fn host_level(&self) -> MemoryPressure {
        self.host
            .as_ref()
            .map_or(MemoryPressure::None, |hold| hold.level)
    }

    /// Holds `level` until its timer, which the returned token stops, lets it go; a signal below
    /// the level held changes nothing.
    fn hold_host(&mut self, level: MemoryPressure) -> Option<CancellationToken> {
        if level == MemoryPressure::None || level < self.host_level() {
            return None;
        }
        let timer = CancellationToken::new();
        self.host = Some(HostHold {
            level,
            timer: timer.clone(),
        });
        Some(timer)
    }

    fn effective(&self) -> MemoryPressure {
        self.host_level().max(self.watchdog)
    }
}

/// Every host or watchdog write checks the lifetime and lands in one hold of `levels`, which a
/// shutdown claims the lifetime in too: nothing admitted by that check happens after the claim.
pub(crate) struct PressureArbiter {
    life: Arc<Lifecycle>,
    levels: Mutex<Levels>,
    publisher: PressurePublisher,
    /// Has the watchdog sample at once.
    wake: Arc<Notify>,
    mitm: Arc<MitmService>,
    tasks: Tasks,
    budget: Option<Arc<HostBudget>>,
}

impl PressureArbiter {
    pub(crate) fn new(
        mitm: Arc<MitmService>,
        tasks: Tasks,
        life: Arc<Lifecycle>,
        budget: Option<HostBudget>,
    ) -> Self {
        Self {
            life,
            levels: Mutex::default(),
            publisher: PressurePublisher::new(),
            wake: Arc::default(),
            mitm,
            tasks,
            budget: budget.map(Arc::new),
        }
    }

    pub(crate) fn budget(&self) -> Option<&HostBudget> {
        self.budget.as_deref()
    }

    pub(crate) fn gauge(self: &Arc<Self>) -> Option<Arc<dyn MemoryGauge>> {
        let budget = self.budget.clone()?;
        let arbiter = Arc::downgrade(self);
        Some(Arc::new(BudgetGauge { budget, arbiter }))
    }

    pub(super) fn wake(&self) -> &Arc<Notify> {
        &self.wake
    }

    /// Work that found the process where the watchdog arms. Between two samples of an unarmed
    /// watchdog it can go far past that; an armed one keeps its own pace.
    fn line_reached(&self) {
        if lock(&self.levels).watchdog == MemoryPressure::None {
            self.wake.notify_one();
        }
    }

    fn publish_locked(&self, levels: &mut Levels, release: Release) {
        let level = levels.effective();
        let before = std::mem::replace(&mut levels.published, level);
        if level != before {
            self.publisher.set(level);
            self.mitm.set_pressure(level);
        }
        let is_due = levels
            .caches_released
            .is_none_or(|at| at.elapsed() >= PRESSURE_HOLD);
        let release = if level > before && is_due {
            Release::Caches
        } else {
            release
        };
        if release == Release::Caches {
            levels.caches_released = Some(Instant::now());
            self.mitm.release_caches();
        }
        if release > Release::Nothing {
            release_shared_pools();
            self.tasks
                .spawn_blocking(concord_platform::release_free_memory);
        }
    }

    fn clear_locked(&self, levels: &mut Levels) {
        levels.host = None;
        levels.watchdog = MemoryPressure::None;
        self.publish_locked(levels, Release::Nothing);
    }

    /// Claims the lifetime and clears in one hold of `levels`, after any action under way.
    pub(crate) fn seal(&self) -> Option<Claim> {
        let mut levels = lock(&self.levels);
        let claim = self.life.claim()?;
        self.clear_locked(&mut levels);
        Some(claim)
    }

    pub(crate) fn clear(&self) {
        self.clear_locked(&mut lock(&self.levels));
    }

    pub(crate) fn install_mitm<T>(&self, swap: impl FnOnce(MemoryPressure) -> T) -> T {
        let levels = lock(&self.levels);
        swap(levels.effective())
    }

    /// The token check and synchronous effects share the lock used by revocation and `clear`.
    pub(super) fn with_watchdog_action<T>(
        &self,
        stop: &CancellationToken,
        action: impl FnOnce(&mut Levels) -> T,
    ) -> Option<T> {
        let mut levels = lock(&self.levels);
        if stop.is_cancelled() || !self.life.is_open() {
            return None;
        }
        Some(action(&mut levels))
    }

    pub(super) fn write_watchdog_locked(
        &self,
        levels: &mut Levels,
        level: MemoryPressure,
        release: Release,
    ) {
        levels.watchdog = level;
        self.publish_locked(levels, release);
    }

    pub(super) fn retire_watchdog(&self, stop: &CancellationToken) {
        let mut levels = lock(&self.levels);
        stop.cancel();
        self.write_watchdog_locked(&mut levels, MemoryPressure::None, Release::Nothing);
    }

    /// Whether the signal counts: it tells of pressure, and the lifetime is open. With a budget it
    /// is no level of its own, as `sing-box v1.15.0-alpha.13`
    /// `service/oomkiller/timer_darwin.go:5-16` releases memory on it and polls.
    pub(super) fn set_host(self: &Arc<Self>, level: i32) -> bool {
        let level = reported(level);
        let mut levels = lock(&self.levels);
        if level == MemoryPressure::None || !self.life.is_open() {
            return false;
        }
        if self.budget.is_some() {
            self.publish_locked(&mut levels, Release::Caches);
            return true;
        }
        let held = levels.hold_host(level);
        self.publish_locked(&mut levels, Release::Nothing);
        drop(levels);
        if let Some(stop) = held {
            let deadline = Instant::now() + PRESSURE_HOLD;
            self.tasks
                .spawn_to_end(run_host_hold_timer(Arc::downgrade(self), deadline, stop));
        }
        true
    }
}

struct BudgetGauge {
    budget: Arc<HostBudget>,
    arbiter: Weak<PressureArbiter>,
}

impl MemoryGauge for BudgetGauge {
    fn left(&self) -> Option<u64> {
        self.pressure_with(0);
        let reach = concord_platform::process_memory_reach()?;
        Some(self.budget.lines().trigger.saturating_sub(reach))
    }

    fn pressure_with(&self, more: u64) -> MemoryPressure {
        let Some(used) = concord_platform::process_memory_footprint() else {
            return MemoryPressure::None;
        };
        let level = self.budget.lines().pressure_at(used.saturating_add(more));
        if level > MemoryPressure::None
            && let Some(arbiter) = self.arbiter.upgrade()
        {
            arbiter.line_reached();
        }
        level
    }
}

async fn run_host_hold_timer(
    weak: Weak<PressureArbiter>,
    deadline: Instant,
    stop: CancellationToken,
) {
    if stop
        .run_until_cancelled(tokio::time::sleep_until(deadline))
        .await
        .is_none()
    {
        return;
    }
    let Some(arbiter) = weak.upgrade() else {
        return;
    };
    let mut levels = lock(&arbiter.levels);
    if !stop.is_cancelled() {
        levels.host = None;
        arbiter.publish_locked(&mut levels, Release::Nothing);
    }
}
