//! The memory budget of a host whose system kills the process at a limit, kept whether a watchdog runs or not.

use std::num::NonZeroU64;

use arc_swap::ArcSwap;
use concord_common::pressure::MemoryPressure;

use super::{Thresholds, WatchdogConfig};
use crate::host::MemoryBudget;

pub(crate) struct HostBudget {
    own: MemoryBudget,
    lines: ArcSwap<Thresholds>,
}

impl HostBudget {
    pub(crate) fn new(own: MemoryBudget) -> Self {
        Self {
            own,
            lines: ArcSwap::from_pointee(Thresholds::of_host(own)),
        }
    }

    pub(crate) fn lines(&self) -> Thresholds {
        **self.lines.load()
    }

    pub(super) fn lines_under(&self, config: WatchdogConfig) -> Thresholds {
        let own = self.own;
        Thresholds::of_host(MemoryBudget {
            limit: NonZeroU64::new(config.memory_limit).unwrap_or(own.limit),
            safety_margin: NonZeroU64::new(config.safety_margin).unwrap_or(own.safety_margin),
            ..own
        })
    }

    pub(super) fn set(&self, lines: Thresholds) {
        self.lines.store(lines.into());
    }
}

impl Thresholds {
    /// A safety margin set so wide that the second tier is due first has both begin there.
    fn of_host(budget: MemoryBudget) -> Self {
        let lines = Self::below(budget.limit.get(), budget.safety_margin.get());
        let tight = lines.limit.saturating_sub(budget.tight_margin.get());
        Self {
            armed: tight.min(lines.rearm),
            ..lines
        }
    }

    pub(super) fn pressure_at(&self, usage: u64) -> MemoryPressure {
        if usage >= self.rearm {
            MemoryPressure::Critical
        } else if usage >= self.armed {
            MemoryPressure::Warning
        } else {
            MemoryPressure::None
        }
    }
}
