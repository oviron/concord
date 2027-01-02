use std::sync::Arc;

use concord_common::stream_buffer::StreamBuffer;
use concord_common::{PacketBuf, Tasks};
use concord_tunnel::{ConnTable, Tunnel};

use super::arbiter::{Levels, PressureArbiter, Release};
use super::{TickOutcome, TriggerAction};
use crate::engine::Engine;

pub(crate) fn release_shared_pools() {
    PacketBuf::release_shared();
    StreamBuffer::release_shared();
    concord_tun::trim_pools();
    concord_platform::SplicePipe::trim_pool();
}

pub(super) struct EngineWatchdogHost {
    pub(super) table: Arc<ConnTable>,
    pub(super) tunnel: Tunnel,
    pub(super) pressure: Arc<PressureArbiter>,
    pub(super) tasks: Tasks,
}

impl EngineWatchdogHost {
    pub(super) fn apply_outcome(&self, levels: &mut Levels, outcome: TickOutcome) {
        if matches!(outcome.trigger, Some(TriggerAction::Enforce(_))) {
            self.table.close_all();
            if let Some(runtime) = self.tunnel.runtime() {
                runtime.outbounds.reset_sessions();
                runtime.dns.reset_connections_and_clear_cache();
            }
        }

        let release = if outcome.trigger.is_some() {
            Release::Caches
        } else if outcome.idle_release {
            Release::Pools
        } else {
            Release::Nothing
        };
        self.pressure
            .write_watchdog_locked(levels, outcome.pressure, release);
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.memory.stop();
        self.memory.pressure().clear();
    }
}

impl Engine {
    pub fn release_memory(&self) {
        release_shared_pools();
        concord_platform::release_free_memory();
    }

    pub fn set_pressure(&self, level: i32) {
        self.memory.set_host_level(level);
    }

    /// Whether the process is where the watchdog closes every connection of a host with a budget.
    pub fn is_out_of_memory(&self) -> bool {
        let used = concord_platform::process_memory_footprint();
        let budget = self.memory.pressure().budget();
        budget.is_some_and(|budget| used.is_some_and(|used| used >= budget.lines().trigger))
    }
}
