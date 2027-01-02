use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use concord_common::sync::lock;
use concord_common::{CoreOptions, Tasks};
use concord_config::general::General;
use concord_tunnel::{ConnTable, Tunnel};
use tokio_util::sync::CancellationToken;

use super::arbiter::PressureArbiter;
use super::host::EngineWatchdogHost;
use super::sampler::{RunArgs, run_loop};
use super::{
    ActivePolicy, HostBudget, MemorySource, PlatformMemory, PolicyResolution, Thresholds,
    WatchdogConfig,
};
use crate::engine::{Lifecycle, MitmService};
use crate::host::ResourceProfile;

struct Running {
    config: WatchdogConfig,
    stop: CancellationToken,
}

/// What a configuration asks of the watchdog, decided before the commit that installs it.
pub(crate) struct WatchdogPlan {
    lines: Option<Thresholds>,
    step: Step,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Keep,
    Stop,
    Start(WatchdogConfig, ActivePolicy),
}

/// The watchdog changes only under the engine's config lock, and as the engine drops.
pub(crate) struct Memory {
    host: Arc<EngineWatchdogHost>,
    source: Arc<dyn MemorySource>,
    /// The host profile's budget, or the command line's once that is set.
    startup: ArcSwap<CoreOptions>,
    slot: Mutex<Option<Running>>,
}

impl Memory {
    pub(crate) fn for_engine(
        table: Arc<ConnTable>,
        tunnel: Tunnel,
        mitm: Arc<MitmService>,
        tasks: Tasks,
        life: Arc<Lifecycle>,
        resources: &ResourceProfile,
    ) -> Self {
        let host = EngineWatchdogHost {
            table,
            tunnel,
            pressure: Arc::new(PressureArbiter::new(
                mitm,
                tasks.clone(),
                life,
                resources.memory.map(HostBudget::new),
            )),
            tasks,
        };
        let memory = Self::new(host, Arc::new(PlatformMemory));
        memory.startup.store(Arc::new(resources.startup_options()));
        memory
    }

    pub(super) fn new(host: EngineWatchdogHost, source: Arc<dyn MemorySource>) -> Self {
        Self {
            host: Arc::new(host),
            source,
            startup: ArcSwap::default(),
            slot: Mutex::new(None),
        }
    }

    pub(crate) fn pressure(&self) -> &Arc<PressureArbiter> {
        &self.host.pressure
    }

    pub(crate) fn set_startup(&self, options: &CoreOptions) {
        self.startup.store(Arc::new(CoreOptions {
            memory_watchdog: options.memory_watchdog,
            memory_limit: options.memory_limit,
            memory_safety_margin: options.memory_safety_margin,
            memory_report_only: options.memory_report_only,
            ..Default::default()
        }));
    }

    pub(crate) fn wanted(&self, options: &CoreOptions, general: &General) -> WatchdogConfig {
        WatchdogConfig::from_sources(options, &self.startup.load(), general)
    }

    pub(crate) fn active_config(&self) -> Option<WatchdogConfig> {
        lock(&self.slot).as_ref().map(|live| live.config)
    }

    /// A watchdog already running the same configuration is kept without probing again.
    pub(crate) fn prepare(&self, config: WatchdogConfig, running: bool) -> WatchdogPlan {
        let budget = self.host.pressure.budget();
        let lines = budget.map(|budget| budget.lines_under(config));
        let step = if running {
            self.step(config, lines)
        } else {
            Step::Stop
        };
        WatchdogPlan { lines, step }
    }

    fn step(&self, config: WatchdogConfig, lines: Option<Thresholds>) -> Step {
        if self.active_config() == Some(config) {
            return Step::Keep;
        }
        match ActivePolicy::select(config, lines, || self.source.available_supported()) {
            PolicyResolution::Run(policy) => Step::Start(config, policy),
            PolicyResolution::Disable => Step::Stop,
            PolicyResolution::Unavailable => {
                tracing::warn!(
                    "[OOM] the candidate configuration cannot start the watchdog: available memory \
                     is unreadable or unsupported here (set memory-limit)"
                );
                Step::Stop
            }
        }
    }

    /// Stops what `plan` does not keep and withdraws its pressure.
    pub(crate) fn retire(&self, plan: &WatchdogPlan) {
        if plan.step != Step::Keep {
            self.stop();
        }
    }

    pub(crate) fn start(&self, plan: WatchdogPlan) {
        if let (Some(budget), Some(lines)) = (self.host.pressure.budget(), plan.lines) {
            budget.set(lines);
        }
        if let Step::Start(config, policy) = plan.step {
            let running = self.spawn(config, policy);
            *lock(&self.slot) = Some(running);
        }
    }

    pub(crate) fn apply(&self, config: WatchdogConfig, running: bool) {
        let plan = self.prepare(config, running);
        self.retire(&plan);
        self.start(plan);
    }

    pub(crate) fn stop(&self) {
        if let Some(live) = lock(&self.slot).take() {
            self.host.pressure.retire_watchdog(&live.stop);
        }
    }

    fn spawn(&self, config: WatchdogConfig, policy: ActivePolicy) -> Running {
        let stop = CancellationToken::new();
        self.host.tasks.spawn_to_end(run_loop(RunArgs {
            host: Arc::clone(&self.host),
            source: Arc::clone(&self.source),
            config,
            policy,
            stop: stop.clone(),
            wake: Arc::clone(self.host.pressure.wake()),
        }));
        Running { config, stop }
    }

    pub(super) fn set_host_level(&self, level: i32) {
        if self.host.pressure.set_host(level) {
            self.notify_external_pressure();
        }
    }

    pub(super) fn notify_external_pressure(&self) {
        if lock(&self.slot).is_some() {
            self.host.pressure.wake().notify_one();
        }
    }
}
