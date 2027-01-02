//! A host whose system kills the process at a limit.

use super::*;
use crate::oom::arbiter::Release;

const IOS: WatchdogConfig = WatchdogConfig {
    enabled: true,
    memory_limit: 0,
    safety_margin: 0,
    report_only: false,
};

fn ios() -> HostBudget {
    HostBudget::new(crate::HostProfile::ios().resources.memory.unwrap())
}

fn limited(limit: u64, margin: u64) -> crate::HostProfile {
    let mut host = crate::HostProfile::native();
    host.resources.memory = Some(crate::MemoryBudget {
        limit: limit.try_into().unwrap(),
        safety_margin: margin.try_into().unwrap(),
        tight_margin: margin.try_into().unwrap(),
    });
    host
}

#[test]
fn an_iphone_gives_way_in_two_tiers_before_it_closes_every_connection() {
    let mut core = WatchdogCore::with_policy(IOS, ActivePolicy::Host(ios().lines()));
    let closes = Some(TriggerAction::Enforce(TriggerReason::Threshold));
    let begun = Instant::now();
    for (at, (usage, pressure, trigger)) in [
        (35, MemoryPressure::None, None),
        (36, MemoryPressure::Warning, None),
        (41, MemoryPressure::Warning, None),
        (42, MemoryPressure::Critical, None),
        (45, MemoryPressure::Critical, None),
        (46, MemoryPressure::Critical, closes),
        (48, MemoryPressure::Critical, None),
        (43, MemoryPressure::Critical, None),
        (46, MemoryPressure::Critical, None),
        (41, MemoryPressure::Warning, None),
        (46, MemoryPressure::Critical, closes),
        (30, MemoryPressure::None, None),
    ]
    .into_iter()
    .enumerate()
    {
        let now = begun + MIN_INTERVAL * at as u32;
        let outcome = core.tick(now, sample(usage * MIB, None), 0);
        assert_eq!(
            (outcome.pressure, outcome.trigger),
            (pressure, trigger),
            "{usage} MiB, sample {at}"
        );
    }
}

#[test]
fn connections_closed_early_for_a_steep_rise_leave_the_line_to_close_the_next_ones() {
    let mut core = WatchdogCore::with_policy(IOS, ActivePolicy::Host(ios().lines()));
    let begun = Instant::now();
    core.notify_external_pressure();
    let mut tick = |at: u32, usage: u64| {
        let outcome = core.tick(begun + MIN_INTERVAL * at, sample(usage * MIB, None), 0);
        (outcome.pressure, outcome.trigger)
    };
    assert_eq!(tick(0, 20), (MemoryPressure::None, None));
    let early = Some(TriggerAction::Enforce(TriggerReason::Rate));
    assert_eq!(tick(1, 40), (MemoryPressure::Warning, early));
    let at_the_line = Some(TriggerAction::Enforce(TriggerReason::Threshold));
    assert_eq!(tick(2, 47), (MemoryPressure::Critical, at_the_line));
}

#[test]
fn a_margin_the_user_sets_moves_the_lines_and_keeps_them_in_order() {
    let lines = |memory_limit: u64, safety_margin: u64| {
        let lines = ios().lines_under(WatchdogConfig {
            memory_limit: memory_limit * MIB,
            safety_margin: safety_margin * MIB,
            ..IOS
        });
        [lines.armed, lines.rearm, lines.trigger].map(|line| line / MIB)
    };
    assert_eq!(lines(0, 0), [36, 42, 46]);
    assert_eq!(lines(0, 8), [34, 34, 42]);
    assert_eq!(lines(30, 0), [16, 22, 26]);
}

#[tokio::test]
async fn work_keeps_to_the_budget_before_a_watchdog_runs_and_after_it_stopped() {
    const OWN: u64 = 1 << 40;
    const SET: u64 = 1 << 39;
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let fx = EngineFixture::on(limited(OWN, 1)).await;
    let gauge = fx.engine.memory.pressure().gauge().unwrap();
    let keeps_to = |limit: u64| {
        let left = gauge.left().unwrap();
        assert!((limit / 2..limit).contains(&left), "{left} of {limit}");
    };
    keeps_to(OWN);
    let options = CoreOptions {
        memory_limit: Some(SET),
        ..Default::default()
    };
    fx.setup_yaml("mixed-port: 0\n", options).await;
    assert_eq!(fx.engine.watchdog_config(), None);
    keeps_to(SET);
    fx.engine.start_listeners().await;
    assert!(fx.engine.watchdog_config().is_some());
    fx.engine.stop_listeners().await;
    assert_eq!(fx.engine.watchdog_config(), None);
    keeps_to(SET);
    fx.engine.shutdown().await;
}

#[tokio::test]
async fn a_host_with_a_budget_goes_by_the_reading_and_gives_memory_back_on_a_signal() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let fx = EngineFixture::on(limited(1 << 40, 1)).await;
    let pool = concord_tun::testing::registered_chunk_pool();
    for level in [1, 3, 3] {
        pool.seed_cached_chunk();
        fx.engine.set_pressure(level);
        assert_eq!(pool.cached(), 0);
        assert_eq!(
            concord_common::pressure::memory_pressure(),
            MemoryPressure::None
        );
    }
    fx.engine.shutdown().await;
}

#[tokio::test]
async fn work_that_finds_memory_tight_has_an_unarmed_watchdog_sample_at_once() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    // The test process is past every line of it; the watchdog reads what `source` gives.
    let fx = EngineFixture::on(limited(3, 1)).await;
    let source = ControllableSource::new(false, sample(0, None));
    let (watchdog, tracker) = fx.watchdog(source.clone());
    let arbiter = fx.engine.memory.pressure();
    let gauge = arbiter.gauge().unwrap();
    watchdog.apply(IOS, true);
    source.wait_for_next_sample(0).await;
    *lock(&source.current) = sample(1, None);
    assert_eq!(gauge.pressure_with(0), MemoryPressure::Critical);
    wait_for_pressure(MemoryPressure::Critical).await;
    watchdog.stop();
    finish_tasks(tracker).await;

    let wake = arbiter.wake().clone();
    let armed = CancellationToken::new();
    arbiter.with_watchdog_action(&armed, |levels| {
        arbiter.write_watchdog_locked(levels, MemoryPressure::Warning, Release::Nothing);
    });
    gauge.pressure_with(0);
    assert!(poll_once(&mut Box::pin(wake.notified())).await.is_pending());
    arbiter.retire_watchdog(&armed);
    fx.engine.shutdown().await;
}
