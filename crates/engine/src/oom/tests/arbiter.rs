use super::*;
use crate::oom::arbiter::Release;

#[tokio::test(start_paused = true)]
async fn arbiter_separates_host_hold_and_watchdog_continuous_state() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let fx = EngineFixture::new_async().await;
    let source = ControllableSource::new(false, sample(91 * MIB, None));
    let (watchdog, tracker) = fx.watchdog(source);
    watchdog.apply(limit(100 * MIB), true);
    wait_for_pressure(MemoryPressure::Warning).await;

    fx.engine.set_pressure(3);
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::Critical
    );
    tokio::time::advance(Duration::from_secs(61)).await;
    wait_for_pressure(MemoryPressure::Warning).await;

    fx.engine.set_pressure(3);
    watchdog.stop();
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::Critical
    );
    finish_tasks(tracker).await;
    fx.engine.shutdown().await;
    assert_eq!(
        concord_common::pressure::memory_pressure(),
        MemoryPressure::None
    );
}

#[tokio::test(start_paused = true)]
async fn host_pressure_hold_expires_sixty_seconds_after_the_last_signal_it_accepts() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let fx = EngineFixture::new_async().await;
    assert!(fx.engine.watchdog_config().is_none());
    let advance = async |secs| {
        tokio::time::advance(Duration::from_secs(secs)).await;
        tokio::task::yield_now().await;
        concord_common::pressure::memory_pressure()
    };

    fx.engine.set_pressure(1);
    assert_eq!(advance(50).await, MemoryPressure::Warning);
    fx.engine.set_pressure(1);
    assert_eq!(advance(59).await, MemoryPressure::Warning);
    advance(1).await;
    wait_for_pressure(MemoryPressure::None).await;

    fx.engine.set_pressure(3);
    assert_eq!(advance(30).await, MemoryPressure::Critical);
    fx.engine.set_pressure(1);
    assert_eq!(advance(29).await, MemoryPressure::Critical);
    advance(1).await;
    wait_for_pressure(MemoryPressure::None).await;
    fx.engine.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn a_level_that_rises_gives_memory_back_at_most_once_a_minute() {
    let _guard = PROCESS_PRESSURE_LOCK.lock().await;
    let fx = EngineFixture::new_async().await;
    let arbiter = fx.engine.memory.pressure();
    let pool = concord_tun::testing::registered_chunk_pool();
    let cached_after = |level| {
        let action =
            |levels: &mut _| arbiter.write_watchdog_locked(levels, level, Release::Nothing);
        arbiter
            .with_watchdog_action(&CancellationToken::new(), action)
            .unwrap();
        pool.cached()
    };
    pool.seed_cached_chunk();
    assert_eq!(cached_after(MemoryPressure::Warning), 0);
    cached_after(MemoryPressure::None);
    pool.seed_cached_chunk();
    assert_eq!(cached_after(MemoryPressure::Warning), 1);
    tokio::time::advance(Duration::from_secs(60)).await;
    assert_eq!(cached_after(MemoryPressure::Warning), 1, "it did not rise");
    assert_eq!(cached_after(MemoryPressure::Critical), 0);
    fx.engine.shutdown().await;
}
