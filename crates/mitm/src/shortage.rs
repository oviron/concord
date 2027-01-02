use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::fmt;
use std::hash::Hash;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use concord_common::Undecrypted;
use concord_common::pressure::MemoryPressure;
use concord_common::sync::lock;
use tokio::time::Instant;

use crate::rules::BodyRewrite;
use crate::script::ScriptError;

const TELL_AGAIN: Duration = Duration::from_secs(60);

/// Hosts told of at once; past them the counts start over.
const MAX_TOLD_HOSTS: usize = 256;

/// The copies of a body alive at once while it is worked on: as it came, decoded, as the work
/// returned it, and on its way out.
pub(crate) const BODY_COPIES: usize = 4;

/// A script's heap before it touches a body: the prelude, and as much again to work in.
const SCRIPT_BASE: u64 = 4 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Shortage {
    Memory,
    Bodies,
    Size,
    Encoding,
    Depth,
    Turn,
    Time,
    Failed,
    Rewrite,
}

impl fmt::Display for Shortage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Shortage::Memory => "it needs more memory than is left",
            Shortage::Bodies => "the bodies being worked on fill the buffer",
            Shortage::Size => {
                "the body is over its size limit or what the memory left allows, or in an encoding not read here"
            }
            Shortage::Encoding => "the body does not decode as its Content-Encoding says",
            Shortage::Depth => "what it gave is nested too deep",
            Shortage::Rewrite => "a rewrite of the body before it was left undone",
            Shortage::Turn => "it got no turn in time",
            Shortage::Time => "it did not finish in time",
            Shortage::Failed => "it failed",
        })
    }
}

#[derive(Debug)]
pub(crate) enum Unrun {
    Short(Shortage),
    Failed(ScriptError),
}

impl From<ScriptError> for Unrun {
    fn from(err: ScriptError) -> Unrun {
        Unrun::Failed(err)
    }
}

impl From<Unrun> for ScriptError {
    fn from(unrun: Unrun) -> ScriptError {
        match unrun {
            Unrun::Short(why) => ScriptError(why.to_string()),
            Unrun::Failed(err) => err,
        }
    }
}

struct Told {
    at: Instant,
    since: u32,
}

/// What to add to the line of `key`, `None` while the last one is under [`TELL_AGAIN`] old.
fn due<K: Eq + Hash>(told: &mut HashMap<K, Told>, key: K) -> Option<String> {
    let now = Instant::now();
    told.retain(|_, told| told.since > 0 || now.duration_since(told.at) < TELL_AGAIN);
    let first = Told { at: now, since: 0 };
    let since = match told.entry(key) {
        Entry::Vacant(new) => {
            new.insert(first);
            0
        }
        Entry::Occupied(mut told) if now.duration_since(told.get().at) < TELL_AGAIN => {
            let since = &mut told.get_mut().since;
            *since = since.saturating_add(1);
            return None;
        }
        Entry::Occupied(mut told) => told.insert(first).since,
    };
    Some(match since {
        0 => String::new(),
        more => format!(" ({more} more since last told)"),
    })
}

#[derive(Default)]
struct ToldAll {
    work: HashMap<(Shortage, String), Told>,
    hosts: HashMap<(Undecrypted, String), Told>,
}

/// The memory budget of a host, read as it is asked. Asked where memory is tight, it has the
/// host's watchdog sample at once.
pub trait MemoryGauge: Send + Sync {
    /// What is left before the host closes every connection.
    fn left(&self) -> Option<u64>;

    fn pressure_with(&self, more: u64) -> MemoryPressure;
}

pub(crate) struct Room {
    gauge: Option<Arc<dyn MemoryGauge>>,
    told: Mutex<ToldAll>,
}

impl Room {
    pub(crate) fn new(gauge: Option<Arc<dyn MemoryGauge>>) -> Arc<Room> {
        Arc::new(Room {
            gauge,
            told: Mutex::default(),
        })
    }

    /// Where the host sets no memory limit, a body over a size limit is the user's own setting.
    pub(crate) fn minor(&self, why: Shortage) -> bool {
        self.gauge.is_none() && why == Shortage::Size
    }

    pub(crate) fn left(&self) -> Option<u64> {
        self.gauge.as_ref()?.left()
    }

    /// The most of a body to read of the `limit` its line sets, asked once before reading it. It
    /// leaves room for another one as large; what takes more is left to the host's watchdog.
    pub(crate) fn body_limit(&self, limit: i64) -> i64 {
        self.left().map_or(limit, |left| {
            limit.min(i64::try_from(left / (2 * BODY_COPIES as u64)).unwrap_or(i64::MAX))
        })
    }

    pub(crate) fn alert(&self) {
        if let Some(gauge) = &self.gauge {
            gauge.pressure_with(0);
        }
    }

    pub(crate) fn tell(&self, why: Shortage, work: &str, host: &str) {
        let Some(more) = due(&mut lock(&self.told).work, (why, work.to_owned())) else {
            return;
        };
        if self.minor(why) {
            tracing::info!("[MITM] {work} left {host} as it came: {why}{more}");
        } else {
            tracing::warn!("[MITM] {work} left {host} as it came: {why}{more}");
        }
    }

    pub(crate) fn tell_undecrypted(
        &self,
        why: Undecrypted,
        host: &str,
        error: Option<&dyn fmt::Display>,
    ) {
        let more = {
            let hosts = &mut lock(&self.told).hosts;
            let key = (why, host.to_owned());
            if hosts.len() >= MAX_TOLD_HOSTS && !hosts.contains_key(&key) {
                hosts.clear();
            }
            due(hosts, key)
        };
        let Some(more) = more else {
            return;
        };
        let error = error.map(|error| format!(": {error}")).unwrap_or_default();
        if why == Undecrypted::Sessions {
            tracing::warn!("[MITM] {host} is not decrypted: {why}{error}{more}");
        } else {
            tracing::info!("[MITM] {host} is not decrypted: {why}{error}{more}");
        }
    }
}

pub(crate) fn fits(left: Option<u64>, bytes: usize) -> bool {
    left.is_none_or(|left| bytes as u64 <= left)
}

/// The heap of a run over a body of `body` bytes, less the copy of it the run may return. `None`
/// when none is left.
pub(crate) fn script_heap(left: Option<u64>, body: usize, slot: u64) -> Option<u64> {
    let heap = match (left, body) {
        (None, _) => slot,
        (Some(left), 0) => left.max(SCRIPT_BASE),
        (Some(left), body) => left.saturating_sub(body as u64),
    };
    (heap > 0).then(|| heap.min(slot))
}

pub(crate) fn rewrites(rules: &[Arc<BodyRewrite>]) -> String {
    let mut names: Vec<&str> = Vec::new();
    for rule in rules {
        let name = rule.module.as_deref().unwrap_or("the profile");
        if !names.contains(&name) {
            names.push(name);
        }
    }
    format!("body rewrite of {}", names.join(", "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn work_fits_up_to_the_line_and_anywhere_without_one() {
        assert!(fits(Some(12), 12));
        assert!(!fits(Some(12), 13));
        assert!(!fits(Some(0), 1));
        assert!(fits(None, usize::MAX));
    }

    #[tokio::test(start_paused = true)]
    async fn work_left_undone_is_told_once_a_minute_with_the_count() {
        let (logs, guard) = crate::testing::capture_warnings();
        let room = Room::new(None);
        for _ in 0..3 {
            room.tell(Shortage::Memory, "script Ads", "a.test");
        }
        room.tell(Shortage::Memory, "script Feed", "a.test");
        tokio::time::advance(TELL_AGAIN).await;
        room.tell(Shortage::Memory, "script Ads", "b.test");
        drop(guard);
        let lines = lock(&logs);
        assert_eq!(lines.len(), 3, "{lines:?}");
        assert!(lines[0].contains("script Ads left a.test"), "{lines:?}");
        assert!(lines[1].contains("script Feed"), "{lines:?}");
        assert!(lines[2].contains("(2 more since last told)"), "{lines:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn large_bodies_without_a_memory_limit_are_one_info_line_a_minute() {
        let said = crate::testing::Diagnostics::installed();
        let (warnings, guard) = crate::testing::capture_warnings();
        let bounded = Room::new(Some(crate::testing::FakeGauge::new(0)));
        bounded.tell(Shortage::Size, "script Video", "a.test");
        drop(guard);
        assert_eq!(lock(&warnings).len(), 1);
        let room = Room::new(None);
        let lines = || said.text().matches("script Video left").count();
        let before = lines();
        for _ in 0..50 {
            room.tell(Shortage::Size, "script Video", "a.test");
        }
        assert_eq!(lines() - before, 1);
        tokio::time::advance(TELL_AGAIN).await;
        room.tell(Shortage::Size, "script Video", "a.test");
        assert_eq!(lines() - before, 2);
        tokio::time::advance(TELL_AGAIN).await;
        let (warnings, guard) = crate::testing::capture_warnings();
        room.tell(Shortage::Size, "script Video", "a.test");
        drop(guard);
        assert!(lock(&warnings).is_empty());
    }
}
