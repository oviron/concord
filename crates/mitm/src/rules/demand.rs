//! Where an engine's rules live: in memory for as long as it runs or, where the host takes
//! memory back, only while its connections use them.

use std::borrow::Cow;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use bytes::Bytes;
use concord_common::Tasks;
use concord_common::sync::lock;
use concord_config::mitm::{LineError, MitmDef};
use tokio::sync::watch;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use super::Rules;
use super::resource::AppliedFiles;
use crate::activity::{Activity, ActivityGuard, idle_watch};
use crate::config::recompile_rules;
use crate::engine::Core;
use crate::limits::Pressure;
use crate::regexes::Regexes;
use crate::script::{Script, Scripts};

/// How long rules that nothing uses stay in memory, from the apply that compiled them on.
const RULES_IDLE: Duration = Duration::from_secs(60);
/// The longest a request waits for the rules; it then goes on without them.
const RULES_WAIT: Duration = Duration::from_secs(10);
/// The longest rules built without a file that could not be read stay before they are built again.
const PARTIAL_MOST: Duration = Duration::from_secs(15);

pub(crate) enum RuleStore {
    Resident(Arc<Rules>),
    OnDemand(Arc<Demand>),
}

impl RuleStore {
    pub(crate) fn on_demand(recipe: Recipe, applied: Rules) -> RuleStore {
        RuleStore::OnDemand(Arc::new(Demand {
            recipe: Arc::new(recipe),
            stage: Mutex::new(Stage::Ready(Arc::new(applied))),
            in_use: Arc::default(),
        }))
    }

    pub(crate) fn watch_applied(&self, core: &Arc<Core>) {
        if let RuleStore::OnDemand(demand) = self
            && core.config.plain_http
        {
            let keeper = Keeper {
                core: core.clone(),
                demand: demand.clone(),
                done: None,
            };
            core.tasks.spawn(keeper.keep());
        }
    }

    pub(crate) fn access(&self) -> RuleAccess {
        match self {
            RuleStore::Resident(rules) => RuleAccess::Resident(rules.clone()),
            RuleStore::OnDemand(demand) => RuleAccess::OnDemand {
                demand: demand.clone(),
                registered: OnceLock::new(),
            },
        }
    }

    pub(crate) fn source_of(&self, script: &Script, core: &Core) -> Option<ScriptSource> {
        match self {
            RuleStore::Resident(_) => None,
            RuleStore::OnDemand(demand) => Some(ScriptSource {
                recipe: demand.recipe.clone(),
                path: script.path.clone(),
                tasks: core.tasks.clone(),
                replaced: core.replaced.clone(),
                pressure: core.shared.pressure.clone(),
            }),
        }
    }
}

pub(crate) struct Replaced;

pub(crate) enum RuleAccess {
    Resident(Arc<Rules>),
    OnDemand {
        demand: Arc<Demand>,
        /// Keeps the rules in memory from the connection's first request to its end.
        registered: OnceLock<ActivityGuard>,
    },
}

impl RuleAccess {
    pub(crate) async fn borrow(&self, core: &Arc<Core>) -> Result<Cow<'_, Arc<Rules>>, Replaced> {
        let (demand, registered) = match self {
            RuleAccess::Resident(rules) => return Ok(Cow::Borrowed(rules)),
            RuleAccess::OnDemand { demand, registered } => (demand, registered),
        };
        registered.get_or_init(|| demand.in_use.begin());
        if core.replaced.is_cancelled() {
            return Err(Replaced);
        }
        let rules = match demand.join(core) {
            Joined::Ready(rules) => rules,
            Joined::Building(round) => Box::pin(built(round, &core.replaced)).await?,
        };
        Ok(Cow::Owned(rules))
    }
}

/// One build: its rules once they are there, closed without them if it fails.
type Round = watch::Receiver<Option<Arc<Rules>>>;

enum Stage {
    Absent,
    Building(Round),
    Ready(Arc<Rules>),
}

enum Joined {
    Building(Round),
    Ready(Arc<Rules>),
}

pub(crate) struct Demand {
    recipe: Arc<Recipe>,
    stage: Mutex<Stage>,
    in_use: Arc<Activity>,
}

impl Demand {
    fn join(self: &Arc<Self>, core: &Arc<Core>) -> Joined {
        let (done, round) = {
            let mut stage = lock(&self.stage);
            match &*stage {
                Stage::Ready(rules) => return Joined::Ready(rules.clone()),
                Stage::Building(round) => return Joined::Building(round.clone()),
                Stage::Absent => {}
            }
            let (done, round) = watch::channel(None);
            *stage = Stage::Building(round.clone());
            (done, round)
        };
        let keeper = Keeper {
            core: core.clone(),
            demand: self.clone(),
            done: Some(done),
        };
        core.tasks.spawn(keeper.keep());
        Joined::Building(round)
    }

    /// Memory running short ends it only while nothing uses them: a build soon after takes more.
    async fn unused(&self, pressure: &Pressure) {
        let idle = idle_watch(self.in_use.clone(), RULES_IDLE);
        tokio::pin!(idle);
        loop {
            tokio::select! {
                () = &mut idle => return,
                () = pressure.released() => {}
            }
            if self.in_use.is_idle() {
                return;
            }
        }
    }
}

async fn built(mut round: Round, replaced: &CancellationToken) -> Result<Arc<Rules>, Replaced> {
    let ready = async {
        let rules = round.wait_for(Option::is_some).await.ok()?;
        rules.clone()
    };
    let rules = tokio::select! {
        biased;
        () = replaced.cancelled() => return Err(Replaced),
        rules = timeout(RULES_WAIT, ready) => rules.ok().flatten(),
    };
    Ok(rules.unwrap_or_else(|| {
        tracing::warn!("[MITM] the rules are not ready; a request goes on without them");
        Arc::default()
    }))
}

struct Keeper {
    core: Arc<Core>,
    demand: Arc<Demand>,
    /// Closed after `drop` has run, so that whoever it wakes finds the rules absent.
    done: Option<watch::Sender<Option<Arc<Rules>>>>,
}

impl Keeper {
    async fn keep(mut self) {
        let (core, demand) = (self.core.clone(), self.demand.clone());
        let kept = async {
            let shared = &core.shared;
            let mut whole = true;
            if self.done.is_some() {
                let recipe = demand.recipe.clone();
                let regexes = shared.regexes.section();
                let build = move || recipe.build(&regexes);
                match core.tasks.spawn_blocking(build).await {
                    Ok((rules, read_all)) => {
                        self.publish(Arc::new(rules));
                        whole = read_all;
                    }
                    Err(err) => return tracing::warn!("[MITM] the rules were not built: {err}"),
                }
            }
            let most = if whole { Duration::MAX } else { PARTIAL_MOST };
            let _ = timeout(most, demand.unused(&shared.pressure)).await;
        };
        core.replaced.run_until_cancelled(kept).await;
    }

    fn publish(&mut self, rules: Arc<Rules>) {
        *lock(&self.demand.stage) = Stage::Ready(rules.clone());
        if let Some(done) = self.done.take() {
            let _ = done.send(Some(rules));
        }
    }
}

impl Drop for Keeper {
    fn drop(&mut self) {
        let held = std::mem::replace(&mut *lock(&self.demand.stage), Stage::Absent);
        drop(held);
    }
}

/// What an apply checked, from which its rules are built again.
pub(crate) struct Recipe {
    pub(crate) def: Arc<MitmDef>,
    pub(crate) files: AppliedFiles,
    pub(crate) scripts: Arc<Scripts>,
    /// For each of `scripts`, its line in `def`.
    pub(crate) script_lines: Vec<usize>,
}

impl Recipe {
    fn build(&self, regexes: &Arc<Regexes>) -> (Rules, bool) {
        let (files, whole) = self.files.of_rules();
        let rules = recompile_rules(
            &self.def,
            &files,
            regexes,
            &self.scripts,
            &self.script_lines,
        );
        rules.index();
        (rules, whole)
    }
}

#[cfg_attr(
    not(feature = "script"),
    allow(dead_code, reason = "only the interpreter keeps a compiled script")
)]
pub(crate) struct ScriptSource {
    recipe: Arc<Recipe>,
    path: String,
    pub(crate) tasks: Tasks,
    pub(crate) replaced: CancellationToken,
    pub(crate) pressure: Arc<Pressure>,
}

impl ScriptSource {
    #[cfg_attr(
        not(feature = "script"),
        allow(dead_code, reason = "only the interpreter compiles a script")
    )]
    pub(crate) fn read(&self) -> Result<Bytes, LineError> {
        self.recipe.files.script(&self.path)
    }
}

#[cfg(test)]
#[path = "demand_tests.rs"]
mod tests;
