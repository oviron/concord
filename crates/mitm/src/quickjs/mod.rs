mod bytecode;
mod fetch;
mod program;
mod run;
mod store;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use concord_common::sync::lock;
use concord_platform::HomeDir;

use crate::script::{
    CompileError, Grant, ScriptError, ScriptInvocation, ScriptProgram, ScriptResult, ScriptRuntime,
};
use program::Compiled;
pub(crate) use store::MAX_SIZE as MAX_STORE;
use store::Store;

/// Held by the one load compiling user scripts, which runs at most [COMPILE_THREADS] compile
/// runtimes, so loading a config takes at most that many script slots' memory beside the runs in
/// the live `ScriptPool`.
static COMPILING: Mutex<()> = Mutex::new(());

const COMPILE_THREADS: usize = 2;

const QUANTUMULT_APIS: [&str; 3] = ["$task.fetch", "$prefs.", "$notify("];
const SURGE_APIS: [&str; 3] = ["$httpClient", "$persistentStore", "$notification"];

/// Scripts written for both clients tell them apart by whether `$task` exists, and the Surge side is the one that works here.
fn quantumult_only(source: &str) -> bool {
    let uses = |names: &[&str]| names.iter().any(|name| source.contains(name));
    uses(&QUANTUMULT_APIS) && !uses(&SURGE_APIS)
}

pub struct QuickJs {
    store: Arc<Store>,
    spill: Option<Arc<HomeDir>>,
}

impl QuickJs {
    /// `store` is the most `$persistentStore` holds, in bytes.
    pub fn new(home: Arc<HomeDir>, store: usize, spills: bool) -> Arc<QuickJs> {
        Arc::new(QuickJs {
            spill: spills.then(|| home.clone()),
            store: Store::new(home, store),
        })
    }

    pub fn flush(&self) {
        self.store.flush();
    }

    /// May write a file, so the caller has released [COMPILING].
    fn program(&self, compiled: Compiled) -> Arc<dyn ScriptProgram> {
        let compiled = match &self.spill {
            Some(home) => compiled.spilled(home),
            None => compiled,
        };
        Arc::new(Program {
            compiled: Arc::new(compiled),
            store: self.store.clone(),
        })
    }
}

fn compile(source: &[u8], memory_limit: usize) -> Result<Compiled, CompileError> {
    let text = std::str::from_utf8(source).map_err(|err| CompileError(err.to_string()))?;
    let bytecode =
        bytecode::compile_script(text, memory_limit).map_err(|err| CompileError(err.into()))?;
    Ok(Compiled::new(bytecode, quantumult_only(text)))
}

fn compile_threads(memory_limit: usize, left: Option<u64>) -> usize {
    left.map_or(COMPILE_THREADS, |left| {
        let fit = left / (memory_limit as u64).max(1);
        usize::try_from(fit).map_or(COMPILE_THREADS, |fit| fit.clamp(1, COMPILE_THREADS))
    })
}

fn compile_on_threads<S: Sync, R: Send>(
    threads: usize,
    sources: &[S],
    compile: impl Fn(&S) -> R + Sync,
) -> Vec<R> {
    let _one_load = lock(&COMPILING);
    let next = AtomicUsize::new(0);
    let work = || {
        std::iter::from_fn(|| {
            let at = next.fetch_add(1, Ordering::Relaxed);
            sources.get(at).map(|source| (at, compile(source)))
        })
        .collect::<Vec<_>>()
    };
    let mut done = std::thread::scope(|scope| {
        let helpers: Vec<_> = (1..threads.min(sources.len()))
            .filter_map(|_| {
                std::thread::Builder::new()
                    .name("mitm-compile".into())
                    .spawn_scoped(scope, work)
                    .ok()
            })
            .collect();
        let mut done = work();
        for helper in helpers {
            match helper.join() {
                Ok(more) => done.extend(more),
                Err(panic) => std::panic::resume_unwind(panic),
            }
        }
        done
    });
    done.sort_unstable_by_key(|&(at, _)| at);
    done.into_iter().map(|(_, compiled)| compiled).collect()
}

impl ScriptRuntime for QuickJs {
    fn compile(
        &self,
        _name: &str,
        source: &[u8],
        memory_limit: usize,
    ) -> Result<Arc<dyn ScriptProgram>, CompileError> {
        let compiled = {
            let _one_load = lock(&COMPILING);
            compile(source, memory_limit)?
        };
        Ok(self.program(compiled))
    }

    fn compile_all(
        &self,
        sources: &[(&str, &[u8])],
        memory_limit: usize,
        left: Option<u64>,
    ) -> Vec<Result<Arc<dyn ScriptProgram>, CompileError>> {
        let threads = compile_threads(memory_limit, left);
        compile_on_threads(threads, sources, |(_, source)| {
            compile(source, memory_limit)
        })
        .into_iter()
        .map(|compiled| Ok(self.program(compiled?)))
        .collect()
    }
}

struct Program {
    compiled: Arc<Compiled>,
    store: Arc<Store>,
}

#[async_trait]
impl ScriptProgram for Program {
    async fn run(
        &self,
        invocation: ScriptInvocation,
        grant: Grant,
    ) -> Result<ScriptResult, ScriptError> {
        run::execute(self.compiled.clone(), self.store.clone(), invocation, grant).await
    }
}

#[cfg(test)]
pub(crate) mod tests;
