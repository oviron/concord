//! A compiled script, in memory or in a file of its own that is read when it runs.

use std::fs::File;
use std::io::{self, Write as _};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use bytes::Bytes;
use concord_common::sync::lock;
use concord_platform::HomeDir;
use sha2::{Digest, Sha256};

use super::bytecode::compile_script;
use crate::activity::{Activity, ActivityGuard, idle_watch};
use crate::rules::ScriptSource;
use crate::script::ScriptError;

/// How long after a script's last run what was read of its file stays in memory.
const BYTECODE_IDLE: Duration = Duration::from_secs(30);

pub(super) struct Compiled {
    bytecode: Bytecode,
    pub(super) quantumult: bool,
}

enum Bytecode {
    Memory(Bytes),
    File(Stored),
}

struct Stored {
    /// Nothing else names it, and it goes with its handle.
    file: File,
    len: usize,
    digest: [u8; 32],
    /// What a run read and checked, alive while the runs after it may use it.
    held: Mutex<Weak<Bytes>>,
    runs: Arc<Activity>,
}

impl Compiled {
    pub(super) fn new(bytecode: Vec<u8>, quantumult: bool) -> Compiled {
        Compiled {
            bytecode: Bytecode::Memory(bytecode.into()),
            quantumult,
        }
    }

    /// Moves the bytecode into a file under `home`, or leaves it in memory if none takes it.
    pub(super) fn spilled(mut self, home: &HomeDir) -> Compiled {
        if let Bytecode::Memory(bytes) = &self.bytecode {
            match spill(home, bytes) {
                Ok(stored) => self.bytecode = stored,
                Err(err) => tracing::warn!("[MITM] a compiled script stays in memory: {err}"),
            }
        }
        self
    }

    /// For one run, which lasts as long as the guard.
    pub(super) fn bytecode(
        &self,
        source: Option<&ScriptSource>,
        memory_limit: usize,
    ) -> Result<(Bytes, Option<ActivityGuard>), ScriptError> {
        let stored = match &self.bytecode {
            Bytecode::Memory(bytes) => return Ok((bytes.clone(), None)),
            Bytecode::File(stored) => stored,
        };
        let running = stored.runs.begin();
        let held = lock(&stored.held).upgrade();
        if let Some(bytes) = held {
            return Ok((Bytes::clone(&bytes), Some(running)));
        }
        let bytes = stored.load(source, memory_limit)?;
        if let Some(source) = source {
            stored.hold(Arc::new(bytes.clone()), source);
        }
        Ok((bytes, Some(running)))
    }
}

impl Stored {
    fn hold(&self, bytes: Arc<Bytes>, source: &ScriptSource) {
        let mut held = lock(&self.held);
        if held.strong_count() > 0 {
            return;
        }
        *held = Arc::downgrade(&bytes);
        let (runs, pressure) = (self.runs.clone(), source.pressure.clone());
        let replaced = source.replaced.clone();
        source.tasks.spawn(async move {
            tokio::select! {
                () = idle_watch(runs, BYTECODE_IDLE) => {}
                () = pressure.released() => {}
                () = replaced.cancelled() => {}
            }
            drop(bytes);
        });
    }

    fn load(
        &self,
        source: Option<&ScriptSource>,
        memory_limit: usize,
    ) -> Result<Bytes, ScriptError> {
        let lost = match read(&self.file, self.len) {
            Ok(bytes) if Sha256::digest(&bytes)[..] == self.digest[..] => return Ok(bytes.into()),
            Ok(_) => "its content changed".to_string(),
            Err(err) => err.to_string(),
        };
        tracing::warn!("[MITM] a script is compiled again, its compiled form is lost: {lost}");
        let source = source.ok_or(ScriptError(lost))?;
        let source = source.read().map_err(|err| ScriptError(err.to_string()))?;
        let source = std::str::from_utf8(&source).map_err(|err| ScriptError(err.to_string()))?;
        let again = compile_script(source, memory_limit).map_err(|err| ScriptError(err.into()))?;
        Ok(again.into())
    }
}

fn spill(home: &HomeDir, bytes: &[u8]) -> io::Result<Bytecode> {
    let mut file = home.create_temp_file(home.root())?;
    file.write_all(bytes)?;
    Ok(Bytecode::File(Stored {
        file,
        len: bytes.len(),
        digest: Sha256::digest(bytes).into(),
        held: Mutex::default(),
        runs: Arc::default(),
    }))
}

/// Reads at offsets of its own, as several runs may read one file at once.
fn read(file: &File, len: usize) -> io::Result<Vec<u8>> {
    let mut bytes = vec![0; len];
    #[cfg(unix)]
    std::os::unix::fs::FileExt::read_exact_at(file, &mut bytes, 0)?;
    #[cfg(windows)]
    {
        let mut at = 0;
        while at < len {
            match std::os::windows::fs::FileExt::seek_read(file, &mut bytes[at..], at as u64)? {
                0 => return Err(io::ErrorKind::UnexpectedEof.into()),
                read => at += read,
            }
        }
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use std::io::{Seek as _, SeekFrom};

    use serde_json::json;

    use super::*;
    use crate::testing::{echo, rig_reclaiming, start_server};

    #[tokio::test]
    async fn a_damaged_bytecode_file_is_compiled_again_from_the_applied_source() {
        const SOURCE: &str = "console.log('ran'); $done();";
        let server = start_server(false, &["http/1.1"], echo()).await;
        let rig = rig_reclaiming(&server, None);
        std::fs::create_dir_all(rig.resources()).unwrap();
        let script_file = rig.resources().join("s.js");
        std::fs::write(&script_file, SOURCE).unwrap();
        let lines = ["s = type=generic,script-path=s.js"];
        let errors = rig.config(json!({"enable": true, "script": lines})).await;
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(rig.mitm.run_script("s").await.unwrap().logs, ["ran"]);

        let core = rig.mitm.engine().unwrap().core.clone();
        let source = || {
            core.config
                .rules
                .source_of(&core.config.scripts.all()[0], &core)
        };
        let compiled = compile_script(SOURCE, 0).unwrap();
        let home = tempfile::tempdir().unwrap();
        let home = HomeDir::new(home.path());
        let stored = Compiled::new(compiled.clone(), false).spilled(&home);
        let Bytecode::File(file) = &stored.bytecode else {
            panic!("the bytecode is not in a file");
        };
        assert_eq!(stored.bytecode(None, 0).unwrap().0, compiled);

        let mut writer: &File = &file.file;
        writer.seek(SeekFrom::Start(0)).unwrap();
        writer.write_all(&vec![0xff; compiled.len()]).unwrap();
        assert_eq!(file.load(source().as_ref(), 0).unwrap(), compiled);
        assert!(stored.bytecode(None, 0).is_err());

        std::fs::write(&script_file, "console.log('not applied')").unwrap();
        assert!(stored.bytecode(source().as_ref(), 0).is_err());
    }

    #[tokio::test]
    async fn bytecode_read_for_a_run_serves_the_next_ones_until_it_has_to_go() {
        const SOURCE: &str = "$done();";
        let server = start_server(false, &["http/1.1"], echo()).await;
        let rig = rig_reclaiming(&server, None);
        std::fs::create_dir_all(rig.resources()).unwrap();
        std::fs::write(rig.resources().join("s.js"), SOURCE).unwrap();
        let lines = ["s = type=generic,script-path=s.js"];
        let errors = rig.config(json!({"enable": true, "script": lines})).await;
        assert!(errors.is_empty(), "{errors:?}");
        let engine = rig.mitm.engine().unwrap();
        let core = engine.core.clone();
        let script = &core.config.scripts.all()[0];
        let source = core.config.rules.source_of(script, &core);
        let home = tempfile::tempdir().unwrap();
        let compiled = compile_script(SOURCE, 0).unwrap();
        let stored = Compiled::new(compiled, false).spilled(&HomeDir::new(home.path()));
        let Bytecode::File(file) = &stored.bytecode else {
            panic!("the bytecode is not in a file");
        };
        let held = || lock(&file.held).strong_count() > 0;
        let run = || stored.bytecode(source.as_ref(), 0).unwrap();
        tokio::time::pause();

        let (first, running) = run();
        let (next, _) = run();
        assert_eq!(first.as_ptr(), next.as_ptr(), "read again");
        tokio::time::sleep(BYTECODE_IDLE * 2).await;
        assert!(held(), "a run is under way");
        drop(running);
        tokio::time::sleep(BYTECODE_IDLE - Duration::from_secs(1)).await;
        assert!(held(), "30 s have not passed");
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(!held(), "nothing has run for 30 s");

        drop(run());
        tokio::time::sleep(Duration::from_secs(1)).await;
        rig.mitm.release_caches();
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!held(), "memory is short");

        drop(run());
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(held());
        engine.wind_down();
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!held(), "another profile took over");
    }

    #[test]
    fn bytecode_that_no_file_takes_stays_in_memory() {
        let dir = tempfile::tempdir().unwrap();
        let taken = dir.path().join("taken");
        std::fs::write(&taken, "a file where the home directory should be").unwrap();
        let kept = Compiled::new(vec![1, 2, 3], false).spilled(&HomeDir::new(&taken));
        assert!(matches!(kept.bytecode, Bytecode::Memory(_)));
        assert_eq!(*kept.bytecode(None, 0).unwrap().0, [1, 2, 3]);
    }
}
