//! Rule sets kept compiled under the home directory, so that the next load of the same source
//! skips the parse.

use std::collections::HashSet;
use std::fs::File;
use std::io::{self, Write as _};
use std::sync::LazyLock;

use concord_common::budget::DEFAULT_RESOURCE_LIMIT;
use concord_config::provider::{RuleBehavior, RuleFormat, RuleProviderDef};
use concord_platform::mmap::MappedFile;
use concord_platform::{HomeDir, HomeEntry};
use concord_rules::{FileForm, ParsedRuleSet, RuleSet};
use regex::Regex;
use sha2::{Digest as _, Sha256};

pub(super) const DIR: &str = "rule-set-cache";
/// Raised when the stored form, or how a source is read, changes between two builds of one
/// version.
const REVISION: u32 = 2;

/// How compiled sets are kept, and so what a load holds in memory.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Form {
    /// Domain sets read from text or YAML as `.mrs`, unpacked into memory by each load.
    Packed,
    /// Domain and IP sets as they are searched, mapped by each load.
    Mapped,
}

/// The file `source` compiles to under this declaration; `None` when nothing is kept for it.
/// A mapped one stands in for unpacking an `.mrs` source, so it is tied to that limit too.
pub(super) fn file_name(
    form: Form,
    def: &RuleProviderDef,
    source: &[u8; 32],
    mrs_inflate_limit: u64,
) -> Option<String> {
    let behavior = match def.behavior {
        None => "auto",
        Some(RuleBehavior::Domain) => "domain",
        Some(RuleBehavior::IpCidr) if form == Form::Mapped => "ipcidr",
        Some(RuleBehavior::IpCidr | RuleBehavior::Classical) => return None,
    };
    let format = match def.format {
        Some(RuleFormat::Mrs) if form == Form::Packed => return None,
        format => format.map_or("auto", RuleFormat::name),
    };
    let source = hex::encode(source);
    let version = crate::VERSION;
    let name = match form {
        Form::Packed => format!("{source}-{behavior}-{format}-{version}-{REVISION}.mrs"),
        Form::Mapped => {
            format!("{source}-{behavior}-{format}-{mrs_inflate_limit}-{version}-{REVISION}.set")
        }
    };
    cache_key(form, &name)?;
    Some(name)
}

/// The packed files of another version are left to it. Mapped files are not compressed, so those
/// of every version are known.
fn cache_key(form: Form, name: &str) -> Option<&str> {
    static PACKED: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(&format!(
            r"^[0-9a-f]{{64}}-(auto|domain)-(auto|text|yaml|domain-set)-{}-([1-9][0-9]*)\.mrs$",
            regex::escape(crate::VERSION)
        ))
        .unwrap()
    });
    static MAPPED: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"^[0-9a-f]{64}-(auto|domain|ipcidr)-(auto|text|yaml|domain-set|mrs)-[0-9]+-.+-[0-9]+\.set$",
        )
        .unwrap()
    });
    let key = HomeDir::staged_for(name).unwrap_or(name);
    let known = match form {
        Form::Packed => PACKED.captures(key)?[3].parse::<u32>().is_ok(),
        Form::Mapped => MAPPED.is_match(key),
    };
    known.then_some(key)
}

/// A file that does not read back is removed, so that it is written again.
pub(super) fn load(
    form: Form,
    home: &HomeDir,
    name: &str,
    format: Option<RuleFormat>,
    source: &[u8],
    mrs_inflate_limit: u64,
) -> Option<ParsedRuleSet> {
    let path = home.join(DIR).join(name);
    let parsed = match form {
        Form::Packed => {
            let compiled = home.read_bounded(&path, DEFAULT_RESOURCE_LIMIT).ok()?;
            RuleSet::from_compiled(&compiled, format, source, mrs_inflate_limit)
        }
        Form::Mapped => map(home, name),
    };
    if parsed.is_none() {
        let _ = home.remove_file(path);
    }
    parsed
}

fn map(home: &HomeDir, name: &str) -> Option<ParsedRuleSet> {
    let file = home.open_read(home.join(DIR).join(name)).ok()?;
    RuleSet::from_file(Box::new(Sealed::open(MappedFile::map(&file)?, name)?))
}

/// What a load is to publish once it has parsed `parsed`: where sets are mapped, the same set out
/// of the file it is written to here, or `parsed` itself when there is no such file to be had.
pub(super) fn settle(
    form: Form,
    home: &HomeDir,
    name: &str,
    parsed: ParsedRuleSet,
) -> ParsedRuleSet {
    if form == Form::Packed {
        return parsed;
    }
    let Some(contents) = parsed.set.file_form() else {
        return parsed;
    };
    let dir = home.join(DIR);
    let written = home.create_dir_all(&dir).and_then(|()| {
        Ok(home.replace_atomic_with(dir.join(name), |file| Sealed::write(file, name, &contents))?)
    });
    if let Err(err) = written {
        tracing::warn!("[Provider] cannot write a compiled rule set, it stays in memory: {err}");
        return parsed;
    }
    let Some(mapped) = map(home, name) else {
        tracing::warn!("[Provider] cannot map a compiled rule set, it stays in memory");
        return parsed;
    };
    ParsedRuleSet {
        set: mapped.set,
        ..parsed
    }
}

/// A failure only costs the next load a parse.
pub(super) fn store(form: Form, home: &HomeDir, name: &str, set: &RuleSet, mrs_inflate_limit: u64) {
    let dir = home.join(DIR);
    if form == Form::Mapped
        || set.format() == Some(RuleFormat::Mrs)
        || home.open_read(dir.join(name)).is_ok()
    {
        return;
    }
    let Some(compiled) = set.to_compiled(mrs_inflate_limit) else {
        return;
    };
    let written = home
        .create_dir_all(&dir)
        .and_then(|()| Ok(home.replace_atomic(dir.join(name), &compiled)?));
    if let Err(err) = written {
        tracing::warn!("[Provider] cannot cache a compiled rule set: {err}");
    }
}

pub(super) fn prune(form: Form, home: &HomeDir, keep: &HashSet<String>) {
    let dir = home.join(DIR);
    let Ok(HomeEntry::Dir(listing)) = home.open_read_entry(&dir) else {
        return;
    };
    let entries = match listing.read_entries() {
        Ok(entries) => entries,
        Err(err) => {
            tracing::warn!("[Provider] cannot list cached rule sets: {err}");
            return;
        }
    };
    for (name, is_dir) in entries {
        if !is_dir
            && !keep.contains(&name)
            && cache_key(form, &name).is_some_and(|key| !keep.contains(key))
        {
            remove(home, &name);
        }
    }
}

/// A mapped file whose last bytes are the SHA-256 of its name and of everything before them, so
/// that a torn or altered file is told apart, and one that belongs under another name.
struct Sealed(MappedFile);

impl Sealed {
    /// Reads all of it, which also brings it into the page cache ahead of the first query.
    fn open(file: MappedFile, name: &str) -> Option<Sealed> {
        let (body, seal) = file.split_last_chunk::<32>()?;
        let digest: [u8; 32] = Sha256::new_with_prefix(name)
            .chain_update(body)
            .finalize()
            .into();
        (digest == *seal).then_some(Sealed(file))
    }

    fn write(file: &mut File, name: &str, contents: &FileForm<'_>) -> io::Result<()> {
        let mut digest = Sha256::new_with_prefix(name);
        for part in contents.parts() {
            digest.update(part);
            file.write_all(part)?;
        }
        file.write_all(&digest.finalize())
    }
}

impl AsRef<[u8]> for Sealed {
    fn as_ref(&self) -> &[u8] {
        (self.0.split_last_chunk::<32>()).map_or(&[], |(body, _)| body)
    }
}

/// A set that was never written, such as one holding IP ranges, has no file to remove.
pub(super) fn remove(home: &HomeDir, name: &str) {
    let path = home.join(DIR).join(name);
    if home.open_read(&path).is_ok()
        && let Err(err) = home.remove_file(path)
    {
        tracing::warn!("[Provider] cannot remove a cached rule set: {err}");
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::Arc;
    use std::time::Duration;

    use async_trait::async_trait;
    use concord_common::{EventSink, NullSink};
    use concord_config::provider::{HttpSource, RuleSource};
    use concord_download::{FetchError, FetchErrorKind, FetchHead, FetchRequest, Fetcher};
    use concord_rules::RuleSetStore;
    use concord_rules::geo::GeoStore;
    use tokio_util::sync::CancellationToken;
    use tokio_util::task::TaskTracker;

    use super::*;
    use crate::resources::GeoUpdater;
    use crate::resources::RuleProviders;
    use crate::route::RouteCounters;

    fn file_name(def: &RuleProviderDef, source: &[u8; 32]) -> Option<String> {
        super::file_name(Form::Packed, def, source, 0)
    }

    struct NoFetch;

    #[async_trait]
    impl Fetcher for NoFetch {
        async fn get_into(
            &self,
            _: FetchRequest,
            _: &mut (dyn tokio::io::AsyncWrite + Send + Unpin),
        ) -> Result<FetchHead, FetchError> {
            Err(FetchError::new(FetchErrorKind::Connection, "unused"))
        }
    }

    fn def(behavior: Option<RuleBehavior>, format: Option<RuleFormat>) -> RuleProviderDef {
        RuleProviderDef {
            name: "p".into(),
            behavior,
            format,
            interval: 0,
            source: RuleSource::File {
                path: "p.list".into(),
            },
            fallback: Vec::new(),
            from_module: false,
            raw: Default::default(),
        }
    }

    fn providers(home: &Path) -> (Arc<RuleProviders>, Arc<GeoStore>) {
        providers_of(home, vec![def(None, None)])
    }

    fn providers_of(
        home: &Path,
        defs: Vec<RuleProviderDef>,
    ) -> (Arc<RuleProviders>, Arc<GeoStore>) {
        providers_in(home, defs, false)
    }

    fn providers_in(
        home: &Path,
        defs: Vec<RuleProviderDef>,
        reclaims_memory: bool,
    ) -> (Arc<RuleProviders>, Arc<GeoStore>) {
        let sink: Arc<dyn EventSink> = Arc::new(NullSink);
        let route = Arc::new(RouteCounters::new(sink.clone(), Default::default()));
        let geo_store = Arc::new(GeoStore::new(home));
        let geo = GeoUpdater::new(
            geo_store.clone(),
            sink.clone(),
            route.clone(),
            TaskTracker::new(),
        );
        let providers = RuleProviders::new(
            defs,
            &Arc::new(RuleSetStore::default()),
            &geo,
            Arc::new(HomeDir::new(home)),
            Arc::new(NoFetch),
            sink,
            route,
        )
        .unwrap()
        .with_reclaimed_memory(reclaims_memory);
        (Arc::new(providers), geo_store)
    }

    #[test]
    fn providers_keep_the_original_definitions_in_order() {
        let dir = tempfile::tempdir().unwrap();
        let mut inline = def(Some(RuleBehavior::Domain), None);
        inline.source = RuleSource::Inline {
            payload: vec!["a.test".into()],
        };
        inline
            .raw
            .insert("payload".into(), serde_json::json!(["a.test"]));
        let mut file = def(None, Some(RuleFormat::Text));
        file.name = "file".into();
        file.fallback.push("b.test".into());
        let defs = vec![inline, file];
        let expected = defs.clone();
        let payload = defs[0].raw["payload"].as_array().unwrap().as_ptr();
        let fallback = defs[1].fallback.as_ptr();
        let (providers, _) = providers_of(dir.path(), defs);
        let got: Vec<_> = providers.list.iter().map(|p| &p.def).collect();
        assert_eq!(got, expected.iter().collect::<Vec<_>>());
        assert_eq!(got[0].raw["payload"].as_array().unwrap().as_ptr(), payload);
        assert_eq!(got[1].fallback.as_ptr(), fallback);
    }

    #[test]
    fn reloading_matches_the_first_old_definition_by_name() {
        let dir = tempfile::tempdir().unwrap();
        let named = |name: &str| RuleProviderDef {
            name: name.into(),
            ..def(None, None)
        };
        let mut old = [
            "first",
            "second",
            "source",
            "format",
            "behavior",
            "duplicate",
        ]
        .map(named)
        .to_vec();
        let mut next = old.clone();
        old.push(named("duplicate"));
        old[5].source = RuleSource::File {
            path: "other.list".into(),
        };
        next[2].source = RuleSource::File {
            path: "new.list".into(),
        };
        next[3].format = Some(RuleFormat::Text);
        next[4].behavior = Some(RuleBehavior::Domain);
        next.push(named("new"));
        next.reverse();
        let (old, _) = providers_of(dir.path(), old);
        let (next, _) = providers_of(dir.path(), next);
        next.carry_from(&old);
        for provider in &next.list {
            let name = &provider.def.name;
            let carried = old
                .get(name)
                .is_some_and(|prior| Arc::ptr_eq(&prior.handle.load(), &provider.handle.load()));
            assert_eq!(
                carried,
                matches!(name.as_str(), "first" | "second"),
                "{name}"
            );
        }
    }

    async fn loaded(home: &Path) -> (Arc<RuleProviders>, Arc<GeoStore>) {
        let (providers, geo) = providers(home);
        providers
            .initial(providers.get("p").unwrap())
            .await
            .unwrap();
        (providers, geo)
    }

    async fn loaded_in(
        home: &Path,
        def: RuleProviderDef,
        reclaims_memory: bool,
    ) -> (Arc<RuleProviders>, Arc<GeoStore>) {
        let (providers, geo) = providers_in(home, vec![def], reclaims_memory);
        load_all(&providers).await;
        (providers, geo)
    }

    fn matches(providers: &RuleProviders, geo: &GeoStore, host: &str) -> bool {
        providers.get("p").unwrap().handle.match_domain(host, geo)
    }

    fn compiled(home: &Path) -> Vec<String> {
        let Ok(entries) = std::fs::read_dir(home.join(DIR)) else {
            return Vec::new();
        };
        let mut names: Vec<String> = entries
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| !name.starts_with('.'))
            .collect();
        names.sort();
        names
    }

    async fn until(what: &str, check: impl Fn() -> bool) {
        tokio::time::timeout(Duration::from_secs(10), async {
            while !check() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .expect(what);
    }

    #[tokio::test]
    async fn a_domain_list_is_parsed_once_and_then_read_compiled() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        std::fs::write(home.join("p.list"), "a.test\n").unwrap();
        let (first, geo) = loaded(home).await;
        assert!(matches(&first, &geo, "a.test"));
        until("a compiled file", || compiled(home).len() == 1).await;
        let name = compiled(home).remove(0);
        assert!(name.ends_with(".mrs"));
        let file = home.join(DIR).join(&name);

        // Another set in its place shows only to a load that reads the compiled file.
        let mut names = concord_rules::domain_set::DomainSetBuilder::new();
        names.insert("b.test").unwrap();
        let names = concord_rules::mrs::MrsPayload::Domain(names.build().unwrap());
        let other = concord_rules::mrs::encode(1, &names);
        std::fs::write(&file, other).unwrap();
        let (second, geo) = loaded(home).await;
        assert!(matches(&second, &geo, "b.test") && !matches(&second, &geo, "a.test"));

        std::fs::write(&file, b"torn").unwrap();
        let (third, geo) = loaded(home).await;
        assert!(matches(&third, &geo, "a.test"));
        until("the torn file rebuilt", || {
            std::fs::read(&file).is_ok_and(|bytes| bytes != b"torn")
        })
        .await;

        std::fs::write(home.join("p.list"), "10.0.0.0/8\n").unwrap();
        let provider = third.get("p").unwrap();
        third.pull(provider).await.unwrap();
        assert!(
            provider
                .handle
                .match_ip(std::net::Ipv4Addr::new(10, 1, 1, 1).into(), &geo)
        );

        std::fs::write(home.join("p.list"), "a.test\n").unwrap();
        let unused = file_name(&def(None, None), &[0; 32]).unwrap();
        std::fs::write(home.join(DIR).join(unused), b"x").unwrap();
        let (fourth, _) = providers(home);
        let stop = CancellationToken::new();
        let answered = CancellationToken::new();
        answered.cancel();
        let tasks = TaskTracker::new();
        fourth.start(stop.clone(), answered, &tasks);
        until("the unused file removed", || {
            compiled(home) == [name.clone()]
        })
        .await;
        stop.cancel();
        tasks.close();
        tasks.wait().await;
    }

    async fn load_all(providers: &RuleProviders) {
        for provider in &providers.list {
            providers.initial(provider).await.unwrap();
        }
    }

    #[tokio::test]
    async fn an_apply_parses_a_rule_file_again_only_when_it_changed() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        std::fs::write(home.join("p.list"), "a.test\n").unwrap();
        let (first, _) = loaded(home).await;
        let (second, geo) = providers(home);
        second.carry_from(&first);
        load_all(&second).await;
        let set = |of: &RuleProviders| of.get("p").unwrap().handle.load();
        assert!(Arc::ptr_eq(&set(&first), &set(&second)));
        assert!(matches(&second, &geo, "a.test"));

        std::fs::write(home.join("p.list"), "b.test\n").unwrap();
        let (third, geo) = providers(home);
        third.carry_from(&second);
        load_all(&third).await;
        assert!(matches(&third, &geo, "b.test") && !matches(&third, &geo, "a.test"));
    }

    #[tokio::test]
    async fn a_rule_file_that_names_another_set_follows_the_one_of_the_config_applied() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        std::fs::write(home.join("p.list"), "AND,((RULE-SET,q),(NETWORK,TCP))\n").unwrap();
        std::fs::write(home.join("old.list"), "a.test\n").unwrap();
        std::fs::write(home.join("new.list"), "b.test\n").unwrap();
        let config = |path: &str| {
            let mut named = def(Some(RuleBehavior::Domain), None);
            named.name = "q".into();
            named.source = RuleSource::File { path: path.into() };
            let naming = def(Some(RuleBehavior::Classical), Some(RuleFormat::Text));
            providers_of(home, vec![naming, named])
        };
        let (old, geo) = config("old.list");
        load_all(&old).await;
        assert!(matches(&old, &geo, "a.test"));

        let (new, geo) = config("new.list");
        new.carry_from(&old);
        load_all(&new).await;
        assert!(matches(&new, &geo, "b.test") && !matches(&new, &geo, "a.test"));
    }

    #[tokio::test]
    async fn an_update_removes_the_compiled_file_it_replaces() {
        for mapped in [false, cfg!(unix)] {
            let dir = tempfile::tempdir().unwrap();
            let home = dir.path();
            std::fs::write(home.join("p.list"), "a.test\n").unwrap();
            let (providers, _) = loaded_in(home, def(None, None), mapped).await;
            until("a compiled file", || compiled(home).len() == 1).await;
            for next in ["b.test\n", "c.test\n"] {
                let before = compiled(home);
                std::fs::write(home.join("p.list"), next).unwrap();
                providers.pull(providers.get("p").unwrap()).await.unwrap();
                until("only the new compiled file", || {
                    let now = compiled(home);
                    now.len() == 1 && now != before
                })
                .await;
            }
            let before = compiled(home);
            std::fs::write(home.join("p.list"), "10.0.0.0/8\n").unwrap();
            providers.pull(providers.get("p").unwrap()).await.unwrap();
            until(
                "a compiled file for IP ranges only where they are mapped",
                || {
                    let now = compiled(home);
                    now.len() == usize::from(mapped) && now != before
                },
            )
            .await;
        }
    }

    #[tokio::test]
    async fn a_download_that_keeps_failing_does_not_hold_back_the_cleanup() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        std::fs::write(home.join("p.list"), "a.test\n").unwrap();
        std::fs::create_dir(home.join(DIR)).unwrap();
        let unused = file_name(&def(None, None), &[1; 32]).unwrap();
        for left in [format!(".{unused}.1.20.tmp"), unused] {
            std::fs::write(home.join(DIR).join(left), b"x").unwrap();
        }
        let mut broken = def(None, None);
        broken.name = "q".into();
        broken.interval = 3600;
        broken.source = RuleSource::Http(HttpSource {
            url: "http://q.invalid/list".into(),
            path: "q.list".into(),
            proxy: String::new(),
            header: Default::default(),
            size_limit: 0,
        });
        let (providers, _) = providers_of(home, vec![def(None, None), broken]);
        let stop = CancellationToken::new();
        let answered = CancellationToken::new();
        answered.cancel();
        let tasks = TaskTracker::new();
        providers.start(stop.clone(), answered, &tasks);
        until("the leftovers removed", || {
            std::fs::read_dir(home.join(DIR)).is_ok_and(|entries| {
                let names: Vec<_> = entries.map(|entry| entry.unwrap().file_name()).collect();
                names.len() == 1 && names[0].to_string_lossy().len() > 64
            })
        })
        .await;
        stop.cancel();
        tasks.close();
        tasks.wait().await;
    }

    #[tokio::test]
    async fn a_cache_that_cannot_be_written_does_not_fail_the_load() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("p.list"), "a.test\n").unwrap();
        std::fs::write(dir.path().join(DIR), b"in the way").unwrap();
        for mapped in [false, true] {
            let (providers, geo) = loaded_in(dir.path(), def(None, None), mapped).await;
            assert!(matches(&providers, &geo, "a.test"));
        }
    }

    #[test]
    fn cleanup_spares_a_file_still_being_staged() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join(DIR);
        std::fs::create_dir(&cache).unwrap();
        let a = file_name(&def(None, None), &[10; 32]).unwrap();
        let b = file_name(&def(None, Some(RuleFormat::DomainSet)), &[11; 32]).unwrap();
        let staged = format!(".{a}.1.2a.tmp");
        let mut kept = vec![
            a.clone(),
            staged,
            "note".into(),
            "local.mrs".into(),
            "foreign.tmp".into(),
            format!(".{b}.x.ab.tmp"),
            b.replace("domain-set", "unknown"),
            b.replace("auto", "other"),
            b[1..].to_owned(),
            b.replace(crate::VERSION, "invalid"),
            b.replace(&format!("-{REVISION}.mrs"), "-bad.mrs"),
        ];
        let unused = [
            format!(".{b}.1.20.tmp"),
            b.replace(&format!("-{REVISION}.mrs"), "-42.mrs"),
            b,
        ];
        for name in kept.iter().chain(&unused) {
            std::fs::write(cache.join(name), b"x").unwrap();
        }
        prune(Form::Packed, &HomeDir::new(dir.path()), &HashSet::from([a]));
        let mut left: Vec<_> = std::fs::read_dir(&cache)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        left.sort();
        kept.sort();
        assert_eq!(left, kept);
    }

    #[test]
    fn cleanup_of_mapped_files_takes_those_of_other_versions() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join(DIR);
        std::fs::create_dir(&cache).unwrap();
        let name = |source: &[u8; 32]| {
            super::file_name(Form::Mapped, &def(None, None), source, 64).unwrap()
        };
        let used = name(&[10; 32]);
        let packed = file_name(&def(None, None), &[10; 32]).unwrap();
        let kept = HashSet::from([used.clone(), packed, "note.set".into()]);
        let unused = [
            name(&[11; 32]),
            format!(".{}.1.20.tmp", name(&[11; 32])),
            name(&[10; 32]).replace(crate::VERSION, "0.0.1"),
        ];
        for name in kept.iter().chain(&unused) {
            std::fs::write(cache.join(name), b"x").unwrap();
        }
        let home = HomeDir::new(dir.path());
        prune(Form::Mapped, &home, &HashSet::from([used]));
        let left: HashSet<String> = std::fs::read_dir(&cache)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(left, kept);
    }

    #[cfg(unix)]
    fn plant(at: &Path, name: &str, behavior: RuleBehavior, text: &str) {
        let env = concord_rules::CompileEnv::new(
            Arc::new(GeoStore::new(".")),
            Arc::new(RuleSetStore::default()),
        );
        let format = Some(RuleFormat::Text);
        let set = RuleSet::parse_provider(Some(behavior), format, text.as_bytes(), &env, 0)
            .unwrap()
            .set;
        std::fs::remove_file(at).unwrap();
        let mut file = File::create(at).unwrap();
        Sealed::write(&mut file, name, &set.file_form().unwrap()).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn every_source_of_a_domain_or_ip_set_is_mapped_and_then_not_parsed_again() {
        use RuleBehavior::{Domain, IpCidr};
        use concord_rules::mrs::{self, MrsPayload};

        let mut names = concord_rules::domain_set::DomainSetBuilder::new();
        names.insert("a.test").unwrap();
        let names = mrs::encode(1, &MrsPayload::Domain(names.build().unwrap()));
        let mut ranges = concord_common::cidr::IpCidrSet::new();
        ranges.add_prefix([10, 0, 0, 0].into(), 8);
        let ranges = mrs::encode(1, &MrsPayload::IpCidr(ranges));
        let cases = [
            (Domain, RuleFormat::Text, b"a.test\n".to_vec()),
            (Domain, RuleFormat::Yaml, b"payload:\n  - a.test\n".to_vec()),
            (Domain, RuleFormat::Mrs, names),
            (IpCidr, RuleFormat::Text, b"10.0.0.0/8\n".to_vec()),
            (
                IpCidr,
                RuleFormat::Yaml,
                b"payload:\n  - 10.0.0.0/8\n".to_vec(),
            ),
            (IpCidr, RuleFormat::Mrs, ranges),
        ];
        for (behavior, format, source) in cases {
            let dir = tempfile::tempdir().unwrap();
            let home = dir.path();
            std::fs::write(home.join("p.list"), source).unwrap();
            let held = async || {
                let declared = def(Some(behavior), Some(format));
                let (providers, geo) = loaded_in(home, declared, true).await;
                let set = &providers.get("p").unwrap().handle;
                ["a.test", "b.test"]
                    .map(|host| set.match_domain(host, &geo))
                    .into_iter()
                    .chain([10, 11].map(|net| set.match_ip([net, 1, 1, 1].into(), &geo)))
                    .collect::<Vec<bool>>()
            };
            let domain = behavior == Domain;
            assert_eq!(
                held().await,
                [domain, false, !domain, false],
                "{behavior:?} {format:?}"
            );
            let files = compiled(home);
            assert!(files.len() == 1 && files[0].ends_with(".set"), "{files:?}");

            // Another set in its place shows only to a load that maps the file.
            let other = if domain { "b.test\n" } else { "11.0.0.0/8\n" };
            plant(&home.join(DIR).join(&files[0]), &files[0], behavior, other);
            assert_eq!(
                held().await,
                [false, domain, false, !domain],
                "{behavior:?} {format:?}"
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_torn_or_altered_mapped_file_is_written_again() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        std::fs::write(home.join("p.list"), "a.test\n").unwrap();
        loaded_in(home, def(None, None), true).await;
        let name = compiled(home).remove(0);
        let file = home.join(DIR).join(&name);
        let good = std::fs::read(&file).unwrap();
        let spoil: [(&str, &dyn Fn()); 3] = [
            ("torn", &|| {
                std::fs::write(&file, &good[..good.len() / 2]).unwrap()
            }),
            ("altered", &|| {
                let mut bytes = good.clone();
                bytes[good.len() / 2] ^= 1;
                std::fs::write(&file, bytes).unwrap();
            }),
            ("of another source", &|| {
                plant(&file, "another", RuleBehavior::Domain, "b.test\n");
            }),
        ];
        for (what, spoil) in spoil {
            spoil();
            assert_ne!(std::fs::read(&file).unwrap(), good, "{what}");
            let (providers, geo) = loaded_in(home, def(None, None), true).await;
            assert!(matches(&providers, &geo, "a.test"), "{what}");
            assert!(!matches(&providers, &geo, "b.test"), "{what}");
            assert_eq!(std::fs::read(&file).unwrap(), good, "{what}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_mapped_file_does_not_let_a_source_past_a_smaller_size_limit() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let mut names = concord_rules::domain_set::DomainSetBuilder::new();
        for i in 0..4000 {
            names.insert(&format!("{i}.a.test")).unwrap();
        }
        let names = concord_rules::mrs::MrsPayload::Domain(names.build().unwrap());
        let source = concord_rules::mrs::encode(4000, &names);
        std::fs::write(home.join("p.list"), &source).unwrap();
        let limited = |size_limit| {
            let mut limited = def(Some(RuleBehavior::Domain), Some(RuleFormat::Mrs));
            limited.source = RuleSource::Http(HttpSource {
                url: "http://p.invalid/list".into(),
                path: "p.list".into(),
                proxy: String::new(),
                header: Default::default(),
                size_limit,
            });
            providers_in(home, vec![limited], true)
        };
        let (whole, geo) = limited(0);
        load_all(&whole).await;
        assert!(matches(&whole, &geo, "7.a.test"));
        let (small, geo) = limited(source.len() as i64 + 1);
        assert!(small.initial(small.get("p").unwrap()).await.is_err());
        assert!(!matches(&small, &geo, "7.a.test"));
    }

    #[tokio::test]
    async fn a_list_of_domains_and_ip_ranges_stays_in_memory() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        std::fs::write(home.join("p.list"), "a.test\n10.0.0.0/8\n").unwrap();
        let (providers, geo) = loaded_in(home, def(None, None), true).await;
        let set = &providers.get("p").unwrap().handle;
        assert!(matches(&providers, &geo, "a.test"));
        assert!(set.match_ip([10, 1, 1, 1].into(), &geo));
        assert!(set.load().ip_ranges().is_none());
        assert!(compiled(home).is_empty());
    }

    fn local_mrs(name: &str) -> RuleProviderDef {
        let mut source = def(Some(RuleBehavior::Domain), Some(RuleFormat::Mrs));
        source.name = "local".into();
        source.source = RuleSource::File {
            path: format!("{DIR}/./{name}"),
        };
        source
    }

    #[tokio::test]
    async fn cleanup_preserves_local_sources_even_when_named_by_a_compiled_key() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        std::fs::write(home.join("p.list"), "a.test\n").unwrap();
        let (_first, _) = loaded(home).await;
        until("a compiled file", || compiled(home).len() == 1).await;
        let key = compiled(home).remove(0);
        let cache = home.join(DIR);
        std::fs::copy(cache.join(&key), cache.join("local.mrs")).unwrap();
        let mut second = local_mrs("local.mrs");
        second.name = "other".into();
        let defs = vec![local_mrs(&key), second];
        let (providers, _) = providers_of(home, defs.clone());
        let unused = file_name(&def(None, None), &[0; 32]).unwrap();
        std::fs::write(cache.join(&unused), b"x").unwrap();
        for provider in &providers.list {
            providers.initial(provider).await.unwrap();
        }
        providers.prune_compiled().await.unwrap();
        assert!(!cache.join(&unused).exists());
        let (fresh, geo) = providers_of(home, defs);
        for provider in &fresh.list {
            fresh.initial(provider).await.unwrap();
            assert!(provider.handle.match_domain("a.test", &geo));
        }
    }

    #[tokio::test]
    async fn a_source_at_the_compiled_path_is_never_repaired_or_replaced() {
        use sha2::{Digest, Sha256};
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path();
        let text = b"a.test\n";
        let input = def(None, None);
        let key = file_name(&input, &Sha256::digest(text).into()).unwrap();
        let source = home.join(DIR).join(&key);
        std::fs::create_dir(home.join(DIR)).unwrap();
        std::fs::write(&source, b"user data").unwrap();
        std::fs::write(home.join("p.list"), text).unwrap();
        let (providers, geo) = providers_of(home, vec![input, local_mrs(&key)]);
        let p = providers.get("p").unwrap();
        providers.initial(p).await.unwrap();
        assert!(matches(&providers, &geo, "a.test"));
        assert_eq!(std::fs::read(&source).unwrap(), b"user data");
        std::fs::write(home.join("p.list"), "b.test\n").unwrap();
        providers.pull(p).await.unwrap();
        until("new key written", || {
            compiled(home).iter().any(|name| name != &key)
        })
        .await;
        assert_eq!(std::fs::read(&source).unwrap(), b"user data");
    }

    #[test]
    fn only_what_may_hold_domains_gets_a_compiled_file() {
        use RuleBehavior::{Classical, Domain, IpCidr};
        let source = [7; 32];
        for (behavior, format) in [
            (Some(IpCidr), None),
            (Some(Classical), None),
            (None, Some(RuleFormat::Mrs)),
        ] {
            assert_eq!(file_name(&def(behavior, format), &source), None);
        }
        let names: HashSet<String> = [
            (None, None),
            (Some(Domain), None),
            (Some(Domain), Some(RuleFormat::Text)),
            (Some(Domain), Some(RuleFormat::DomainSet)),
        ]
        .into_iter()
        .map(|(behavior, format)| file_name(&def(behavior, format), &source).unwrap())
        .collect();
        assert_eq!(names.len(), 4);
    }
}
