use std::sync::atomic::{AtomicUsize, Ordering};

use concord_common::scripts::RuleScriptRequest;
use concord_config::mitm::EVENT_NETWORK_CHANGED;
use concord_test_support::eventually;
use serde_json::json;
use tokio::time::{advance, pause, resume};

use super::*;
use crate::rules::{PreparedResources, ResourceDir};
use crate::script::testkit::{FakeRuntime, sync_program};
use crate::script::{ScriptProgram, ScriptResult};
use crate::testing::{
    Client, Rig, TestServer, decrypting, echo, rig_for, rig_reclaiming, start_server,
};

/// Answered by the rules with an empty body; without them the origin echoes the request.
const AD: &str = r"^https?://example\.test/ad _ reject-200";

impl RuleStore {
    pub(crate) fn held(&self) -> Option<Arc<Rules>> {
        match self {
            RuleStore::Resident(rules) => Some(rules.clone()),
            RuleStore::OnDemand(demand) => match &*lock(&demand.stage) {
                Stage::Ready(rules) => Some(rules.clone()),
                Stage::Absent | Stage::Building(_) => None,
            },
        }
    }
}

async fn reclaiming(programs: Vec<(&str, Arc<dyn ScriptProgram>)>) -> (TestServer, Rig) {
    let server = start_server(true, &["http/1.1"], echo()).await;
    let mut runtime = FakeRuntime::default();
    for (source, program) in programs {
        runtime.0.insert(source.to_string(), program);
    }
    let rig = rig_reclaiming(&server, Some(Arc::new(runtime)));
    std::fs::create_dir_all(rig.resources()).unwrap();
    (server, rig)
}

fn adds(value: &'static str) -> Arc<dyn ScriptProgram> {
    sync_program(move |invocation| {
        let mut header = invocation.request.as_ref().unwrap().header.clone();
        header.insert("X-Added".into(), vec![value.into()]);
        Ok(ScriptResult {
            header: Some(header),
            ..ScriptResult::default()
        })
    })
}

fn on_demand(rig: &Rig) -> (Arc<Core>, Arc<Demand>) {
    let core = rig.mitm.engine().unwrap().core.clone();
    let demand = match &core.config.rules {
        RuleStore::OnDemand(demand) => demand.clone(),
        RuleStore::Resident(_) => panic!("the rules are resident"),
    };
    (core, demand)
}

/// Lets what an advanced clock woke run.
async fn settle() {
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
}

/// Lets the rules the apply compiled go, as memory running short does.
async fn let_go(rig: &Rig) {
    let (core, _) = on_demand(rig);
    settle().await;
    rig.mitm.release_caches();
    assert!(
        eventually(|| core.config.rules.held().is_none()).await,
        "rules nothing uses stay while memory is short"
    );
}

#[tokio::test]
async fn the_first_request_takes_the_rules_the_apply_compiled() {
    for decrypted in [true, false] {
        let (_server, rig) = reclaiming(Vec::new()).await;
        let section = decrypting(json!({"url-rewrite": [AD]}));
        assert!(rig.config(section).await.is_empty());
        let (core, _) = on_demand(&rig);
        let applied = core.config.rules.held().unwrap();
        let mut client = match decrypted {
            true => rig.client().await,
            false => Client::plain(&rig, "example.test", 80).await,
        };
        assert_eq!(client.get("/ad").await.text(), "", "{decrypted}");
        let used = core.config.rules.held().unwrap();
        assert!(Arc::ptr_eq(&applied, &used), "{decrypted}: compiled again");
    }
}

#[tokio::test]
async fn rules_no_request_takes_go_a_minute_after_the_apply() {
    let (_server, rig) = reclaiming(Vec::new()).await;
    let section = decrypting(json!({"url-rewrite": [AD]}));
    assert!(rig.config(section).await.is_empty());
    let (core, _) = on_demand(&rig);
    let held = || core.config.rules.held().is_some();
    settle().await;
    pause();
    advance(RULES_IDLE - Duration::from_secs(1)).await;
    settle().await;
    assert!(held(), "a minute has not passed");
    advance(Duration::from_secs(1)).await;
    assert!(eventually(|| !held()).await, "nothing uses them");
}

#[tokio::test]
async fn requests_that_come_while_the_rules_are_built_share_the_build() {
    let (_server, rig) = reclaiming(Vec::new()).await;
    let section = decrypting(json!({"url-rewrite": [AD]}));
    assert!(rig.config(section).await.is_empty());
    let (core, demand) = on_demand(&rig);
    let_go(&rig).await;
    let (mut one, mut other) = (rig.client().await, rig.client().await);
    let join = || match demand.join(&core) {
        Joined::Building(round) => round,
        Joined::Ready(_) => panic!("built before the task that builds them ran"),
    };
    let round = join();
    assert!(join().same_channel(&round), "a second build was started");
    let (one, other) = tokio::join!(one.get("/ad"), other.get("/ad"));
    assert_eq!((one.text(), other.text()), (String::new(), String::new()));
    let built = round.borrow().clone().expect("the build gave its rules");
    assert!(Arc::ptr_eq(&built, &core.config.rules.held().unwrap()));
}

#[tokio::test]
async fn the_rules_go_a_minute_after_their_last_connection_and_come_back() {
    let (_server, rig) = reclaiming(Vec::new()).await;
    let section = decrypting(json!({"url-rewrite": [AD]}));
    assert!(rig.config(section).await.is_empty());
    let (core, demand) = on_demand(&rig);
    let held = || core.config.rules.held().is_some();
    let mut client = rig.client().await;
    assert_eq!(client.get("/ad").await.text(), "");
    let connected = demand.in_use.begin();
    let Client { wire, offer, .. } = client;
    drop(wire);
    let ended = timeout(Duration::from_secs(10), offer).await;
    drop(ended.expect("the connection ends with its client").unwrap());

    pause();
    advance(RULES_IDLE * 2).await;
    settle().await;
    assert!(held(), "a connection still uses them");
    drop(connected);
    settle().await;
    advance(RULES_IDLE - Duration::from_secs(1)).await;
    settle().await;
    assert!(held(), "a minute has not passed");
    advance(Duration::from_secs(1)).await;
    assert!(eventually(|| !held()).await, "nothing uses them");
    resume();

    assert_eq!(rig.client().await.get("/ad").await.text(), "");
    assert!(held());
}

#[tokio::test]
async fn a_host_that_keeps_its_memory_holds_the_rules_from_the_apply_on() {
    let server = start_server(true, &["http/1.1"], echo()).await;
    let rig = rig_for(&server, None);
    let section = decrypting(json!({"url-rewrite": [AD]}));
    assert!(rig.config(section).await.is_empty());
    let core = rig.mitm.engine().unwrap().core.clone();
    let applied = core.config.rules.held().unwrap();
    assert_eq!(rig.client().await.get("/ad").await.text(), "");
    pause();
    advance(RULES_IDLE * 10).await;
    settle().await;
    assert!(Arc::ptr_eq(&applied, &core.config.rules.held().unwrap()));
}

#[tokio::test]
async fn a_build_that_panics_lets_its_requests_go_and_the_next_one_starts_another() {
    let (_server, rig) = reclaiming(vec![("a", adds("a"))]).await;
    std::fs::write(rig.resources().join("a.js"), "a").unwrap();
    let line = r"s = type=http-request,pattern=^https://example\.test/,script-path=a.js";
    let errors = rig.config(decrypting(json!({"script": [line]}))).await;
    assert!(errors.is_empty(), "{errors:?}");
    let (core, sound) = on_demand(&rig);
    let dir = ResourceDir::from_dir(rig.resources());
    let recipe = Recipe {
        def: sound.recipe.def.clone(),
        files: AppliedFiles::new(dir, &PreparedResources::default()),
        scripts: sound.recipe.scripts.clone(),
        script_lines: vec![usize::MAX],
    };
    let store = RuleStore::on_demand(recipe, Rules::default());
    let RuleStore::OnDemand(broken) = &store else {
        unreachable!("made on demand");
    };
    *lock(&broken.stage) = Stage::Absent;
    for _ in 0..2 {
        let access = store.access();
        let rules = timeout(Duration::from_secs(5), access.borrow(&core))
            .await
            .expect("a request waits no longer than the build");
        assert!(!rules.ok().unwrap().acts_on_requests());
        assert!(matches!(&*lock(&broken.stage), Stage::Absent));
    }
}

#[tokio::test(start_paused = true)]
async fn a_request_goes_on_without_rules_that_take_longer_than_ten_seconds() {
    let (_building, round) = watch::channel(None);
    let started = tokio::time::Instant::now();
    let rules = built(round, &CancellationToken::new()).await.ok().unwrap();
    assert!(!rules.acts_on_requests());
    assert_eq!(started.elapsed().as_secs(), 10);
}

#[tokio::test]
async fn a_request_waiting_for_rules_ends_when_another_section_takes_over() {
    for alpn in ["http/1.1", "h2"] {
        let (server, rig) = reclaiming(Vec::new()).await;
        let section = |rule: &str| decrypting(json!({"h2": true, "url-rewrite": [rule]}));
        assert!(rig.config(section(AD)).await.is_empty());
        let (core, demand) = on_demand(&rig);
        let_go(&rig).await;
        let mut client = Client::tls(&rig, "example.test", 443, &[alpn])
            .await
            .unwrap();
        assert_eq!(client.alpn.as_deref(), Some(alpn.as_bytes()));
        let (_building, unfinished) = watch::channel(None);
        *lock(&demand.stage) = Stage::Building(unfinished);
        let request = client.request("GET", "/ad", &[], "");
        let replaced = async {
            assert!(eventually(|| !demand.in_use.is_idle()).await);
            let other = section(r"^https://example\.test/other _ reject-200");
            assert!(rig.config(other).await.is_empty());
        };
        let asked = timeout(Duration::from_secs(10), client.send(request));
        let (answer, ()) = tokio::join!(asked, replaced);
        assert!(
            answer.expect("the request ends").is_err(),
            "{alpn}: answered"
        );
        assert!(server.requests().is_empty(), "{alpn}: sent on unchecked");
        assert!(core.config.rules.access().borrow(&core).await.is_err());
    }
}

#[tokio::test]
async fn a_rebuild_leaves_out_a_file_that_is_not_what_was_applied() {
    let (_server, rig) = reclaiming(Vec::new()).await;
    let file = |name: &str| rig.resources().join(name);
    std::fs::write(file("kept.txt"), "applied").unwrap();
    std::fs::write(file("changed.txt"), "applied").unwrap();
    let line =
        |name: &str| format!(r#"^https://example\.test/{name} data-type=file data="{name}.txt""#);
    let lines = [line("kept"), line("changed"), line("late")];
    let errors = rig.config(decrypting(json!({"map-local": lines}))).await;
    assert_eq!(errors.len(), 1, "only late.txt is missing: {errors:?}");
    std::fs::write(file("changed.txt"), "unknown").unwrap();
    std::fs::write(file("late.txt"), "unknown").unwrap();
    let_go(&rig).await;
    let mut client = rig.client().await;
    assert_eq!(client.get("/kept").await.text(), "applied");
    for path in ["/changed", "/late"] {
        let echoed = format!("example.test|{path}||");
        assert_eq!(client.get(path).await.text(), echoed);
    }
}

#[tokio::test]
async fn a_rule_is_back_on_the_same_connection_15_s_after_its_file_could_not_be_read() {
    let (_server, rig) = reclaiming(Vec::new()).await;
    let file = rig.resources().join("page.txt");
    std::fs::write(&file, "applied").unwrap();
    let line = r#"^https://example\.test/page data-type=file data="page.txt""#;
    let errors = rig.config(decrypting(json!({"map-local": [line]}))).await;
    assert!(errors.is_empty(), "{errors:?}");
    let (core, _) = on_demand(&rig);
    let held = || core.config.rules.held().is_some();
    std::fs::remove_file(&file).unwrap();
    let_go(&rig).await;
    let mut client = rig.client().await;
    let echoed = "example.test|/page||";
    assert_eq!(client.get("/page").await.text(), echoed);
    std::fs::write(&file, "applied").unwrap();

    pause();
    advance(PARTIAL_MOST - Duration::from_secs(1)).await;
    settle().await;
    assert!(held(), "built again for each request");
    advance(Duration::from_secs(1)).await;
    assert!(eventually(|| !held()).await, "the rule stays away");
    resume();
    assert_eq!(client.get("/page").await.text(), "applied");
}

#[tokio::test]
async fn a_rebuild_gives_each_script_the_pattern_of_its_own_line() {
    let (_server, rig) = reclaiming(vec![("a", adds("a")), ("b", adds("b"))]).await;
    for name in ["a", "b", "broken"] {
        std::fs::write(rig.resources().join(format!("{name}.js")), name).unwrap();
    }
    let lines = [
        r"x = type=http-request,pattern=^https://example\.test/,script-path=broken.js",
        r"g = type=generic,script-path=a.js",
        r"a = type=http-request,pattern=^https://example\.test/a,script-path=a.js",
        r"b = type=http-request,pattern=^https://example\.test/b,script-path=b.js",
    ];
    let errors = rig.config(decrypting(json!({"script": lines}))).await;
    assert_eq!(
        errors.len(),
        1,
        "only broken.js does not compile: {errors:?}"
    );
    let_go(&rig).await;
    let mut client = rig.client().await;
    assert_eq!(client.get("/a").await.text(), "example.test|/a|a|");
    assert_eq!(client.get("/b").await.text(), "example.test|/b|b|");
    assert_eq!(client.get("/c").await.text(), "example.test|/c||");
}

#[tokio::test]
async fn scripts_that_act_on_no_request_run_without_the_rules() {
    let runs = Arc::new(AtomicUsize::new(0));
    let counted = runs.clone();
    let program = sync_program(move |_| {
        counted.fetch_add(1, Ordering::SeqCst);
        Ok(ScriptResult {
            value: br#"{"matched":true}"#.to_vec(),
            ..ScriptResult::default()
        })
    });
    let (_server, rig) = reclaiming(vec![("a", program)]).await;
    std::fs::write(rig.resources().join("a.js"), "a").unwrap();
    let section = decrypting(json!({"url-rewrite": [AD], "script": [
        "g = type=generic,script-path=a.js",
        r#"c = type=cron,cronexp="0 0 1 1 *",script-path=a.js"#,
        "e = type=event,event-name=network-changed,script-path=a.js",
        "r = type=rule,script-path=a.js",
        "d = type=dns,script-path=a.js",
    ]}));
    let errors = rig.config(section).await;
    assert!(errors.is_empty(), "{errors:?}");
    let_go(&rig).await;
    for name in ["g", "c"] {
        assert_eq!(rig.mitm.run_script(name).await.unwrap().error, "");
    }
    let hooks = rig.mitm.script_hooks();
    assert!(hooks.rule("r", &RuleScriptRequest::default()).await);
    hooks.dns("d", "example.test").await;
    assert_eq!(runs.load(Ordering::SeqCst), 4);
    rig.mitm.set_running(true);
    rig.mitm.notify(EVENT_NETWORK_CHANGED);
    assert!(eventually(|| runs.load(Ordering::SeqCst) > 4).await);
    let (_, demand) = on_demand(&rig);
    assert!(matches!(&*lock(&demand.stage), Stage::Absent));
}
