use concord_config::provider::{ProxySource, RuleSource};
use concord_config::{LoadOptions, RawConfig, load_raw};
use serde_json::json;

use super::*;

struct Files(tempfile::TempDir);

impl Host for Files {
    fn read(&self, path: &str) -> io::Result<Vec<u8>> {
        std::fs::read(self.0.path().join(path))
    }

    fn console(&self, _: &str) -> Console {
        Box::new(|_, _| {})
    }

    fn kept(&self, slot: &str) -> Option<Vec<u8>> {
        std::fs::read(self.0.path().join(slot)).ok()
    }

    fn keep(&self, slot: &str, text: &str) {
        let path = self.0.path().join(slot);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn build(&self) -> &str {
        "test"
    }
}

impl Files {
    fn new() -> Files {
        Files(tempfile::tempdir().unwrap())
    }

    fn put(&self, name: &str, text: &str) {
        std::fs::write(self.0.path().join(name), text).unwrap();
    }

    fn make(&self, recipe: Value) -> Result<(ParsedDocument, usize), ComposeError> {
        compose(self, &Recipe::from_value(recipe).unwrap())
            .map(|made| (made.document, made.inbounds))
    }

    fn kept_output(&self) -> std::path::PathBuf {
        let mut kept = std::fs::read_dir(self.0.path().join(CACHE_DIR)).unwrap();
        kept.next().unwrap().unwrap().path()
    }
}

const SOURCE: &str = "proxies:\n  - {name: a, type: ss, server: s, port: 1, cipher: none, password: p}\n\
                      proxy-providers:\n  remote: {type: http, url: 'https://example.com/s', path: ../../escape}\n  \
                      local: {type: file, path: /etc/hosts}\n  inline: {type: inline, payload: []}\n\
                      listeners: [{name: in, type: mixed, port: 1}]\nrules: ['MATCH,a']\n";

#[test]
fn a_recipe_makes_its_document_in_order() {
    let files = Files::new();
    files.put("source.yaml", SOURCE);
    let wanted = json!({
        "source": {"path": "source.yaml", "inbounds": false},
        "providers": "providers/1",
        "patch": [
            {"op": "replace", "path": "/mode", "value": "global"},
            {"op": "replace", "path": "/tun/enable", "value": true},
        ],
        "host-effects": false,
    });
    let (document, inbounds) = files.make(wanted.clone()).unwrap();
    let providers = &document.root["proxy-providers"];
    let path = |name: &str| providers[name]["path"].as_str().unwrap().to_string();
    assert_eq!(
        path("remote"),
        format!(
            "providers/1/proxies/{}",
            hex::encode(Md5::digest(b"remote@https://example.com/s"))
        )
    );
    assert_eq!(
        path("local"),
        format!(
            "providers/1/proxies/{}",
            hex::encode(Md5::digest(b"proxy-providers/local"))
        )
    );
    assert!(providers["inline"].get("path").is_none());
    assert_eq!(document.root["listeners"], json!([]));
    assert_eq!(document.root["mode"], json!("global"));
    assert_eq!(inbounds, 1);
    assert_eq!(document.root["tun"]["enable"], json!(false));
}

#[test]
fn a_failure_names_the_step_and_where() {
    let files = Files::new();
    let missing = files
        .make(json!({"source": {"path": "none.yaml"}}))
        .unwrap_err();
    assert_eq!(missing.stage, Stage::Source);
    assert_eq!(missing.error.path.as_deref(), Some("/source/path"));
    files.put("source.yaml", "rules: x\n");
    let patch = json!([{"op": "append", "path": "/rules", "value": ["MATCH,DIRECT"]}]);
    let wrong = files
        .make(json!({"source": {"path": "source.yaml"}, "patch": patch}))
        .unwrap_err();
    assert_eq!(wrong.stage, Stage::Patch);
    assert_eq!(wrong.error.path.as_deref(), Some("/rules"));
    let script = files
        .make(json!({"source": {"path": "source.yaml"}, "script": "none.js"}))
        .unwrap_err();
    assert_eq!(script.stage, Stage::Script);
    assert_eq!(script.error.path.as_deref(), Some("/script"));
}

#[test]
fn a_script_runs_once_per_source_and_script_and_what_it_adds_is_restricted() {
    let files = Files::new();
    files.put("source.yaml", SOURCE);
    let script = "function main(c) {
        c.mode = c.listeners[0].name === 'in' ? 'direct' : 'global';
        c.listeners = [{name: 'x'}];
        return c
    }";
    files.put("s.js", script);
    let wanted = json!({"source": {"path": "source.yaml", "inbounds": false}, "script": "s.js"});
    let (document, inbounds) = files.make(wanted.clone()).unwrap();
    assert_eq!(document.root["mode"], json!("direct"));
    assert_eq!(document.root["listeners"], json!([]));
    assert_eq!(document.rules.as_ref().unwrap(), &["MATCH,a"]);
    assert_eq!(inbounds, 1);
    let slot = files.kept_output();
    let kept = std::fs::read_to_string(&slot).unwrap();
    std::fs::write(&slot, kept.replace("direct", "global")).unwrap();
    assert_eq!(
        files.make(wanted.clone()).unwrap().0.root["mode"],
        json!("global")
    );
    let mut trusted = wanted.clone();
    trusted["source"]["inbounds"] = true.into();
    let (cached, inbounds) = files.make(trusted).unwrap();
    assert_eq!(cached.root["mode"], json!("global"));
    assert_eq!(cached.root["listeners"], json!([{"name": "x"}]));
    assert_eq!(inbounds, 0);
    files.put("s.js", &script.replace("direct", "rule"));
    assert_eq!(
        files.make(wanted.clone()).unwrap().0.root["mode"],
        json!("rule")
    );
    files.put("s.js", "function main(c) {}");
    assert_eq!(files.make(wanted.clone()).unwrap().0.root.get("mode"), None);
    let thrown = "function main() { throw new Error('bad') }";
    files.put("s.js", thrown);
    let error = files.make(wanted.clone()).unwrap_err();
    assert_eq!(error.stage, Stage::Script);
    assert_eq!(error.error.path.as_deref(), Some("/script"));
    assert!(error.to_string().starts_with("the script: bad"), "{error}");
}

#[test]
fn a_kept_output_that_no_longer_reads_is_made_again() {
    let files = Files::new();
    files.put("source.yaml", SOURCE);
    files.put("s.js", "function main(c) { c.mode = 'direct'; return c }");
    let wanted = json!({"source": {"path": "source.yaml"}, "script": "s.js"});
    files.make(wanted.clone()).unwrap();
    let slot = files.kept_output();
    let kept = std::fs::read_to_string(&slot).unwrap();
    let (key, _) = kept.split_once('\n').unwrap();
    std::fs::write(&slot, format!("{key}\n{{\"mode\": ")).unwrap();
    assert_eq!(
        files.make(wanted.clone()).unwrap().0.root["mode"],
        json!("direct")
    );
    assert!(std::fs::read_to_string(&slot).unwrap().contains("direct"));
}

#[test]
fn an_empty_source_is_refused_as_an_empty_profile_is() {
    let files = Files::new();
    files.put("source.yaml", "");
    let error = files
        .make(json!({"source": {"path": "source.yaml"}}))
        .unwrap_err();
    assert_eq!(error.stage, Stage::Source);
    assert_eq!(error.error.path.as_deref(), Some("/source/path"));
    assert!(error.to_string().contains("empty"), "{error}");
}

/// Each provider of a source that a host loads, with the file it is saved to or read from.
fn provider_files(source: &str, providers: Option<&str>) -> Vec<(String, Option<String>)> {
    let files = Files::new();
    files.put("source.yaml", source);
    let mut wanted = json!({"source": {"path": "source.yaml"}});
    if let Some(dir) = providers {
        wanted["providers"] = dir.into();
    }
    let (document, _) = files.make(wanted).unwrap();
    let raw = RawConfig::from_document(document).unwrap();
    let profile = load_raw(raw, &LoadOptions::default()).unwrap();
    let proxies = profile.proxy_providers.into_iter().map(|provider| {
        let file = match provider.source {
            ProxySource::File { path } => Some(path),
            ProxySource::Http(http) => Some(http.path),
            ProxySource::Inline { .. } => None,
        };
        (provider.name, file)
    });
    let rules = profile.rule_providers.into_iter().map(|provider| {
        let file = match provider.source {
            RuleSource::File { path } => Some(path),
            RuleSource::Http(http) => Some(http.path),
            RuleSource::Inline { .. } => None,
        };
        (provider.name, file)
    });
    proxies.chain(rules).collect()
}

fn assert_confined(section: &str, kind: &str) {
    let source = format!(
        "{section}:\n  \
           remote: {{Path: own.yaml, type: http, url: 'https://example.com/s', path: own.yaml}}\n  \
           local: {{PATH: own.yaml, type: file}}\n  \
           hidden: {{Type: http, type: inline, url: 'https://example.com/s', Path: own.yaml}}\n"
    );
    let found = provider_files(&source, Some("providers/1"));
    let names: Vec<&str> = found.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, ["remote", "local", "hidden"]);
    for (name, file) in &found {
        let inside = format!("providers/1/{kind}/");
        assert_eq!(file.is_none(), name == "hidden", "{name}: {file:?}");
        assert!(
            file.as_ref().is_none_or(|file| file.starts_with(&inside)),
            "{name}: {file:?}"
        );
    }
}

#[test]
fn no_spelling_of_a_key_moves_a_proxy_provider_out_of_the_hosts_directory() {
    assert_confined("proxy-providers", "proxies");
}

#[test]
fn no_spelling_of_a_key_moves_a_rule_provider_out_of_the_hosts_directory() {
    assert_confined("rule-providers", "rules");
}

#[test]
fn a_provider_section_spelled_otherwise_brings_no_provider() {
    for section in [
        "Proxy-Providers",
        "proxy_providers",
        "Rule-Providers",
        "rule_providers",
    ] {
        let source = format!("{section}:\n  own: {{type: file, path: own.yaml}}\n");
        assert_eq!(
            provider_files(&source, Some("providers/1")),
            [],
            "{section}"
        );
    }
}

#[test]
fn a_path_alone_is_read_in_any_case() {
    for section in ["proxy-providers", "rule-providers"] {
        for key in ["path", "Path"] {
            let source = format!("{section}:\n  own: {{type: file, {key}: own.yaml}}\n");
            let own = ("own".to_string(), Some("own.yaml".to_string()));
            assert_eq!(provider_files(&source, None), [own], "{section}, {key}");
        }
    }
}
