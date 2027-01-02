use std::sync::{Arc, Mutex};

use concord_common::sync::lock;
use concord_config::mitm::modules::{ModulePermissions, compose};
use concord_config::{LoadOptions, load_str};

use crate::script::testkit::{FakeRuntime, sync_program};
use crate::script::{ScriptResult, ScriptRuntime};
use crate::target::TargetUrl;
use crate::testing::{echo, rig_for, start_server};

/// The section of a profile whose one module has `text`, `permissions` and an attached `to.js`.
fn section(permissions: &str, text: &str) -> concord_config::mitm::MitmDef {
    let lines: String = text
        .lines()
        .map(|line| format!("        {line}\n"))
        .collect();
    let profile = format!(
        "mitm:\n  enable: true\n  hostname: [example.test]\n  skip-server-cert-verify: true\n  modules:\n    \
         - name: m\n      permissions: {permissions}\n      attachments: {{to.js: to.js}}\n      text: |\n{lines}"
    );
    let profile = load_str(&profile, &LoadOptions::default()).unwrap();
    compose(&profile.mitm, &profile.modules, |_| None)
}

#[tokio::test]
async fn a_module_kept_to_the_destination_rewrites_within_the_host_alone() {
    let server = start_server(true, &["http/1.1"], echo()).await;
    let rig = rig_for(&server, None);
    let text = r"[URL Rewrite]
^https://example\.test/a$ https:other.test/away header
^https://example\.test/a$ https://example.test/within header
^https://example\.test/moved$ https://other.test/away 302
^https://example\.test/moved$ /within 302
^https://example\.test/slash$ https:/other.test/away 302";
    for (permissions, forwarded, moved, slash) in [
        (
            "{}",
            "other.test|/away||",
            "https://other.test/away",
            "https:/other.test/away",
        ),
        (
            "{destination: false}",
            "example.test|/within||",
            "https://example.test/within",
            "https://example.test/other.test/away",
        ),
    ] {
        let errors = rig.config_def(section(permissions, text)).await;
        assert!(errors.is_empty(), "{errors:?}");
        let mut client = rig.client().await;
        assert_eq!(client.get("/a").await.text(), forwarded, "{permissions}");
        for (path, location) in [("/moved", moved), ("/slash", slash)] {
            let answer = client.get(path).await;
            assert_eq!(answer.header("location"), location, "{permissions}");
        }
    }
}

#[tokio::test]
async fn a_script_is_held_to_what_its_module_may_do() {
    let given = Arc::new(Mutex::new(ModulePermissions::default()));
    let program = {
        let given = given.clone();
        sync_program(move |invocation| {
            *lock(&given) = invocation.permissions;
            let request = invocation.request.as_ref().unwrap();
            let url = match request.url.ends_with("/out") {
                true => "https:other.test/away",
                false => "https://example.test/within",
            };
            let mut header = request.header.clone();
            header.insert("X-Added".into(), vec!["yes".into()]);
            Ok(ScriptResult {
                url: url.into(),
                header: Some(header),
                ..ScriptResult::default()
            })
        })
    };
    let server = start_server(true, &["http/1.1"], echo()).await;
    let runtime = FakeRuntime([("to".to_string(), program)].into());
    let rig = rig_for(&server, Some(Arc::new(runtime) as Arc<dyn ScriptRuntime>));
    std::fs::create_dir_all(rig.resources()).unwrap();
    std::fs::write(rig.resources().join("to.js"), "to").unwrap();
    let text =
        "[Script]\nto = type=http-request,pattern=^https://example\\.test/,script-path=to.js";
    let denied = ModulePermissions {
        network: false,
        destination: false,
        ..ModulePermissions::default()
    };
    for (permissions, held, out) in [
        ("{}", ModulePermissions::default(), "/away"),
        ("{network: false, destination: false}", denied, "/out"),
    ] {
        let errors = rig.config_def(section(permissions, text)).await;
        assert!(errors.is_empty(), "{errors:?}");
        let mut client = rig.client().await;
        for (path, sent) in [("/out", out), ("/in", "/within")] {
            let answer = client.get(path).await.text();
            assert_eq!(answer, format!("example.test|{sent}|yes|"), "{permissions}");
        }
        assert_eq!(*lock(&given), held);
    }
}

#[test]
fn a_host_is_kept_whatever_way_it_is_written() {
    let keeps = |from: &str, to| {
        let from = TargetUrl::from_request(true, from, "/a").unwrap();
        TargetUrl::parse_http(to).unwrap().keeps_host_of(&from)
    };
    for (from, to) in [
        ("Example.test", "http://example.test:8080/b"),
        ("example.test", "https://example.test./b"),
        ("example.test.", "https:example.test/b"),
        ("[0:0::1]", "https://[::1]/b"),
    ] {
        assert!(keeps(from, to), "{from} {to}");
    }
    for to in ["https:other.test/a", "https://a.example.test/a"] {
        assert!(!keeps("example.test", to), "{to}");
    }
}
