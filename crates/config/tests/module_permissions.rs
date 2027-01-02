//! What the engine is handed of a module kept to the destination of its requests.

use concord_config::mitm::ScriptKind;
use concord_config::{LoadOptions, load_str};

const PROFILE: &str = r"
dns: {enable: true, nameserver: [1.1.1.1]}
rules: ['MATCH,DIRECT']
mitm:
  enable: true
  modules:
    - name: m
      permissions: PERMISSIONS
      text: |
        [Host]
        a.test = 1.2.3.4
        b.test = server:8.8.8.8
        [Script]
        d = type=dns,script-path=https://cdn.test/d.js
        r = type=http-request,pattern=^https://a\.test/,script-path=https://cdn.test/r.js
";

#[test]
fn a_module_kept_to_the_destination_resolves_no_name() {
    for (permissions, may) in [
        ("{}", true),
        ("{network: false}", true),
        ("{destination: false}", false),
    ] {
        let text = PROFILE.replace("PERMISSIONS", permissions);
        let profile = load_str(&text, &LoadOptions::default()).unwrap();
        let hosts = &profile.hosts.entries;
        assert_eq!(
            hosts.iter().any(|entry| entry.domain == "a.test"),
            may,
            "{permissions}: {hosts:?}"
        );
        let policy = &profile.dns.nameserver_policy;
        assert_eq!(!policy.is_empty(), may, "{permissions}: {policy:?}");
        let def = &profile.modules[0].def;
        let scripts: Vec<ScriptKind> = def
            .lists
            .script
            .iter()
            .map(|line| line.def.as_ref().unwrap().kind)
            .collect();
        let expected: &[ScriptKind] = match may {
            true => &[ScriptKind::Dns, ScriptKind::HttpRequest],
            false => &[ScriptKind::HttpRequest],
        };
        assert_eq!(scripts, expected, "{permissions}");
    }
}
