use super::{ignored, read};
use crate::mitm::module::{IgnoreReason, ModuleDef};
use crate::mitm::{HeaderEditDef, IssueKind};

fn details(def: &ModuleDef) -> Vec<&str> {
    def.ignored
        .iter()
        .filter_map(|line| line.detail.as_deref())
        .collect()
}

#[test]
fn surge_lines_in_a_snippet_read_as_in_surge() {
    let lines = ["DOMAIN, a.test, reject", r"^https://a\.test/x - reject-200"];
    let surge = read(&format!(
        "[Rule]\n{}\n[URL Rewrite]\n{}\n",
        lines[0], lines[1]
    ));
    let sections = read(&format!(
        "[filter_local]\n{}\n[rewrite_local]\n{}\n",
        lines[0], lines[1]
    ));
    assert_eq!((surge.rules.len(), surge.lists.url_rewrite.len()), (1, 1));
    assert_eq!(sections.rules, surge.rules);
    assert_eq!(sections.lists, surge.lists);
    assert_eq!(ignored(&sections), []);

    let bare = read(&format!("hostname = a.test\n{}\n{}\n", lines[0], lines[1]));
    assert_eq!(bare.rules[0].def, surge.rules[0].def);
    assert_eq!(
        bare.lists.url_rewrite[0].def,
        surge.lists.url_rewrite[0].def
    );
    assert_eq!(ignored(&bare), []);
}

#[test]
fn a_snippet_line_in_neither_form_is_left_out() {
    let def = read(
        "hostname = a.test\nhttps://a.test/list.txt, proxy\nSUBNET, x, reject\n^https://a\\.test wrong\nold -\nold - 302\n",
    );
    assert_eq!(
        ignored(&def),
        [2, 3, 4, 5, 6].map(|line| (line, IgnoreReason::Unreadable))
    );
    assert!(def.rules.is_empty() && def.lists.url_rewrite.is_empty());
}

#[test]
fn a_surge_header_rewrite_takes_quantumult_x_head_edits() {
    let line = r"^https://a\.test url request-header (\r\n)A:.+(\r\n) request-header $1A: b$2";
    let surge = read(&format!("[Header Rewrite]\n{line}\n"));
    let qx = read(&format!("[rewrite_local]\n{line}\n"));
    assert!(surge.lists.header_rewrite[0].def.is_ok());
    assert_eq!(surge.lists, qx.lists);

    let other = read("[Header Rewrite]\n^https://a\\.test url reject-200\n");
    let refused = other.lists.header_rewrite[0].def.as_ref().unwrap_err();
    assert_eq!(refused.kind, IssueKind::Unknown);
    assert!(other.lists.url_rewrite.is_empty());
}

fn script(options: &str) -> ModuleDef {
    read(&format!(
        "[Script]\nrequest if ${{url}} ~= /^https:\\/\\/a\\.test/ then script(\"https://a.test/s.js\") with {options}\n"
    ))
}

#[test]
fn a_script_runs_without_an_option_that_does_not_read() {
    let def = script("colour=red, timeout=soon, requires_body=true, tag=\"T\"");
    let read = def.lists.script[0].def.as_ref().unwrap();
    assert_eq!(
        (read.name.as_str(), read.timeout, read.requires_body),
        ("T", Some(20.0), true)
    );
    assert_eq!(
        details(&def),
        [
            "unknown option colour",
            "timeout is a positive number of seconds"
        ]
    );

    for options in [
        "enable=maybe",
        "requires_body=yes",
        "requires-body=true",
        "timeout=20 enable=false",
        "colour=red enable=false",
    ] {
        let def = script(options);
        assert!(def.lists.script.is_empty(), "{options}");
        assert_eq!(ignored(&def), [(2, IgnoreReason::Unreadable)], "{options}");
    }
}

#[test]
fn a_dns_list_or_host_loses_only_what_does_not_read() {
    let def =
        read("[General]\ndns-server = 1.1.1.1, nonsense, system\n[Host]\na.test = 1.2.3.4, b c\n");
    assert_eq!(
        def.network.nameserver.as_ref().unwrap().before,
        ["1.1.1.1", "system://"]
    );
    assert_eq!(def.network.hosts[0].values, ["1.2.3.4"]);
    assert_eq!(
        ignored(&def),
        [2, 4].map(|line| (line, IgnoreReason::Unreadable))
    );
    assert_eq!(details(&def), ["\"nonsense\"", "\"b c\""]);

    let stash = read("hosts:\n  a.test:\n    - 1.2.3.4\n    - b c\n");
    assert!(stash.network.is_empty());
    assert_eq!(ignored(&stash), [(2, IgnoreReason::Unreadable)]);

    let none = read(
        "[General]\ndns-server = nonsense, worse\ntun-excluded-routes = 10.0.0.0/8, x\n[Host]\na.test = b c\n",
    );
    assert!(none.network.is_empty());
    assert_eq!(
        ignored(&none),
        [2, 3, 5].map(|line| (line, IgnoreReason::Unreadable))
    );
}

#[test]
fn the_direct_node_and_fallback_servers_lose_only_what_does_not_read() {
    let def = read(
        "[General]\ndirect-dns-server = 1.0.0.1, nonsense\nproxy-dns-server = worse, 1.0.0.2\nfallback-dns-server = 1.0.0.3, bad one, system\n",
    );
    let network = &def.network;
    let lists = [
        &network.direct_nameserver,
        &network.proxy_server_nameserver,
        &network.fallback,
    ]
    .map(|edit| edit.as_ref().unwrap().before.clone());
    assert_eq!(
        lists,
        [
            vec!["1.0.0.1"],
            vec!["1.0.0.2"],
            vec!["1.0.0.3", "system://"]
        ]
    );
    assert_eq!(details(&def), ["\"nonsense\"", "\"worse\"", "\"bad one\""]);
}

#[test]
fn a_loon_line_goes_without_the_headers_that_frame_the_message() {
    let line = |actions: &str| {
        read(&format!(
            "[Rewrite]\nrequest if ${{url}} ~= /^https:\\/\\/a\\.test/ then {actions}\n"
        ))
    };
    let new = line(r#"request.header.del("Content-Length") | request.header.set("Cookie", "a")"#);
    assert_eq!(
        new.lists,
        line(r#"request.header.set("Cookie", "a")"#).lists
    );
    assert_eq!(ignored(&new), [(2, IgnoreReason::Unreadable)]);

    let old = read("[Rewrite]\n^https://a\\.test header-del Content-Length Cookie\n");
    let edits: Vec<_> = old
        .lists
        .header_rewrite
        .iter()
        .map(|line| line.def.as_ref().unwrap().edit.clone())
        .collect();
    assert_eq!(edits, [HeaderEditDef::Del(http::header::COOKIE)]);
    assert_eq!(ignored(&old), [(2, IgnoreReason::Unreadable)]);

    let other = line(r#"request.header.del("bad name") | request.header.set("Cookie", "a")"#);
    assert!(other.lists.header_rewrite.is_empty());
    let only = read("[Rewrite]\n^https://a\\.test header-del Content-Length\n");
    let refused = only.lists.header_rewrite[0].def.as_ref().unwrap_err();
    assert_eq!(refused.kind, IssueKind::Unsupported);
}
