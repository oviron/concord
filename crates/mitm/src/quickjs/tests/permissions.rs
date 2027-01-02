//! What a script still gets of what its module was denied.

use std::sync::{Arc, Mutex};

use concord_common::sync::lock;

use super::{Loopback, Rig, rig, run};
use crate::script::ScriptInvocation;
use crate::testing::{Reply, start_server};

async fn answer(rig: &Rig, source: &str, invocation: ScriptInvocation) -> String {
    let result = run(rig, source, invocation).await.unwrap();
    String::from_utf8(result.value).unwrap()
}

#[tokio::test]
async fn a_script_denied_the_network_sends_nothing_and_is_told_why() {
    let refused = r#"["network access is turned off for the module",null]"#;
    for source in [
        "$httpClient.get('http://remote.test/', (error, response, body) => $done([error, body]))",
        r"$task.fetch({url: 'http://remote.test/'})
            .then((answer) => $done([null, answer.body]), (failure) => $done([failure.error, null]))",
    ] {
        for (network, expected, sent) in [(true, r#"[null,"seen"]"#, 1), (false, refused, 0)] {
            let server = start_server(false, &[], Arc::new(|_| Reply::ok("seen"))).await;
            let mut invocation = ScriptInvocation::base(Arc::new(Loopback(Some(server.addr))));
            invocation.max_body_size = 1 << 20;
            invocation.permissions.network = network;
            assert_eq!(answer(&rig(), source, invocation).await, expected);
            assert_eq!(server.requests().len(), sent, "network: {network}");
        }
    }
}

#[tokio::test]
async fn a_script_denied_storage_reads_nothing_and_changes_nothing() {
    let with = |storage| {
        let mut invocation = ScriptInvocation::base(Arc::new(Loopback(None)));
        invocation.permissions.storage = storage;
        invocation
    };
    let surge = "const store = $persistentStore;
        $done([store.read('k'), store.write('w', 'k'), store.write(null, 'k'), store.read('k')])";
    let quantumult = "$done([$prefs.valueForKey('k'), $prefs.setValueForKey('w', 'k'),
        $prefs.removeValueForKey('k'), $prefs.valueForKey('k')])";
    for source in [surge, quantumult] {
        let rig = rig();
        let write = "$persistentStore.write('v', 'k'); $done(['ran'])";
        answer(&rig, write, with(true)).await;
        assert_eq!(
            answer(&rig, source, with(false)).await,
            "[null,false,false,null]"
        );
        assert_eq!(
            answer(&rig, source, with(true)).await,
            r#"["v",true,true,null]"#
        );
    }
}

#[tokio::test]
async fn a_script_denied_notifications_posts_none() {
    for post in ["$notification.post", "$notify"] {
        for (notification, expected) in [(true, 1), (false, 0)] {
            let posted = Arc::new(Mutex::new(Vec::new()));
            let mut invocation = ScriptInvocation::base(Arc::new(Loopback(None)));
            invocation.permissions.notification = notification;
            invocation.notify = Some({
                let posted = posted.clone();
                Arc::new(move |notice| lock(&posted).push(notice))
            });
            let source = format!("{post}('t', '', 'b'); $done(['ran'])");
            assert_eq!(answer(&rig(), &source, invocation).await, r#"["ran"]"#);
            assert_eq!(lock(&posted).len(), expected, "{post}");
        }
    }
}
