use super::*;

struct Xray {
    child: Child,
    log: PathBuf,
}

impl Drop for Xray {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn start(binary: &Path, dir: &Path, certs: &Certs, port: u16) -> Xray {
    let config = json!({
        "log": {"loglevel": "info"},
        "inbounds": [{
            "listen": "127.0.0.1", "port": port, "protocol": "vless",
            "settings": {"clients": [{"id": UUID}], "decryption": "none"},
            "streamSettings": {
                "network": "xhttp", "security": "tls",
                "tlsSettings": {"alpn": ["h3"], "certificates": [{
                    "certificateFile": certs.cert, "keyFile": certs.key
                }]},
                "xhttpSettings": {"path": "/xh", "mode": "auto"}
            }
        }],
        "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}]
    });
    let path = dir.join("xray.json");
    std::fs::write(&path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
    let log = dir.join("xray.log");
    let out = std::fs::File::create(&log).unwrap();
    let child = Command::new(binary)
        .arg("run")
        .arg("-config")
        .arg(path)
        .stdout(Stdio::from(out.try_clone().unwrap()))
        .stderr(Stdio::from(out))
        .spawn()
        .unwrap();
    Xray { child, log }
}

async fn wait(peer: &mut Xray) {
    for _ in 0..100 {
        let log = std::fs::read_to_string(&peer.log).unwrap_or_default();
        if let Some(status) = peer.child.try_wait().unwrap() {
            panic!("Xray exited {status}: {log}");
        }
        if log.contains("listening QUIC for XHTTP/3") {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!(
        "Xray did not listen: {}",
        std::fs::read_to_string(&peer.log).unwrap()
    );
}

#[tokio::test]
#[ignore = "needs CONCORD_XRAY"]
async fn xhttp_h3_talks_to_xray_in_all_three_modes() {
    let binary = concord_test_support::peer("CONCORD_XRAY");
    let dir = tempfile::tempdir().unwrap();
    let certs = certs(dir.path());
    let port = port_to_bind_later();
    let mut peer = start(Path::new(&binary), dir.path(), &certs, port);
    wait(&mut peer).await;
    let echo = tcp_echo().await;
    let front = super::xray_front::start(port).await;
    for (mode, mixed) in [
        ("stream-one", false),
        ("stream-up", false),
        ("packet-up", false),
        ("stream-up", true),
        ("packet-up", true),
    ] {
        let mut node = proxy(
            "xray-h3",
            "vless",
            port,
            json!({
                "uuid": UUID, "tls": true, "servername": "localhost", "skip-cert-verify": true,
                "alpn": ["h3"], "network": "xhttp", "xhttp-opts": {"path": "/xh", "mode": mode}
            }),
        );
        if mixed {
            node["xhttp-opts"]["download-settings"] = json!({
                "server": "127.0.0.1", "port": front.port, "tls": false, "alpn": ["h2"]
            });
        }
        let def = parse_proxy(node.as_object().unwrap(), &Capabilities::full()).unwrap();
        let outbound = build_outbound(
            &def,
            &BuildCtx::new(
                TrustStore::new(b"", vec![]),
                concord_common::Tasks::current(Default::default(), Default::default()),
            ),
        )
        .unwrap();
        let result = tcp_round_trip(&*outbound, &env(), echo).await;
        assert!(
            result.is_ok(),
            "{mode} mixed_h2={mixed}: {result:?}\n{}",
            std::fs::read_to_string(&peer.log).unwrap()
        );
        println!("xray-h3 {mode} mixed_h2={mixed}: ok");
        outbound.reset_sessions();
    }
}

fn mlkem768_keys(binary: &Path) -> (String, String) {
    let output = Command::new(binary).arg("mlkem768").output().unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    let field = |name: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(name))
            .unwrap()
            .trim()
            .to_string()
    };
    (field("Seed:"), field("Client:"))
}

fn start_reality(binary: &Path, dir: &Path, inbounds: &[(u16, String)]) -> Xray {
    let unlimited = vec![json!({}); inbounds.len()];
    start_reality_with(binary, dir, inbounds, &unlimited)
}

/// `limits` are more keys of `realitySettings`, one object for each inbound.
fn start_reality_with(
    binary: &Path,
    dir: &Path,
    inbounds: &[(u16, String)],
    limits: &[serde_json::Value],
) -> Xray {
    let certs = certs(dir);
    let cover = port_to_bind_later();
    let mut config = json!({
        "log": {"loglevel": "info"},
        "inbounds": [{
            "listen": "127.0.0.1", "port": cover, "protocol": "trojan",
            "settings": {"clients": [{"password": "cover"}]},
            "streamSettings": {"network": "raw", "security": "tls", "tlsSettings": {
                "certificates": [{"certificateFile": certs.cert, "keyFile": certs.key}]
            }}
        }],
        "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}],
    });
    for ((port, decryption), limits) in inbounds.iter().zip(limits) {
        let mut inbound = json!({
            "listen": "127.0.0.1", "port": port, "protocol": "vless",
            "settings": {
                "clients": [{"id": UUID, "flow": "xtls-rprx-vision"}],
                "decryption": decryption,
            },
            "streamSettings": {"network": "raw", "security": "reality", "realitySettings": {
                "dest": format!("127.0.0.1:{cover}"),
                "serverNames": ["localhost"],
                "privateKey": REALITY_PRIVATE,
                "shortIds": ["0123456789abcdef"],
            }}
        });
        let settings = inbound["streamSettings"]["realitySettings"]
            .as_object_mut()
            .unwrap();
        settings.extend(limits.as_object().unwrap().clone());
        config["inbounds"].as_array_mut().unwrap().push(inbound);
    }
    let path = dir.join("xray.json");
    std::fs::write(&path, serde_json::to_vec_pretty(&config).unwrap()).unwrap();
    let log = dir.join("xray.log");
    let out = std::fs::File::create(&log).unwrap();
    let child = Command::new(binary)
        .arg("run")
        .arg("-config")
        .arg(path)
        .stdout(Stdio::from(out.try_clone().unwrap()))
        .stderr(Stdio::from(out))
        .spawn()
        .unwrap();
    Xray { child, log }
}

async fn wait_reality(peer: &mut Xray, inbounds: &[(u16, String)]) {
    for _ in 0..100 {
        let log = std::fs::read_to_string(&peer.log).unwrap_or_default();
        if let Some(status) = peer.child.try_wait().unwrap() {
            panic!("Xray exited {status}: {log}");
        }
        if inbounds
            .iter()
            .all(|(port, _)| std::net::TcpStream::connect(("127.0.0.1", *port)).is_ok())
        {
            // Xray probes `dest` only after it listens, and a handshake that beats the probe
            // is held for five seconds.
            tokio::time::sleep(Duration::from_secs(3)).await;
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!(
        "Xray did not listen: {}",
        std::fs::read_to_string(&peer.log).unwrap()
    );
}

#[tokio::test]
#[ignore = "needs CONCORD_XRAY"]
async fn reality_browser_fingerprints_talk_to_xray() {
    let binary = PathBuf::from(concord_test_support::peer("CONCORD_XRAY"));
    let (seed, client) = mlkem768_keys(&binary);
    let inbounds = [
        (port_to_bind_later(), "none".to_string()),
        (
            port_to_bind_later(),
            format!("mlkem768x25519plus.random.600s.{seed}"),
        ),
    ];
    let encryptions = [
        String::new(),
        format!("mlkem768x25519plus.random.0rtt.{client}"),
    ];
    let dir = tempfile::tempdir().unwrap();
    let mut peer = start_reality(&binary, dir.path(), &inbounds);
    wait_reality(&mut peer, &inbounds).await;
    let echo = tcp_echo().await;
    let mut failures = Vec::new();
    for fingerprint in ["chrome", "firefox", "safari"] {
        for ((port, _), encryption) in inbounds.iter().zip(&encryptions) {
            let node = proxy(
                "xray-reality",
                "vless",
                *port,
                json!({
                    "uuid": UUID, "flow": "xtls-rprx-vision", "tls": true, "servername": "localhost",
                    "client-fingerprint": fingerprint, "encryption": encryption,
                    "reality-opts": {
                        "public-key": REALITY_PUBLIC, "short-id": "0123456789abcdef",
                    },
                }),
            );
            let def = parse_proxy(node.as_object().unwrap(), &Capabilities::full()).unwrap();
            let outbound = build_outbound(
                &def,
                &BuildCtx::new(
                    TrustStore::new(b"", vec![]),
                    concord_common::Tasks::current(Default::default(), Default::default()),
                ),
            )
            .unwrap();
            let case = format!("{fingerprint} encryption={}", !encryption.is_empty());
            match tcp_round_trip(&*outbound, &env(), echo).await {
                Ok(()) => println!("xray-reality {case}: ok"),
                Err(err) => failures.push(format!("{case}: {err}")),
            }
            outbound.reset_sessions();
        }
    }
    assert!(
        failures.is_empty(),
        "{}\n{}",
        failures.join("\n"),
        std::fs::read_to_string(&peer.log).unwrap()
    );
}

#[tokio::test]
#[ignore = "needs CONCORD_XRAY"]
async fn reality_client_versions_meet_the_limits_of_xray() {
    let binary = PathBuf::from(concord_test_support::peer("CONCORD_XRAY"));
    let limits = [
        json!({}),
        // What Xray v26.7.11 and v26.7.28 set by themselves.
        json!({"minClientVer": "26.3.27"}),
        json!({"maxClientVer": "25.12.31"}),
    ];
    let inbounds: Vec<_> = limits
        .iter()
        .map(|_| (port_to_bind_later(), "none".to_string()))
        .collect();
    let dir = tempfile::tempdir().unwrap();
    let mut peer = start_reality_with(&binary, dir.path(), &inbounds, &limits);
    wait_reality(&mut peer, &inbounds).await;
    let echo = tcp_echo().await;
    let mut failures = Vec::new();
    for (client_version, lets_in) in [
        (None, [true, true, false]),
        (Some("26.12.31"), [true, true, false]),
        (Some("1.8.2"), [true, false, true]),
    ] {
        for (((port, _), limits), lets_in) in inbounds.iter().zip(&limits).zip(lets_in) {
            let mut node = proxy(
                "xray-reality",
                "vless",
                *port,
                json!({
                    "uuid": UUID, "flow": "xtls-rprx-vision", "tls": true, "servername": "localhost",
                    "client-fingerprint": "chrome",
                    "reality-opts": {
                        "public-key": REALITY_PUBLIC, "short-id": "0123456789abcdef",
                        "support-x25519mlkem768": true,
                    },
                }),
            );
            if let Some(version) = client_version {
                node["reality-opts"]["client-version"] = json!(version);
            }
            let def = parse_proxy(node.as_object().unwrap(), &Capabilities::full()).unwrap();
            let outbound = build_outbound(
                &def,
                &BuildCtx::new(
                    TrustStore::new(b"", vec![]),
                    concord_common::Tasks::current(Default::default(), Default::default()),
                ),
            )
            .unwrap();
            let result = tcp_round_trip(&*outbound, &env(), echo).await;
            if result.is_ok() != lets_in {
                failures.push(format!("{client_version:?} at {limits}: {result:?}"));
            }
            outbound.reset_sessions();
        }
    }
    assert!(
        failures.is_empty(),
        "{}\n{}",
        failures.join("\n"),
        std::fs::read_to_string(&peer.log).unwrap()
    );
}
