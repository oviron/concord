use super::*;

const PIN: &str = "sha256-raw:0000000000000000000000000000000000000000000000000000000000000000";

/// Whether the certificate of `cert.test` will do for `node`.
async fn accepted(env: &TestEnv, server: &TlsServer, node: &RelayNode) -> bool {
    let (near, far) = tokio::io::duplex(1 << 16);
    let (secured, _) = tokio::join!(
        secure(env.trust(), Box::new(near), node),
        server.accept(far)
    );
    secured.is_ok()
}

fn at(host: &str, cert_name: &str) -> RelayNode {
    RelayNode {
        host: host.into(),
        ..node(0, cert_name.into())
    }
}

#[tokio::test]
async fn a_relay_at_an_address_may_show_a_trusted_certificate_for_any_name() {
    let (server, pem) = tls_server();
    let (trusting, strict) = (TestEnv::trusting(&pem), TestEnv::new());
    for (env, host, cert_name, good) in [
        (&trusting, "127.0.0.1", "", true),
        (&trusting, "::1", "", true),
        (&strict, "127.0.0.1", "", false),
        (&trusting, "127.0.0.1", "127.0.0.1", false),
        (&trusting, "127.0.0.1", "other.test", false),
        (&trusting, "localhost", "", false),
    ] {
        let got = accepted(env, &server, &at(host, cert_name)).await;
        assert_eq!(got, good, "{host} {cert_name:?}");
    }
}

#[tokio::test]
async fn an_insecure_relay_may_show_any_certificate_unless_one_is_named() {
    let (server, _) = tls_server();
    let env = TestEnv::new();
    for (cert_name, insecure, good) in [
        ("", true, true),
        ("localhost", true, true),
        ("other.test", true, false),
        (PIN, true, false),
        ("", false, false),
    ] {
        let node = RelayNode {
            insecure,
            ..at("localhost", cert_name)
        };
        let got = accepted(&env, &server, &node).await;
        assert_eq!(got, good, "{cert_name:?} {insecure}");
    }
}
