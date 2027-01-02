//! A certificate authority: Let's Encrypt's protocol for one name an order, whose proof it takes
//! on trust.

use std::collections::HashSet;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use concord_common::sync::lock;
use concord_tls::server::{Certs, ClientAuth, ServerOptions, TlsServer};
use http::{HeaderValue, StatusCode, header};
use http_body_util::{BodyExt as _, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose,
    PKCS_ECDSA_P256_SHA256, PublicKeyData, SignatureAlgorithm,
};
use serde_json::{Value, json};
use time::OffsetDateTime;
use tokio::sync::watch;
use x509_parser::prelude::{FromDer as _, X509CertificationRequest};

use super::{Owner, Scope, accept, bind, until_changed};
use crate::control::Served;

pub const CA_HOST: &str = "acme-v02.api.letsencrypt.org";

/// A certificate for `name` that no client trusts, in use for `left`.
pub fn served(name: &str, left: Duration) -> Served {
    let made = rcgen::generate_simple_self_signed(vec![name.to_owned()]).expect("a certificate");
    let (chain, key) = (made.cert.pem(), made.signing_key.serialize_pem());
    let until = SystemTime::now() + left;
    let certs = Certs::until(chain.as_bytes(), key.as_bytes(), until);
    Served {
        name: name.into(),
        certs: Arc::new(certs.expect("the certificate just made")),
        used: Arc::default(),
    }
}

/// The P-256 key a request asks a certificate for.
struct Asked(Vec<u8>);

impl PublicKeyData for Asked {
    fn der_bytes(&self) -> &[u8] {
        &self.0
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_ECDSA_P256_SHA256
    }
}

struct Order {
    name: String,
    replaces: Value,
    proven: bool,
    chain: Option<String>,
}

pub enum Manner {
    Steady,
    Closing,
    /// Takes an order and closes the connection without an answer.
    HangingUp,
    Silent,
    Garbling,
    /// Leaves `replaces` out of its answers, and is out of service once for an order without it.
    LeavingOutReplaces(bool),
    NamingAnother,
    /// Leaves out where the order is as well as `replaces`.
    LeavingOutLocation,
    NamingEndlessWaits,
    /// Answers the first request for each path that it is out of service, in no ACME form.
    Faltering(HashSet<String>),
}

#[derive(Default)]
struct Link {
    asked: Vec<String>,
    closed: bool,
}

struct Inner {
    manner: Manner,
    accounts: usize,
    requests: usize,
    orders: Vec<Order>,
    refusal: Option<(StatusCode, Duration)>,
    days: i64,
}

struct State {
    issuer: Issuer<'static, KeyPair>,
    inner: Mutex<Inner>,
    links: watch::Sender<Vec<Link>>,
}

type Answer = Response<Full<Bytes>>;

fn answer(status: StatusCode, body: impl Into<Bytes>) -> Answer {
    let mut answer = Response::new(Full::new(body.into()));
    *answer.status_mut() = status;
    answer
}

fn at(path: &str) -> String {
    format!("https://{CA_HOST}/{path}")
}

fn located(path: &str, body: &Value) -> Answer {
    let mut answer = answer(StatusCode::CREATED, body.to_string());
    let location = HeaderValue::from_str(&at(path)).expect("a location");
    answer.headers_mut().insert(header::LOCATION, location);
    answer
}

/// What a signed request carries, `null` when it only reads.
fn payload(body: &[u8]) -> Value {
    let signed: Value = serde_json::from_slice(body).unwrap_or_default();
    let payload = signed["payload"].as_str().unwrap_or_default();
    let payload = URL_SAFE_NO_PAD.decode(payload).expect("base64url");
    serde_json::from_slice(&payload).unwrap_or_default()
}

impl Order {
    fn told(&self, number: usize) -> Value {
        let status = match (&self.chain, self.proven) {
            (Some(_), _) => "valid",
            (None, true) => "ready",
            (None, false) => "pending",
        };
        json!({
            "status": status,
            "replaces": self.replaces,
            "authorizations": [at(&format!("proof/{number}"))],
            "finalize": at(&format!("finalize/{number}")),
            "certificate": self.chain.as_ref().map(|_| at(&format!("certificate/{number}"))),
        })
    }

    fn challenge(&self, number: usize) -> Value {
        json!({
            "type": "dns-01",
            "url": at(&format!("challenge/{number}")),
            "token": format!("token-{number}"),
            "status": if self.proven { "valid" } else { "pending" },
        })
    }
}

impl State {
    fn answer(&self, path: &str, asked: &Value) -> Answer {
        let mut inner = lock(&self.inner);
        let path = path.trim_start_matches('/');
        let (what, number) = path.split_once('/').unwrap_or((path, ""));
        match what {
            "directory" => {
                let directory = json!({
                    "newNonce": at("nonce"),
                    "newAccount": at("account"),
                    "newOrder": at("order"),
                    "renewalInfo": at("renewal"),
                });
                return answer(StatusCode::OK, directory.to_string());
            }
            "nonce" => return answer(StatusCode::OK, ""),
            "account" => {
                inner.accounts += 1;
                return located("account/1", &json!({ "status": "valid" }));
            }
            "order" if number.is_empty() => return inner.place(asked),
            _ => {}
        }
        let days = inner.days;
        let Ok(number) = number.parse::<usize>() else {
            return answer(StatusCode::NOT_FOUND, "{}");
        };
        let Some(order) = inner.orders.get_mut(number) else {
            return answer(StatusCode::NOT_FOUND, "{}");
        };
        let told = match what {
            "order" => order.told(number),
            "proof" => json!({
                "identifier": { "type": "dns", "value": order.name },
                "status": if order.proven { "valid" } else { "pending" },
                "challenges": [order.challenge(number)],
            }),
            "challenge" => {
                order.proven = true;
                order.challenge(number)
            }
            "finalize" => {
                let request = asked["csr"].as_str().expect("a signing request");
                order.chain = Some(self.sign(&order.name, request, days));
                order.told(number)
            }
            "certificate" => {
                return answer(StatusCode::OK, order.chain.clone().unwrap_or_default());
            }
            _ => return answer(StatusCode::NOT_FOUND, "{}"),
        };
        answer(StatusCode::OK, told.to_string())
    }

    fn sign(&self, name: &str, request: &str, days: i64) -> String {
        let request = URL_SAFE_NO_PAD.decode(request).expect("base64url");
        let (_, request) = X509CertificationRequest::from_der(&request).expect("a request");
        let key = &request.certification_request_info.subject_pki;
        let key = Asked(key.subject_public_key.data.to_vec());
        let mut params = CertificateParams::new(vec![name.to_owned()]).expect("a name");
        params.use_authority_key_identifier_extension = true;
        let now = OffsetDateTime::now_utc();
        params.not_before = now - time::Duration::HOUR;
        params.not_after = now + time::Duration::days(days);
        let signed = params.signed_by(&key, &self.issuer);
        signed.expect("a certificate").pem()
    }
}

impl Inner {
    fn place(&mut self, asked: &Value) -> Answer {
        self.requests += 1;
        if let Some((status, wait)) = self.refusal {
            let kind = match status {
                StatusCode::TOO_MANY_REQUESTS => "rateLimited",
                _ => "serverInternal",
            };
            let problem = json!({
                "type": format!("urn:ietf:params:acme:error:{kind}"),
                "status": status.as_u16(),
            });
            let mut answer = answer(status, problem.to_string());
            let wait = HeaderValue::from(wait.as_secs());
            answer.headers_mut().insert(header::RETRY_AFTER, wait);
            return answer;
        }
        let name = asked["identifiers"][0]["value"].as_str().expect("a name");
        let order = Order {
            name: name.to_owned(),
            replaces: match self.manner {
                Manner::LeavingOutReplaces(_) | Manner::LeavingOutLocation => Value::Null,
                Manner::NamingAnother => "AAAA.AAAA".into(),
                _ => asked["replaces"].clone(),
            },
            proven: false,
            chain: None,
        };
        let number = self.orders.len();
        let told = order.told(number);
        self.orders.push(order);
        located(&format!("order/{number}"), &told)
    }
}

async fn respond(state: Arc<State>, link: usize, request: Request<Incoming>) -> io::Result<Answer> {
    let path = request.uri().path().to_owned();
    let body = request.into_body().collect().await;
    let body = body.map(|body| body.to_bytes()).unwrap_or_default();
    state
        .links
        .send_modify(|links| links[link].asked.push(path.clone()));
    let orders = path == "/order";
    let falters = match &mut lock(&state.inner).manner {
        Manner::Faltering(met) => met.insert(path.clone()),
        Manner::LeavingOutReplaces(once) if orders && payload(&body)["replaces"].is_null() => {
            std::mem::take(once)
        }
        _ => false,
    };
    if falters {
        let mut answer = answer(StatusCode::SERVICE_UNAVAILABLE, "<html></html>");
        let now = HeaderValue::from_static("0");
        answer.headers_mut().insert(header::RETRY_AFTER, now);
        return Ok(answer);
    }
    if orders && matches!(lock(&state.inner).manner, Manner::Silent) {
        std::future::pending::<()>().await;
    }
    let mut answer = state.answer(&path, &payload(&body));
    if orders && matches!(lock(&state.inner).manner, Manner::HangingUp) {
        return Err(io::ErrorKind::ConnectionReset.into());
    }
    if orders && matches!(lock(&state.inner).manner, Manner::Garbling) {
        *answer.body_mut() = Full::default();
    }
    if orders && matches!(lock(&state.inner).manner, Manner::LeavingOutLocation) {
        answer.headers_mut().remove(header::LOCATION);
    }
    if matches!(lock(&state.inner).manner, Manner::NamingEndlessWaits) {
        let wait = HeaderValue::from(u64::MAX);
        answer.headers_mut().insert(header::RETRY_AFTER, wait);
    }
    let closing = matches!(lock(&state.inner).manner, Manner::Closing);
    if closing {
        let close = HeaderValue::from_static("close");
        answer.headers_mut().insert(header::CONNECTION, close);
    }
    let nonce = HeaderValue::from_static("nonce");
    answer.headers_mut().insert("replay-nonce", nonce);
    Ok(answer)
}

pub struct FakeCa {
    state: Arc<State>,
    addr: SocketAddr,
    root: String,
    _owner: Owner,
}

impl FakeCa {
    pub async fn start() -> Self {
        let mut params = CertificateParams::new(Vec::<String>::new()).expect("no names");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        params.distinguished_name.push(DnType::CommonName, "fake");
        let key = KeyPair::generate().expect("a key");
        let root = params.self_signed(&key).expect("a root").pem();
        let issuer = Issuer::new(params, key);

        let own = CertificateParams::new(vec![CA_HOST.to_owned()]).expect("a name");
        let key = KeyPair::generate().expect("a key");
        let chain = own.signed_by(&key, &issuer).expect("a certificate").pem();
        let certs = Certs::new(chain.as_bytes(), key.serialize_pem().as_bytes());
        let tls = TlsServer::new(&ServerOptions {
            certs: Arc::new(certs.expect("the certificate just made")),
            client_auth: ClientAuth::None,
            client_ca_pem: None,
            alpn: Vec::new(),
        })
        .expect("a TLS server");

        let state = Arc::new(State {
            issuer,
            links: watch::Sender::default(),
            inner: Mutex::new(Inner {
                manner: Manner::Steady,
                accounts: 0,
                requests: 0,
                orders: Vec::new(),
                refusal: None,
                days: 90,
            }),
        });
        let (listener, addr) = bind().await;
        let scope = Scope::new();
        let (serving, connections) = (state.clone(), scope.child());
        accept(&scope, listener, move |stream| {
            let (state, tls) = (serving.clone(), tls.clone());
            let link = state.links.borrow().len();
            state.links.send_modify(|links| links.push(Link::default()));
            connections.spawn(async move {
                let Ok(stream) = tls.accept(stream).await else {
                    return;
                };
                let asked = state.clone();
                let service = service_fn(move |request| respond(asked.clone(), link, request));
                // The client hanging up is the usual end.
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
                state.links.send_modify(|links| links[link].closed = true);
            });
        });
        Self {
            state,
            addr,
            root,
            _owner: Owner(scope),
        }
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// The certificate it signs with, in PEM.
    pub fn root(&self) -> &str {
        &self.root
    }

    pub fn set_manner(&self, manner: Manner) {
        lock(&self.state.inner).manner = manner;
    }

    pub fn asked(&self) -> Vec<Vec<String>> {
        let links = self.state.links.borrow();
        links.iter().map(|link| link.asked.clone()).collect()
    }

    pub async fn until_asked(&self, path: &str) {
        let asked = || self.asked().iter().flatten().any(|asked| asked == path);
        until_changed(&self.state.links, asked).await;
    }

    pub async fn until_closed(&self) {
        let closed = || self.state.links.borrow().iter().all(|link| link.closed);
        until_changed(&self.state.links, closed).await;
    }

    /// How often an account was asked for.
    pub fn accounts(&self) -> usize {
        lock(&self.state.inner).accounts
    }

    /// How often a certificate was asked for, whatever came of it.
    pub fn requests(&self) -> usize {
        lock(&self.state.inner).requests
    }

    /// Turns orders down from now on, asking for `wait` before the next.
    pub fn limit(&self, wait: Option<Duration>) {
        let refusal = wait.map(|wait| (StatusCode::TOO_MANY_REQUESTS, wait));
        lock(&self.state.inner).refusal = refusal;
    }

    /// Answers orders from now on that it is out of service for `wait`.
    pub fn close_for(&self, wait: Duration) {
        lock(&self.state.inner).refusal = Some((StatusCode::SERVICE_UNAVAILABLE, wait));
    }

    /// How many days from now the next certificates end.
    pub fn set_days(&self, days: i64) {
        lock(&self.state.inner).days = days;
    }
}
