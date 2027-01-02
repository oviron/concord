//! What goes to the certificate authority, and to the control server to prove the name to it.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use concord_common::Tasks;
use concord_common::mesh::MeshHttpsFault;
use concord_common::sync::lock;
use http::header::{HOST, LOCATION, RETRY_AFTER};
use http::uri::{Authority, PathAndQuery, Scheme};
use http::{HeaderValue, Request, Response, StatusCode, Uri};
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::body::Incoming;
use hyper::client::conn::http1;
use instant_acme::{
    Account, AuthorizationStatus, BodyWrapper, BytesResponse, CertificateIdentifier, ChallengeType,
    Error, HttpClient, Identifier, Key, LetsEncrypt, NewOrder, Order, OrderStatus, RetryPolicy,
};
use rcgen::{CertificateParams, DistinguishedName, KeyPair};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::Serialize;
use serde_json::{Map, Value};
use time::OffsetDateTime;
use tokio::time::{Instant, sleep, timeout, timeout_at};
use tokio_util::task::AbortOnDropHandle;
use ts_keys::NodePublicKey;

use super::files::Ordered;
use super::{CertTask, Failure, Held, ISSUE_TIMEOUT};
use crate::control::REQUEST_TIMEOUT;
use crate::control::connect::{asked_wait, connect, open_http, refused_with};
use crate::control::register::MAX_ANSWER_BYTES;
use crate::dns::device_txt;
use crate::types::{CAPABILITY_VERSION, Env, NodeError};
use crate::wire::keys;

const HTTPS_PORT: u16 = 443;
const SET_DNS_PATH: &str = "/machine/set-dns";
const RATE_LIMITED: &str = "urn:ietf:params:acme:error:rateLimited";
const BAD_NONCE: &str = "urn:ietf:params:acme:error:badNonce";
const MAX_RESPONSE_BYTES: usize = 1 << 20;
const RENEWAL_INFO_TIMEOUT: Duration = Duration::from_secs(5);
const TXT_TIMEOUT: Duration = Duration::from_millis(500);
const POLL_INTERVAL: Duration = Duration::from_secs(1);
const RETRY_PAUSE_MAX: Duration = Duration::from_secs(10);
const RETRY_JITTER: Duration = Duration::from_secs(1);

/// How the last request ended.
#[derive(Clone, Copy, Default)]
struct Answer {
    status: Option<StatusCode>,
    /// Of a refusal alone: an order still being worked on names a wait as well.
    wait: Option<Duration>,
    leaves_out_replaces: bool,
}

/// Not a function: the compiler does not find the futures of an `AsyncFnMut` to be `Send`.
macro_rules! step {
    ($http:expr, $what:literal, $take:expr) => {{
        let mut retries = 0;
        loop {
            match timeout_at($http.deadline, $take).await {
                Ok(Ok(done)) => break done,
                Ok(Err(err)) => $http.rest($what, err, &mut retries).await?,
                Err(_) => return Err(Failure::unreachable(concat!($what, " took too long"))),
            }
        }
    }};
}

struct Link {
    to: Authority,
    sender: http1::SendRequest<BodyWrapper<Bytes>>,
    _driver: AbortOnDropHandle<()>,
}

/// One connection, dialled as those to the control server are and closed with the last clone.
#[derive(Clone)]
pub(super) struct Http {
    env: Arc<dyn Env>,
    tasks: Tasks,
    deadline: Instant,
    last: Arc<Mutex<Answer>>,
    link: Arc<Mutex<Option<Link>>>,
}

impl Http {
    pub(super) fn new(env: Arc<dyn Env>, tasks: Tasks, deadline: Instant) -> Self {
        Self {
            env,
            tasks,
            deadline,
            last: Arc::default(),
            link: Arc::default(),
        }
    }

    async fn rest(&self, what: &str, err: Error, retries: &mut u32) -> Result<(), Failure> {
        let failure = self.failure(what, &err);
        let Some(pause) = self.pause(&err, *retries) else {
            return Err(failure);
        };
        tracing::debug!("[Tailscale] again in {pause:?}: {}", failure.why);
        sleep(pause).await;
        *retries += 1;
        Ok(())
    }

    /// As Go's ACME client waits, but `None` at once where the time left is too short.
    fn pause(&self, err: &Error, retries: u32) -> Option<Duration> {
        let jitter = RETRY_JITTER.mul_f64(rand::random_range(0.0..1.0));
        let pause = match lock(&self.last).wait {
            Some(asked) => asked + jitter,
            None => Duration::from_secs(2u64.saturating_pow(retries))
                .saturating_add(jitter)
                .min(RETRY_PAUSE_MAX),
        };
        (self.is_passing(err) && Instant::now() + pause < self.deadline).then_some(pause)
    }

    fn is_passing(&self, err: &Error) -> bool {
        let status = lock(&self.last).status.unwrap_or_default();
        status.is_server_error()
            || status == StatusCode::TOO_MANY_REQUESTS
            || matches!(err, Error::Api(problem) if problem.r#type.as_deref() == Some(BAD_NONCE))
    }

    /// Sends a request twice only where Go's `shouldRetryRequest` does: on a kept connection that
    /// closed before any of it was written, or that failed under one that only reads.
    async fn exchange(
        &self,
        mut request: Request<BodyWrapper<Bytes>>,
        stage: &mut &'static str,
    ) -> io::Result<Response<Bytes>> {
        let to = std::mem::take(request.uri_mut());
        let authority = to
            .authority()
            .filter(|_| to.scheme() == Some(&Scheme::HTTPS));
        let authority = authority.ok_or(io::ErrorKind::InvalidInput)?;
        let port = authority.port_u16().unwrap_or(HTTPS_PORT);
        let host = HeaderValue::from_str(authority.as_str()).map_err(io::Error::other)?;
        request.headers_mut().insert(HOST, host);
        let path = to.path_and_query().cloned();
        *request.uri_mut() = Uri::from(path.unwrap_or(PathAndQuery::from_static("/")));
        let kept = lock(&self.link).take();
        if let Some(mut link) = kept.filter(|link| link.to == *authority)
            && link.sender.ready().await.is_ok()
        {
            let (head, body) = request.into_parts();
            let reads = head.method.is_safe();
            let again = reads.then(|| Request::from_parts(head.clone(), BodyWrapper::default()));
            let sent = link
                .sender
                .try_send_request(Request::from_parts(head, body));
            match sent.await {
                Ok(response) => return self.read(link, response).await,
                Err(mut err) => match err.take_message().or(again) {
                    Some(unsent) => request = unsent,
                    None => return Err(io::Error::other(err.into_error())),
                },
            }
        }
        *stage = "connecting to";
        let stream = connect(&*self.env, authority.host(), port, true).await?;
        let (sender, driver) = open_http(stream, &self.tasks).await?;
        let mut link = Link {
            to: authority.clone(),
            sender,
            _driver: driver,
        };
        *stage = "asking";
        let response = link.sender.send_request(request).await;
        self.read(link, response.map_err(io::Error::other)?).await
    }

    async fn read(&self, link: Link, response: Response<Incoming>) -> io::Result<Response<Bytes>> {
        let (head, body) = response.into_parts();
        let body = Limited::new(body, MAX_RESPONSE_BYTES).collect().await;
        let body = body.map_err(io::Error::other)?.to_bytes();
        *lock(&self.link) = Some(link);
        Ok(Response::from_parts(head, body))
    }

    /// Whether an order failed for the certificate it names, and not for naming another in return.
    fn turned_down(&self, err: &Error) -> bool {
        let Answer {
            status,
            wait,
            leaves_out_replaces,
        } = *lock(&self.last);
        match err {
            Error::Unsupported(_) => true,
            Error::Other(_) => leaves_out_replaces,
            _ => {
                status.is_some_and(|status| status.is_client_error())
                    && wait.is_none()
                    && !self.is_limited(err)
                    && !self.is_passing(err)
            }
        }
    }

    fn is_limited(&self, err: &Error) -> bool {
        let kind = match err {
            Error::Api(problem) => problem.r#type.as_deref(),
            _ => None,
        };
        kind == Some(RATE_LIMITED) || lock(&self.last).status == Some(StatusCode::TOO_MANY_REQUESTS)
    }

    /// Names the kind of a refusal and not its text, which may quote the record, as serde's may.
    fn failure(&self, what: &str, err: &Error) -> Failure {
        let Answer { status, wait, .. } = *lock(&self.last);
        let why = match err {
            Error::Api(problem) => {
                let kind = problem.r#type.as_deref().unwrap_or("no reason given");
                format!("the certificate authority refused: {kind}")
            }
            Error::Json(_) => {
                let status = status.unwrap_or_default();
                format!("the certificate authority's answer, {status}, is unreadable")
            }
            other => other.to_string(),
        };
        let fault = match self.is_limited(err) {
            true => MeshHttpsFault::RateLimited,
            false => MeshHttpsFault::Unreachable,
        };
        Failure {
            wait: wait.unwrap_or_default(),
            ..Failure::new(fault, format!("{what}: {why}"))
        }
    }
}

impl HttpClient for Http {
    fn request(
        &self,
        request: Request<BodyWrapper<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, Error>> + Send>> {
        let http = self.clone();
        Box::pin(async move {
            *lock(&http.last) = Answer::default();
            let host = request.uri().host().unwrap_or_default().to_owned();
            let mut stage = "asking";
            let response = timeout(REQUEST_TIMEOUT, http.exchange(request, &mut stage)).await;
            let response = response.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));
            let named = |err| Error::Other(format!("{stage} {host}: {err}").into());
            let mut response = response.map_err(named)?;
            let status = response.status();
            let asked = response.headers().get(RETRY_AFTER);
            let asked =
                asked.and_then(|value| asked_wait(value.to_str().ok()?, OffsetDateTime::now_utc()));
            if let Some(wait) = asked {
                // `instant-acme` adds the header to the time now, which panics where it overflows.
                let wait = HeaderValue::from(wait.as_secs());
                response.headers_mut().insert(RETRY_AFTER, wait);
            }
            let refused = status.is_client_error() || status.is_server_error();
            *lock(&http.last) = Answer {
                status: Some(status),
                wait: asked.filter(|_| refused),
                leaves_out_replaces: leaves_out_replaces(&response),
            };
            Ok(response.map(Full::new).into())
        })
    }
}

fn leaves_out_replaces(answer: &Response<Bytes>) -> bool {
    let place = answer.headers().get(LOCATION);
    let order = serde_json::from_slice::<Map<String, Value>>(answer.body());
    answer.status().is_success()
        && place.is_some_and(|place| place.to_str().is_ok())
        && order.is_ok_and(|order| order.get("replaces").is_none_or(Value::is_null))
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct SetDns<'a> {
    version: u16,
    #[serde(serialize_with = "keys::text")]
    node_key: NodePublicKey,
    name: &'a str,
    r#type: &'static str,
    value: &'a str,
}

impl CertTask {
    pub(super) async fn order(
        &self,
        name: &str,
        account: PrivatePkcs8KeyDer<'static>,
        mut previous: Option<&CertificateDer<'static>>,
        deadline: Instant,
    ) -> Result<Ordered, Failure> {
        let http = self.http(deadline);
        Key::from_pkcs8_der(account.clone_key()).map_err(Failure::storage)?;
        let (account, _) = step!(http, "opening the account", async {
            let signer = Key::from_pkcs8_der(account.clone_key())?;
            let key = (signer, PrivateKeyDer::Pkcs8(account.clone_key()));
            Account::builder_with_http(Box::new(http.clone()))
                .create_from_key(key, LetsEncrypt::Production.url().to_owned())
                .await
        });
        let mut order = step!(
            http,
            "placing the order",
            place(&account, &http, name, &mut previous)
        );
        step!(http, "reading what to prove", async {
            let mut proofs = order.authorizations();
            while let Some(proof) = proofs.next().await {
                proof?;
            }
            Ok::<_, Error>(())
        });
        let mut proofs = order.authorizations();
        while let Some(proof) = proofs.next().await {
            let mut proof = proof.map_err(Failure::unreachable)?;
            if proof.status == AuthorizationStatus::Valid {
                continue;
            }
            let challenge = proof.challenge(ChallengeType::Dns01);
            let mut challenge =
                challenge.ok_or_else(|| Failure::unreachable("no DNS challenge was offered"))?;
            let value = challenge.key_authorization().dns_value();
            self.publish_txt(name, &value).await?;
            step!(http, "offering the proof", challenge.set_ready());
        }
        let polls = RetryPolicy::new()
            .initial_delay(POLL_INTERVAL)
            .backoff(1.0)
            .timeout(ISSUE_TIMEOUT);
        let status = step!(http, "waiting for the proof", order.poll_ready(&polls));
        if status != OrderStatus::Ready {
            return Err(Failure::unreachable("the name was not proven"));
        }
        let (key, request) = signing_request(name).map_err(Failure::unreachable)?;
        step!(
            http,
            "asking for the certificate",
            order.finalize_csr(&request)
        );
        let chain = step!(
            http,
            "waiting for the certificate",
            order.poll_certificate(&polls)
        );
        Ok(Ordered { chain, key })
    }

    /// Has the control server answer the authority's question for `name` with `value`.
    async fn publish_txt(&self, name: &str, value: &str) -> Result<(), Failure> {
        let record = format!("_acme-challenge.{name}");
        let map = self.install.borrow().map.clone();
        let map = map.ok_or_else(|| Failure::unreachable("the node left its network"))?;
        let in_tailnet = |ip| map.reaches(ip);
        let looked_up = device_txt(&*self.reach.env, &in_tailnet, &record);
        if let Ok(Some(known)) = timeout(TXT_TIMEOUT, looked_up).await
            && known.iter().any(|known| known == value)
        {
            return Ok(());
        }
        let request = SetDns {
            version: CAPABILITY_VERSION,
            node_key: map.key.public,
            name: &record,
            r#type: "TXT",
            value,
        };
        let asked = async {
            let session = self.reach.open().await?;
            session.call(SET_DNS_PATH, &request, MAX_ANSWER_BYTES).await
        };
        let answer = asked.await.map_err(|err| set_dns_failure(&err))?;
        let read = serde_json::from_slice::<Map<String, Value>>(&answer);
        read.map_err(|_| Failure::unreachable("unreadable answer to set-dns"))?;
        Ok(())
    }

    /// A random moment of the window the authority suggests, else two thirds into the lifetime.
    pub(super) async fn renewal_time(&self, held: &Held) -> SystemTime {
        let http = self.http(Instant::now() + RENEWAL_INFO_TIMEOUT);
        let window = async {
            let info = step!(http, "asking when to renew", async {
                let (_, der) = Key::generate_pkcs8()?;
                let account = Account::builder_with_http(Box::new(http.clone()))
                    .from_parts(String::new(), der, LetsEncrypt::Production.url().to_owned())
                    .await?;
                let id = CertificateIdentifier::try_from(&held.leaf);
                let id = id.map_err(|_| Error::Str("certificate identifier"))?;
                account.renewal_info(&id).await
            });
            Ok(info.0.suggested_window)
        };
        match window.await {
            Ok(window) if window.start < window.end => {
                let length = Duration::try_from(window.end - window.start).unwrap_or_default();
                return SystemTime::from(window.start)
                    + length.mul_f64(rand::random_range(0.0..1.0));
            }
            Ok(_) => tracing::debug!("[Tailscale] the renewal window is empty"),
            Err(Failure { why, .. }) => tracing::debug!("[Tailscale] no renewal window: {why}"),
        }
        let lifetime = held.until.duration_since(held.from).unwrap_or_default();
        held.from + lifetime * 2 / 3
    }
}

/// Names the certificate that is replaced, which rate limits favour, and orders without it once
/// more where the authority or its client will not have that.
/// Clears `previous` where it orders without it, for the retry to do the same.
async fn place(
    account: &Account,
    http: &Http,
    name: &str,
    previous: &mut Option<&CertificateDer<'static>>,
) -> Result<Order, Error> {
    let names = [Identifier::Dns(name.to_owned())];
    if let Some(id) = previous.and_then(|leaf| CertificateIdentifier::try_from(leaf).ok()) {
        let renewal = NewOrder::new(&names).replaces(id);
        match account.new_order(&renewal).await {
            Err(err) if http.turned_down(&err) => {
                tracing::debug!("[Tailscale] ordering without naming the old certificate");
                *previous = None;
            }
            placed => return placed,
        }
    }
    account.new_order(&NewOrder::new(&names)).await
}

fn signing_request(name: &str) -> Result<(String, Vec<u8>), rcgen::Error> {
    let key = KeyPair::generate()?;
    let mut params = CertificateParams::new([name.to_owned()])?;
    params.distinguished_name = DistinguishedName::new();
    let request = params.serialize_request(&key)?;
    Ok((key.serialize_pem(), request.der().to_vec()))
}

fn set_dns_failure(err: &NodeError) -> Failure {
    let Some(status) = refused_with(err) else {
        return Failure::unreachable(format!("set-dns at the control server: {err}"));
    };
    let fault = match status {
        StatusCode::NOT_FOUND | StatusCode::NOT_IMPLEMENTED => MeshHttpsFault::Unsupported,
        StatusCode::TOO_MANY_REQUESTS => MeshHttpsFault::RateLimited,
        _ => MeshHttpsFault::Unreachable,
    };
    Failure::new(
        fault,
        format!("the control server answered set-dns with {status}"),
    )
}
