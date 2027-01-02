//! The public certificate of the node's own name. One task per node reads, orders and renews it,
//! and does none of that without the host's permit for that very name.

mod acme;
mod files;

use std::convert::Infallible;
use std::io;
use std::pin::pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use concord_common::mesh::{HttpsPermit, MeshHttpsFault, MeshHttpsState};
use concord_common::sync::lock;
use concord_tls::server::Certs;
use rustls_pki_types::CertificateDer;
use tokio::sync::{Notify, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep, timeout_at};
use tokio_util::sync::CancellationToken;

use self::acme::Http;
use self::files::{Files, Pair};
use super::{Control, Reach};
use crate::types::{IdentityEpoch, Install};

const CHECK_INTERVAL: Duration = Duration::from_secs(3600);
const ISSUE_TIMEOUT: Duration = Duration::from_secs(120);

/// What the host permits, and the wait the last failure calls for. Both outlive a node, so a
/// successor of the same name asks no sooner.
#[derive(Clone, Default)]
pub struct HttpsAccess {
    permit: watch::Sender<Option<HttpsPermit>>,
    failed: Arc<Mutex<Option<Failed>>>,
}

#[derive(Clone)]
struct Failed {
    name: Arc<str>,
    fault: MeshHttpsFault,
    not_before: SystemTime,
}

impl HttpsAccess {
    pub fn set(&self, permit: Option<HttpsPermit>) {
        self.permit.send_replace(permit);
    }

    pub fn permit(&self) -> Option<HttpsPermit> {
        self.permit.borrow().clone()
    }

    fn cooling(&self, name: &str, now: SystemTime) -> Option<Failed> {
        let failed = lock(&self.failed).clone();
        failed.filter(|failed| *failed.name == *name && failed.not_before > now)
    }
}

/// A certificate in use. A renewal changes what `certs` holds, never the object.
#[derive(Clone, Debug)]
pub struct Served {
    pub name: Arc<str>,
    pub certs: Arc<Certs>,
    /// Told of each connection, which may come after the timers slept through a date.
    pub used: Arc<Notify>,
}

/// `state` is that of the work alone: an old certificate stays in `served` while a new one is
/// ordered, or cannot be had.
#[derive(Clone, Debug, Default)]
pub struct Certificate {
    pub served: Option<Served>,
    pub state: MeshHttpsState,
}

struct Failure {
    fault: MeshHttpsFault,
    wait: Duration,
    why: String,
}

impl Failure {
    fn new(fault: MeshHttpsFault, why: impl ToString) -> Self {
        Self {
            fault,
            wait: Duration::ZERO,
            why: why.to_string(),
        }
    }

    fn unreachable(why: impl ToString) -> Self {
        Self::new(MeshHttpsFault::Unreachable, why)
    }

    fn storage(why: impl ToString) -> Self {
        Self::new(MeshHttpsFault::Storage, why)
    }
}

/// What the task works for. Any change to it drops the work under way.
#[derive(Clone, PartialEq, Eq)]
struct Goal {
    name: Arc<str>,
    epoch: IdentityEpoch,
    protected: bool,
}

struct Held {
    served: Served,
    leaf: CertificateDer<'static>,
    from: SystemTime,
    until: SystemTime,
    renew_at: Option<SystemTime>,
}

/// A write under way, which nothing can recall: the next work waits for it.
type Writing = Option<JoinHandle<()>>;

pub(super) struct CertTask {
    reach: Reach,
    access: HttpsAccess,
    install: watch::Receiver<Install>,
    report: watch::Sender<Certificate>,
    used: Arc<Notify>,
}

impl CertTask {
    pub(super) fn new(control: &Control, reach: Reach) -> Self {
        Self {
            access: reach.config.https.clone(),
            reach,
            install: control.install.subscribe(),
            report: control.certificate.clone(),
            used: Arc::default(),
        }
    }

    pub(super) async fn run(self, leave: CancellationToken) {
        let mut writing = None;
        loop {
            let goal = self.goal();
            let unprotected = goal.as_ref().is_some_and(|goal| !goal.protected);
            self.withdraw();
            self.show(if unprotected {
                let fault = MeshHttpsFault::Storage;
                MeshHttpsState::Failed { fault, retry_at: 0 }
            } else {
                MeshHttpsState::Idle
            });
            let work = async {
                match goal.as_ref().filter(|goal| goal.protected) {
                    Some(goal) => self.attend(goal, &mut writing).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                biased;
                () = leave.cancelled() => return,
                () = self.moved(goal.as_ref()) => {}
                never = work => match never {},
            }
        }
    }

    fn goal(&self) -> Option<Goal> {
        let permit = self.access.permit()?;
        let install = self.install.borrow();
        let name = install.map.as_ref()?.cert_name.as_ref()?;
        (permit.name == **name).then(|| Goal {
            name: name.clone(),
            epoch: install.epoch,
            protected: permit.protected,
        })
    }

    /// Returns once the goal is no longer `from`.
    async fn moved(&self, from: Option<&Goal>) {
        let mut permit = self.access.permit.subscribe();
        let mut install = self.install.clone();
        while self.goal().as_ref() == from {
            let permitted = permit.borrow().is_some();
            tokio::select! {
                Ok(()) = permit.changed() => {}
                Ok(()) = install.changed(), if permitted => {}
                else => std::future::pending().await,
            }
        }
    }

    async fn attend(&self, goal: &Goal, writing: &mut Writing) -> Infallible {
        let mut held: Option<Held> = None;
        loop {
            if let Some(under_way) = writing.as_mut() {
                let _ = under_way.await;
            }
            *writing = None;
            if held.as_ref().is_some_and(|held| held.until <= self.now()) {
                held = None;
                self.withdraw();
            }
            if held.is_none() {
                match self.read(goal).await {
                    Ok(kept) => held = kept.map(|pair| self.serve(goal, None, pair)),
                    Err(failure) => {
                        match self.access.cooling(&goal.name, self.now()) {
                            Some(failed) => self.show(failed.state()),
                            None => self.fail(goal, failure),
                        }
                        self.rest(goal, None).await;
                        continue;
                    }
                }
            }
            if let Some(held) = &mut held
                && held.renew_at.is_none()
            {
                held.renew_at = Some(self.renewal_time(held).await);
            }
            if !self.is_due(held.as_ref()) {
                self.show(MeshHttpsState::Idle);
            } else if let Some(failed) = self.access.cooling(&goal.name, self.now()) {
                self.show(failed.state());
            } else {
                self.show(MeshHttpsState::Issuing);
                match self.issue_meanwhile(goal, &mut held, writing).await {
                    Ok(pair) => {
                        tracing::info!("[Tailscale] got a certificate for {}", goal.name);
                        *lock(&self.access.failed) = None;
                        let mut next = self.serve(goal, held.take(), pair);
                        self.show(MeshHttpsState::Idle);
                        // A window already open must not have each new one replaced at once.
                        let at = self.renewal_time(&next).await;
                        next.renew_at = Some(at.max(self.now() + CHECK_INTERVAL));
                        held = Some(next);
                    }
                    Err(failure) => self.fail(goal, failure),
                }
            }
            self.rest(goal, held.as_ref()).await;
        }
    }

    fn now(&self) -> SystemTime {
        self.reach.env.trust().clock().now()
    }

    fn left(&self, until: SystemTime) -> Duration {
        until.duration_since(self.now()).unwrap_or_default()
    }

    fn is_due(&self, held: Option<&Held>) -> bool {
        let renewal = held.and_then(|held| held.renew_at);
        renewal.is_none_or(|at| at <= self.now())
    }

    fn show(&self, state: MeshHttpsState) {
        self.report.send_if_modified(|report| {
            let changed = report.state != state;
            report.state = state;
            changed
        });
    }

    fn withdraw(&self) {
        let withdrawn = |report: &mut Certificate| report.served.take().is_some();
        self.report.send_if_modified(withdrawn);
    }

    fn serve(&self, goal: &Goal, held: Option<Held>, pair: Pair) -> Held {
        let served = if let Some(held) = held {
            held.served.certs.adopt(&pair.certs);
            held.served
        } else {
            let served = Served {
                name: goal.name.clone(),
                certs: Arc::new(pair.certs),
                used: self.used.clone(),
            };
            let shown = Some(served.clone());
            self.report.send_modify(|report| report.served = shown);
            served
        };
        Held {
            served,
            leaf: pair.leaf,
            from: pair.from,
            until: pair.until,
            renew_at: None,
        }
    }

    fn fail(&self, goal: &Goal, failure: Failure) {
        let Failure { fault, wait, why } = failure;
        tracing::warn!("[Tailscale] no certificate for {}: {why}", goal.name);
        let failed = Failed {
            name: goal.name.clone(),
            fault,
            not_before: self.now() + wait.max(CHECK_INTERVAL),
        };
        self.show(failed.state());
        *lock(&self.access.failed) = Some(failed);
    }

    /// Until the next look: within the hour, when the certificate ends, or when a connection
    /// finds a date passed.
    async fn rest(&self, goal: &Goal, held: Option<&Held>) {
        let failed = self.access.cooling(&goal.name, self.now());
        let next = failed.map_or(CHECK_INTERVAL, |failed| self.left(failed.not_before));
        let ends = held.map_or(CHECK_INTERVAL, |held| self.left(held.until));
        let mut asleep = pin!(sleep(next.min(ends).min(CHECK_INTERVAL)));
        loop {
            tokio::select! {
                () = &mut asleep => return,
                () = self.used.notified() => {
                    let ended = held.is_some_and(|held| held.until <= self.now());
                    let cooling = || self.access.cooling(&goal.name, self.now()).is_some();
                    if ended || (self.is_due(held) && !cooling()) {
                        return;
                    }
                }
            }
        }
    }

    /// Orders a certificate, and takes the one held out of use if it ends first.
    async fn issue_meanwhile(
        &self,
        goal: &Goal,
        held: &mut Option<Held>,
        writing: &mut Writing,
    ) -> Result<Pair, Failure> {
        let previous = held.as_ref().map(|held| held.leaf.clone());
        let until = held.as_ref().map(|held| held.until);
        let deadline = Instant::now() + ISSUE_TIMEOUT;
        let issuing = timeout_at(deadline, self.issue(goal, previous, deadline, writing));
        let mut issuing = pin!(issuing);
        let ends = async {
            match until {
                Some(until) => sleep(self.left(until)).await,
                None => std::future::pending().await,
            }
        };
        let issued = tokio::select! {
            biased;
            () = ends => {
                *held = None;
                self.withdraw();
                issuing.await
            }
            issued = &mut issuing => issued,
        };
        issued.unwrap_or_else(|_| Err(Failure::unreachable("the order took too long")))
    }

    async fn issue(
        &self,
        goal: &Goal,
        previous: Option<CertificateDer<'static>>,
        deadline: Instant,
        writing: &mut Writing,
    ) -> Result<Pair, Failure> {
        let files = self.files();
        let account = {
            let files = files.clone();
            self.blocking(writing, move || files.account_key())
        };
        let account = account.await.map_err(Failure::storage)?;
        let ordered = self.order(&goal.name, account, previous.as_ref(), deadline);
        let ordered = ordered.await?;
        let trust = self.reach.env.trust().clone();
        let name = goal.name.clone();
        let checked = self.blocking(writing, move || {
            let pair = Pair::check(&name, &trust, &ordered.chain, &ordered.key)?;
            Ok((name, ordered, pair))
        });
        let (name, ordered, pair) = checked.await.map_err(Failure::unreachable)?;
        let stored = self.blocking(writing, move || files.store(&name, &ordered));
        stored.await.map_err(Failure::storage)?;
        Ok(pair)
    }

    fn files(&self) -> Files {
        Files::new(self.reach.config.clone())
    }

    async fn read(&self, goal: &Goal) -> Result<Option<Pair>, Failure> {
        let (files, name) = (self.files(), goal.name.clone());
        let trust = self.reach.env.trust().clone();
        let mut reading = None;
        let read = self.blocking(&mut reading, move || files.read(&name, &trust));
        read.await.map_err(Failure::storage)
    }

    async fn blocking<T: Send + 'static>(
        &self,
        writing: &mut Writing,
        work: impl FnOnce() -> io::Result<T> + Send + 'static,
    ) -> io::Result<T> {
        let (done, result) = oneshot::channel();
        *writing = Some(self.reach.tasks.spawn_blocking(move || {
            let _ = done.send(work());
        }));
        result
            .await
            .unwrap_or_else(|_| Err(io::ErrorKind::BrokenPipe.into()))
    }

    fn http(&self, deadline: Instant) -> Http {
        let Reach {
            env, connections, ..
        } = &self.reach;
        Http::new(env.clone(), connections.clone(), deadline)
    }
}

impl Failed {
    fn state(&self) -> MeshHttpsState {
        let at = self.not_before.duration_since(UNIX_EPOCH);
        let at = at.unwrap_or_default().as_millis();
        MeshHttpsState::Failed {
            fault: self.fault,
            retry_at: i64::try_from(at).unwrap_or(i64::MAX),
        }
    }
}
