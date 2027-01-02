use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use concord_common::addr::unmap;
use concord_common::intercept::ModuleName;
use concord_common::{DnsMode, Host};
use tokio::io::{AsyncRead, ReadBuf};
use tokio::time::{Instant, timeout_at};

use super::error::SniffError;
use super::http::HttpSniffer;
use super::quic::{Configured as QuicConfigured, QuicSniffer};
use super::tls::TlsSniffer;
use super::{DomainMatch, IpMatch};

/// Bounds the per-connection read-ahead: it covers the HTTP/2 preface and
/// several default-sized frames while keeping lengths read from untrusted
/// headers bounded.
pub(crate) const MAX_SNIFF_BUFFER: usize = 64 * 1024;
const READ_CHUNK: usize = 4096;
const SNIFF_WAIT: Duration = Duration::from_secs(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SnifferKind {
    Tls,
    Http,
    Quic,
}

impl SnifferKind {
    fn default_port(self) -> u16 {
        match self {
            SnifferKind::Tls | SnifferKind::Quic => 443,
            SnifferKind::Http => 80,
        }
    }
}

#[derive(Clone, Debug)]
pub struct SnifferEntry {
    pub kind: SnifferKind,
    /// Inclusive ranges; empty means the protocol default.
    pub ports: Vec<(u16, u16)>,
    pub override_dest: bool,
}

#[derive(Default)]
pub struct DispatcherConfig {
    pub enable: bool,
    /// Order-free: the dispatcher tries them as TLS, HTTP, QUIC.
    pub sniffers: Vec<SnifferEntry>,
    pub force_domain: Vec<Arc<dyn DomainMatch>>,
    pub skip_domain: Vec<Arc<dyn DomainMatch>>,
    pub skip_src: Vec<Arc<dyn IpMatch>>,
    pub skip_dst: Vec<Arc<dyn IpMatch>>,
    pub force_dns_mapping: bool,
    pub parse_pure_ip: bool,
}

/// The parts of the connection metadata a sniffer reads and rewrites.
pub struct SniffTarget<'a> {
    pub host: &'a mut Option<Host>,
    pub dst_ip: &'a mut Option<IpAddr>,
    pub src_ip: IpAddr,
    pub dst_port: u16,
    pub dns_mode: &'a mut Option<DnsMode>,
    pub sniff_host: &'a mut Option<Host>,
    pub module_name: &'a mut ModuleName,
}

impl SniffTarget<'_> {
    fn wants_module_name(&self, kind: SnifferKind) -> bool {
        *self.module_name == ModuleName::Wanted && self.dst_port == kind.default_port()
    }

    pub(super) fn name_for_modules(&mut self, host: &ValidatedHost) {
        if *self.module_name != ModuleName::Unread {
            *self.module_name = ModuleName::Read(Host::from(host.as_str()));
        }
    }

    fn host_str(&self) -> &str {
        self.host.as_deref().unwrap_or_default()
    }
}

pub(super) trait DataSniffer: Send + Sync {
    /// A [`SniffError::NeedAtLeast`] asks for a longer prefix; any other error
    /// rejects the connection for this protocol.
    fn sniff(&self, data: &[u8]) -> Result<String, SniffError>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum DestOverride {
    KeepOriginal,
    ReplaceHost,
}

impl DestOverride {
    fn from_bool(override_dest: bool) -> Self {
        if override_dest {
            Self::ReplaceHost
        } else {
            Self::KeepOriginal
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ValidatedHost(String);

impl ValidatedHost {
    pub(super) fn parse(host: String) -> Option<Self> {
        is_valid_sniff_host(&host).then_some(Self(host))
    }

    pub(super) fn as_str(&self) -> &str {
        &self.0
    }
}

struct Configured {
    kind: SnifferKind,
    ports: Vec<(u16, u16)>,
    override_dest: DestOverride,
    /// `None` for QUIC, which reads datagrams.
    stream: Option<Box<dyn DataSniffer>>,
}

impl Configured {
    fn supports_port(&self, port: u16) -> bool {
        self.ports
            .iter()
            .any(|&(low, high)| low <= port && port <= high)
    }
}

#[derive(Default)]
pub(super) struct Policy {
    force_domain: Vec<Arc<dyn DomainMatch>>,
    skip_domain: Vec<Arc<dyn DomainMatch>>,
    skip_src: Vec<Arc<dyn IpMatch>>,
    skip_dst: Vec<Arc<dyn IpMatch>>,
    force_dns_mapping: bool,
    parse_pure_ip: bool,
}

impl Policy {
    fn sniffs(&self, target: &SniffTarget<'_>) -> bool {
        if let Some(ip) = (*target.dst_ip).map(unmap)
            && self.skip_dst.iter().any(|m| m.matches(ip))
        {
            return false;
        }
        if self
            .skip_src
            .iter()
            .any(|m| m.matches(unmap(target.src_ip)))
        {
            return false;
        }
        let host = target.host_str();
        self.force_domain.iter().any(|m| m.matches(host))
            || (host.is_empty() && self.parse_pure_ip)
            || (*target.dns_mode == Some(DnsMode::RedirHost) && self.force_dns_mapping)
    }

    pub(super) fn is_skipped_domain(&self, host: &ValidatedHost) -> bool {
        self.skip_domain.iter().any(|m| m.matches(host.as_str()))
    }

    #[cfg(any(test, feature = "fuzzing"))]
    pub(super) fn permissive() -> Arc<Policy> {
        Arc::new(Policy {
            force_domain: Vec::new(),
            skip_domain: Vec::new(),
            skip_src: Vec::new(),
            skip_dst: Vec::new(),
            force_dns_mapping: false,
            parse_pure_ip: true,
        })
    }
}

pub(super) fn replace_domain(
    target: &mut SniffTarget<'_>,
    host: &ValidatedHost,
    override_dest: DestOverride,
) {
    let host = host.as_str();
    *target.sniff_host = Some(Host::from(host));
    if override_dest == DestOverride::ReplaceHost {
        tracing::debug!(
            from = target.host_str(),
            to = host,
            "[Sniffer] sniff success, replace domain"
        );
        *target.host = Some(Host::from(host));
        *target.dst_ip = None;
    }
    *target.dns_mode = Some(DnsMode::Normal);
}

fn is_valid_sniff_host(host: &str) -> bool {
    host != "." && is_domain_name(host)
}

/// Go's `net.isDomainName`.
pub(super) fn is_domain_name(s: &str) -> bool {
    if s == "." {
        return true;
    }
    let bytes = s.as_bytes();
    let len = bytes.len();
    if len == 0 || len > 254 || len == 254 && bytes.last() != Some(&b'.') {
        return false;
    }

    let mut last = b'.';
    let mut non_numeric = false;
    let mut part_len = 0usize;
    for &c in bytes {
        match c {
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
                non_numeric = true;
                part_len += 1;
            }
            b'0'..=b'9' => part_len += 1,
            b'-' => {
                if last == b'.' {
                    return false;
                }
                part_len += 1;
                non_numeric = true;
            }
            b'.' => {
                if last == b'.' || last == b'-' || part_len > 63 || part_len == 0 {
                    return false;
                }
                part_len = 0;
            }
            _ => return false,
        }
        last = c;
    }
    last != b'-' && part_len <= 63 && non_numeric
}

const MODULE_SNIFFERS: [(SnifferKind, &dyn DataSniffer); 2] = [
    (SnifferKind::Tls, &TlsSniffer),
    (SnifferKind::Http, &HttpSniffer),
];

struct Candidate<'a> {
    kind: SnifferKind,
    sniffer: &'a dyn DataSniffer,
    /// What the profile does with the name, `None` when only modules read it.
    own: Option<DestOverride>,
    modules: bool,
    /// The shortest buffer another parse can do more with.
    want: usize,
}

/// A read the profile and modules share, with a result for each.
#[derive(Default)]
struct Reading<'a> {
    candidates: Vec<Candidate<'a>>,
    own: Option<(ValidatedHost, DestOverride)>,
    modules: Option<ValidatedHost>,
}

impl Reading<'_> {
    /// The shortest buffer it can do more with.
    fn parse(&mut self, data: &[u8]) -> Option<usize> {
        let Reading {
            candidates,
            own,
            modules,
        } = self;
        let wanted = |one: &Candidate<'_>, own: bool, modules: bool| {
            one.own.is_some() && !own || one.modules && !modules
        };
        candidates.retain_mut(|current| {
            if !wanted(current, own.is_some(), modules.is_some()) {
                return false;
            }
            if current.want > data.len() {
                return true;
            }
            match current.sniffer.sniff(data) {
                Ok(host) => {
                    if let Some(host) = ValidatedHost::parse(host) {
                        if let Some(override_dest) = current.own {
                            if current.modules {
                                modules.get_or_insert_with(|| host.clone());
                            }
                            own.get_or_insert((host, override_dest));
                        } else {
                            modules.get_or_insert(host);
                        }
                    }
                    false
                }
                // Only a request beyond this snapshot can make progress.
                Err(SniffError::NeedAtLeast(length)) if length > data.len() => {
                    current.want = length;
                    true
                }
                Err(_) => false,
            }
        });
        candidates.retain(|one| wanted(one, own.is_some(), modules.is_some()));
        candidates.iter().map(|one| one.want).min()
    }
}

pub(crate) struct QuicPlan(QuicConfigured);

impl QuicPlan {
    pub(crate) fn is_for_modules_alone(&self) -> bool {
        self.0.is_none()
    }

    pub(crate) fn into_sniffer(self) -> Box<QuicSniffer> {
        Box::new(QuicSniffer::new(self.0))
    }
}

pub struct Dispatcher {
    enable: bool,
    sniffers: Vec<Configured>,
    policy: Arc<Policy>,
}

impl Dispatcher {
    pub fn new(config: DispatcherConfig) -> Self {
        let mut sniffers = Vec::new();
        for kind in [SnifferKind::Tls, SnifferKind::Http, SnifferKind::Quic] {
            let Some(entry) = config.sniffers.iter().rfind(|e| e.kind == kind) else {
                continue;
            };
            let ports = if entry.ports.is_empty() {
                vec![(kind.default_port(), kind.default_port())]
            } else {
                entry
                    .ports
                    .iter()
                    .map(|&(a, b)| (a.min(b), a.max(b)))
                    .collect()
            };
            let stream: Option<Box<dyn DataSniffer>> = match kind {
                SnifferKind::Tls => Some(Box::new(TlsSniffer)),
                SnifferKind::Http => Some(Box::new(HttpSniffer)),
                SnifferKind::Quic => None,
            };
            sniffers.push(Configured {
                kind,
                ports,
                override_dest: DestOverride::from_bool(entry.override_dest),
                stream,
            });
        }

        Dispatcher {
            enable: config.enable,
            sniffers,
            policy: Arc::new(Policy {
                force_domain: config.force_domain,
                skip_domain: config.skip_domain,
                skip_src: config.skip_src,
                skip_dst: config.skip_dst,
                force_dns_mapping: config.force_dns_mapping,
                parse_pure_ip: config.parse_pure_ip,
            }),
        }
    }

    fn tcp_candidates(&self, dst_port: u16) -> impl Iterator<Item = Candidate<'_>> {
        self.sniffers
            .iter()
            .filter(move |c| self.enable && c.supports_port(dst_port))
            .filter_map(|c| {
                Some(Candidate {
                    kind: c.kind,
                    sniffer: c.stream.as_deref()?,
                    own: Some(c.override_dest),
                    modules: false,
                    want: 1,
                })
            })
    }

    /// Reads ahead from `stream` into `head` (at most 64 KiB) and writes a
    /// sniffed domain to `target`. The caller replays `head` afterwards, also
    /// when this returns false.
    pub async fn sniff_tcp<S: AsyncRead + Unpin>(
        &self,
        stream: &mut S,
        head: &mut Vec<u8>,
        target: &mut SniffTarget<'_>,
    ) -> bool {
        let port = target.dst_port;
        let mut reading = Reading::default();
        if self.tcp_candidates(port).next().is_some() && self.policy.sniffs(target) {
            reading.candidates.extend(self.tcp_candidates(port));
        }
        let for_profile = !reading.candidates.is_empty();
        let for_modules = MODULE_SNIFFERS
            .into_iter()
            .find(|(kind, _)| target.wants_module_name(*kind));
        if let Some((kind, sniffer)) = for_modules {
            match reading.candidates.iter_mut().find(|own| own.kind == kind) {
                Some(own) => own.modules = true,
                None => reading.candidates.push(Candidate {
                    kind,
                    sniffer,
                    own: None,
                    modules: true,
                    want: 1,
                }),
            }
        }
        if reading.candidates.is_empty() {
            return false;
        }

        let read = self.sniff_domain(stream, head, &mut reading).await;

        let named = match reading.own {
            Some((host, _)) if self.policy.is_skipped_domain(&host) => {
                tracing::debug!(host = host.as_str(), "[Sniffer] skip sni");
                false
            }
            Some((host, override_dest)) => {
                replace_domain(target, &host, override_dest);
                true
            }
            None if for_profile => {
                let err = read.err().unwrap_or(SniffError::AllFailed);
                let (ip, port) = (*target.dst_ip, target.dst_port);
                tracing::debug!(?ip, port, %err, "[Sniffer] all sniffing failed");
                false
            }
            None => false,
        };
        match reading.modules {
            Some(host) if !named => target.name_for_modules(&host),
            None if for_modules.is_some() => *target.module_name = ModuleName::Missing,
            _ => {}
        }
        named
    }

    /// Evaluates sniffing policy and port eligibility outside NAT locks; call
    /// [`QuicPlan::into_sniffer`] only for the winning `Vacant` flow without re-invoking matchers.
    pub(crate) fn plan_udp(&self, target: &SniffTarget<'_>) -> Option<QuicPlan> {
        let configured = self
            .sniffers
            .iter()
            .filter(|_| self.enable)
            .find(|c| c.kind == SnifferKind::Quic && c.supports_port(target.dst_port))
            .filter(|_| self.policy.sniffs(target))
            .map(|quic| (self.policy.clone(), quic.override_dest));
        (configured.is_some() || target.wants_module_name(SnifferKind::Quic))
            .then_some(QuicPlan(configured))
    }

    async fn sniff_domain<S: AsyncRead + Unpin>(
        &self,
        stream: &mut S,
        head: &mut Vec<u8>,
        reading: &mut Reading<'_>,
    ) -> Result<(), SniffError> {
        let deadline = Instant::now() + SNIFF_WAIT;
        let mut want = 1;
        let mut target = 1;
        loop {
            if want > MAX_SNIFF_BUFFER && want > head.len() {
                return Err(SniffError::BufferFull);
            }
            let open = peek(stream, head, want, target, deadline).await?;

            let data = head.as_slice();
            let Some(next_want) = reading.parse(data) else {
                return Ok(());
            };
            // What is left needs more, and a stream that ended or failed is not read again.
            if !open {
                return Err(SniffError::Read);
            }
            want = next_want;
            // While bytes keep arriving, parse again only once the buffer has doubled.
            target = want
                .max(data.len().saturating_mul(2))
                .min(MAX_SNIFF_BUFFER.max(want));
        }
    }
}

/// Reads until `head` holds at least `want` bytes, then takes what is ready up to `target`
/// without blocking, so a burst is parsed once and a stalled peer still resolves at `want`.
/// False when the stream ended or failed behind the bytes taken.
async fn peek<S: AsyncRead + Unpin>(
    stream: &mut S,
    head: &mut Vec<u8>,
    want: usize,
    target: usize,
    deadline: Instant,
) -> Result<bool, SniffError> {
    let limit = target.min(MAX_SNIFF_BUFFER);
    let mut filled = head.len();
    let read = std::future::poll_fn(|cx| {
        loop {
            let end = if filled < want {
                filled
                    + (want - filled)
                        .max(READ_CHUNK)
                        .min(MAX_SNIFF_BUFFER.saturating_sub(filled))
            } else if filled < limit {
                limit
            } else {
                return Poll::Ready(true);
            };
            head.resize(end, 0);
            let mut buf = ReadBuf::new(head.get_mut(filled..).unwrap_or_default());
            match Pin::new(&mut *stream).poll_read(cx, &mut buf) {
                Poll::Ready(Ok(())) if !buf.filled().is_empty() => filled += buf.filled().len(),
                Poll::Ready(_) => return Poll::Ready(false),
                Poll::Pending if filled < want => return Poll::Pending,
                Poll::Pending => return Poll::Ready(true),
            }
        }
    });
    // A deadline leaves what was read in `head`, which the caller replays.
    let open = timeout_at(deadline, read).await;
    head.truncate(filled);
    match open {
        Ok(open) if filled >= want => Ok(open),
        _ => Err(SniffError::Read),
    }
}

#[cfg(test)]
#[path = "dispatcher_tests.rs"]
mod tests;
