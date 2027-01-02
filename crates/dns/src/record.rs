use std::sync::atomic::Ordering;
use std::time::{Instant, SystemTime};

use concord_common::sync::AtomicU64;
use concord_common::{CoreEvent, DnsRecord, EventSink, Initiator};
use hickory_proto::op::{Message, Query};

use crate::msg;

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn logged() -> bool {
    tracing::enabled!(tracing::Level::DEBUG)
}

pub(crate) fn observed(events: &dyn EventSink) -> bool {
    events.enabled() || logged()
}

fn one_line(text: &str) -> String {
    text.replace('\r', "\\r").replace('\n', "\\n")
}

pub(crate) struct Trace {
    pub query: Query,
    pub initiator: Initiator,
    pub start: Instant,
    pub started_at: SystemTime,
}

impl Trace {
    pub(crate) fn new(query: &Query, initiator: Initiator) -> Self {
        Trace {
            query: query.clone(),
            initiator,
            start: Instant::now(),
            started_at: SystemTime::now(),
        }
    }

    pub(crate) fn emit(
        &self,
        events: &dyn EventSink,
        outcome: Result<&Message, &std::io::Error>,
        upstream: &str,
        cached: bool,
    ) -> Option<u64> {
        // Given even when no record is wanted: connections name the queries behind them by it.
        let id = events
            .enabled()
            .then(|| NEXT_ID.fetch_add(1, Ordering::Relaxed));
        let wanted = id.filter(|_| events.wants_dns());
        let logged = logged();
        if wanted.is_none() && !logged {
            return id;
        }
        let mut domain = self.query.name.to_ascii();
        if domain.ends_with('.') {
            domain.pop();
        }
        let timed_out = matches!(outcome, Err(err) if err.kind() == std::io::ErrorKind::TimedOut);
        let qtype = msg::qtype_name(self.query.query_type);
        let (answers, rcode, error): (Vec<String>, _, _) = match outcome {
            Ok(message) => (
                message.answers.iter().map(msg::answer_text).collect(),
                msg::rcode_name(message.metadata.response_code),
                String::new(),
            ),
            Err(err) => (Vec::new(), String::new(), err.to_string()),
        };
        let delay_ms = i64::try_from(self.start.elapsed().as_millis()).unwrap_or(i64::MAX);
        if logged {
            if outcome.is_ok() {
                let hit = if cached { "cache hit " } else { "" };
                let data = one_line(&answers.join(" "));
                tracing::debug!(
                    "[DNS] {hit}{domain} --> [{data}] {qtype} {rcode} from {upstream} ({delay_ms}ms)"
                );
            } else {
                let timeout = if timed_out { "timeout, " } else { "" };
                let error = one_line(&error);
                tracing::debug!(
                    "[DNS] resolve {domain} {qtype} error: {timeout}{error} ({delay_ms}ms)"
                );
            }
        }
        if let Some(id) = wanted {
            events.publish(CoreEvent::Dns(DnsRecord {
                id,
                domain,
                qtype,
                initiator: self.initiator,
                upstream: upstream.to_string(),
                cached,
                answers,
                rcode,
                error,
                timed_out,
                delay_ms,
                time: self.started_at,
            }));
        }
        id
    }
}
