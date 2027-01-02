#![deny(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

mod bitmap;
mod dispatcher;
mod error;
#[cfg(any(test, feature = "fuzzing"))]
pub mod fuzzing;
mod hpack;
mod hpack_tables;
mod http;
mod quic;
mod quic_crypto;
mod tls;

#[cfg(test)]
pub(crate) mod testdata;
#[cfg(test)]
pub(crate) mod testkit;

pub use concord_dns::{DomainMatch, IpMatch};
pub use dispatcher::{Dispatcher, DispatcherConfig, SniffTarget, SnifferEntry, SnifferKind};
pub(crate) use dispatcher::{MAX_SNIFF_BUFFER, QuicPlan};
pub(crate) use http::opens_http;
pub(crate) use quic::{QUIC_WAIT, QuicSniffer, SniffOutcome, opens_quic};
