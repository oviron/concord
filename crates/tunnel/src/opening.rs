use concord_common::FlowProtocol;
use concord_common::tls_wire::{HANDSHAKE_TYPE_CLIENT_HELLO, RECORD_TYPE_HANDSHAKE};
use tokio::sync::{Notify, SetOnce};

use crate::sniff::opens_http;

const STUN_HEADER_LEN: usize = 20;
const STUN_MAGIC_COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];

/// Joins the rules that ask what a TCP client opens with to the read that runs beside them.
#[derive(Debug, Default)]
pub(crate) struct Opening {
    asked: Notify,
    read: SetOnce<Option<FlowProtocol>>,
}

impl Opening {
    pub async fn ask(&self) -> Option<FlowProtocol> {
        self.asked.notify_one();
        *self.read.wait().await
    }

    pub async fn asked(&self) {
        self.asked.notified().await;
    }

    pub fn tell(&self, read: Option<FlowProtocol>) {
        let _ = self.read.set(read);
    }
}

/// `None` while `data` is too short to tell. `passed` is as [`opens_http`] has it.
pub(crate) fn of_stream(data: &[u8], passed: &mut usize) -> Option<FlowProtocol> {
    if opens_tls(data)? {
        return Some(FlowProtocol::Https);
    }
    Some(if opens_http(data, passed)? {
        FlowProtocol::Http
    } else {
        FlowProtocol::Other
    })
}

fn opens_tls(data: &[u8]) -> Option<bool> {
    let fits = |at: usize, want: u8| data.get(at).is_none_or(|byte| *byte == want);
    if fits(0, RECORD_TYPE_HANDSHAKE) && fits(1, 3) && fits(5, HANDSHAKE_TYPE_CLIENT_HELLO) {
        return (data.len() > 5).then_some(true);
    }
    Some(false)
}

pub(crate) fn of_datagram(data: &[u8], is_quic: bool) -> FlowProtocol {
    if is_quic {
        FlowProtocol::Quic
    } else if is_stun(data) {
        FlowProtocol::Stun
    } else {
        FlowProtocol::Other
    }
}

fn is_stun(data: &[u8]) -> bool {
    let Some(&[_, _, high, low, a, b, c, d]) = data.first_chunk() else {
        return false;
    };
    [a, b, c, d] == STUN_MAGIC_COOKIE
        && data.len() >= STUN_HEADER_LEN + usize::from(u16::from_be_bytes([high, low]))
}
