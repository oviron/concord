//! HTTPS on port 443 of the node's own addresses, for the loopback port the user agreed to. It is
//! open only while a certificate for the agreed name is in use, and never takes plain text.

use std::sync::Arc;

use concord_common::mesh::{HttpsPermit, InboundPorts, MeshHttpsState};
use concord_common::serve::HANDSHAKE_TIMEOUT;
use concord_common::{
    Address, BoxStream, FlowHandler, FlowMeta, Tasks, UdpAssoc, UdpFlow, UdpPayload, UdpReply,
};
use concord_tailscale::{Certificate, Served};
use concord_tls::server::{ClientAuth, ServerOptions, TlsServer};
use tokio_util::sync::CancellationToken;

use super::{SlotState, TailnetSlot, bump_watch};

pub(super) const HTTPS_PORT: u16 = 443;

#[derive(Default)]
pub(super) struct HttpsSide {
    permit: Option<HttpsPermit>,
    pub(super) certificate: Certificate,
    pub(super) open: Option<Door>,
}

#[derive(Clone)]
pub(super) struct Door {
    /// The stack it is open on: a new one has no port 443 yet.
    stack_id: u64,
    pub(super) to: u16,
    served: Served,
}

impl PartialEq for Door {
    fn eq(&self, other: &Self) -> bool {
        (self.stack_id, self.to) == (other.stack_id, other.to)
            && Arc::ptr_eq(&self.served.certs, &other.served.certs)
    }
}

impl HttpsSide {
    /// `ports` are those open to peers anyway; one of the user's own on 443 stays as it is.
    pub(super) fn wanted(&self, stack_id: u64, ports: &InboundPorts) -> Option<Door> {
        let permit = self.permit.as_ref()?;
        let served = self.certificate.served.as_ref()?;
        let usable = *served.name == *permit.name && served.certs.is_live();
        (usable && !ports.tcp.contains(&HTTPS_PORT)).then(|| Door {
            stack_id,
            to: permit.to,
            served: served.clone(),
        })
    }

    pub(super) fn state(&self) -> MeshHttpsState {
        match &self.open {
            Some(door) if door.served.certs.is_live() => MeshHttpsState::Ready,
            _ => self.certificate.state,
        }
    }
}

impl Door {
    pub(super) fn front(
        &self,
        inner: &Arc<dyn FlowHandler>,
        tasks: &Tasks,
    ) -> Option<Arc<dyn FlowHandler>> {
        let tls = TlsServer::new(&ServerOptions {
            certs: self.served.certs.clone(),
            client_auth: ClientAuth::None,
            client_ca_pem: None,
            alpn: vec![b"http/1.1".to_vec()],
        });
        let tls = tls
            .inspect_err(|err| tracing::warn!("[Tailscale] HTTPS cannot open: {err}"))
            .ok()?;
        Some(Arc::new(Front {
            door: self.clone(),
            tls,
            inner: inner.clone(),
            tasks: tasks.clone(),
        }))
    }
}

struct Front {
    door: Door,
    tls: TlsServer,
    inner: Arc<dyn FlowHandler>,
    tasks: Tasks,
}

impl FlowHandler for Front {
    fn handle_tcp(&self, meta: FlowMeta, stream: BoxStream) {
        self.inner.handle_tcp(meta, stream);
    }

    fn handle_udp(&self, flow: UdpFlow<'_>, payload: UdpPayload<'_>, reply: &Arc<dyn UdpReply>) {
        self.inner.handle_udp(flow, payload, reply);
    }

    fn handle_tcp_fixed(&self, mut meta: FlowMeta, stream: BoxStream, scope: CancellationToken) {
        match &mut meta.dst {
            Address::Socket(dst) if dst.port() == HTTPS_PORT => dst.set_port(self.door.to),
            _ => return self.inner.handle_tcp_fixed(meta, stream, scope),
        }
        self.door.served.used.notify_one();
        let (tls, inner) = (self.tls.clone(), self.inner.clone());
        self.tasks.spawn(async move {
            let shaking = tokio::time::timeout(HANDSHAKE_TIMEOUT, tls.accept(stream));
            let shaken = scope.run_until_cancelled(shaking).await;
            match shaken {
                Some(Ok(Ok(stream))) => inner.handle_tcp_fixed(meta, Box::new(stream), scope),
                Some(Ok(Err(err))) => {
                    tracing::debug!("[Tailscale] a TLS handshake failed: {err}");
                }
                Some(Err(_)) | None => {}
            }
        });
    }

    fn open_udp_assoc_fixed(&self) -> Option<Arc<dyn UdpAssoc>> {
        self.inner.open_udp_assoc_fixed()
    }
}

impl TailnetSlot {
    /// Closes HTTPS before it returns, unless `permit` allows what is open.
    pub(crate) fn permit_https(&self, permit: Option<HttpsPermit>) {
        self.change_https(|state| state.inbound.https.permit = permit);
    }

    pub(crate) fn set_certificate(&self, generation: u64, certificate: Certificate) {
        self.change_https(|state| {
            if state.is_active_gen(generation) {
                state.inbound.https.certificate = certificate;
            }
        });
    }

    pub(super) fn change_https(&self, change: impl FnOnce(&mut SlotState)) {
        let revoked = {
            let mut state = self.lock_state();
            change(&mut state);
            state.tunnel_moved(None)
        };
        drop(revoked);
        bump_watch(&self.0.events);
    }
}
