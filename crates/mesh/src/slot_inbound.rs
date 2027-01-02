//! The ports a node's own addresses admit into the device's loopback. The committed table is
//! slot state, and only the stack of a `Ready` tunnel carries entries made from it.

use std::collections::BTreeSet;
use std::sync::{Arc, Weak};

use concord_common::FlowHandler;
use concord_common::mesh::InboundPorts;
use concord_proxy::stack::Retired;

use super::https::{HTTPS_PORT, HttpsSide};
use super::{SlotPhase, SlotState, TailnetSlot, TunnelState};
use crate::tunnel::Tunnel;

#[cfg(any(test, feature = "test-support"))]
#[path = "slot_inbound_active.rs"]
mod active;
#[cfg(test)]
#[path = "slot_inbound_tests.rs"]
mod tests;

/// A port table and the handler that takes what it admits.
#[derive(Clone)]
pub struct Inbound {
    pub ports: InboundPorts,
    pub own_ports: BTreeSet<u16>,
    pub handler: Arc<dyn FlowHandler>,
}

#[derive(Default)]
pub(super) struct Admission {
    committed: Option<Committed>,
    pub(super) https: HttpsSide,
}

struct Committed {
    ports: InboundPorts,
    own_ports: BTreeSet<u16>,
    /// Weak: the handler's runtime holds this slot through its outbound.
    handler: Weak<dyn FlowHandler>,
}

impl Admission {
    /// Puts the committed ports on the tunnel's stack, or with `open` unset takes them off it.
    /// The stack leaves a port that stays to its old handler, so 443 is taken off before it changes.
    fn admit(&mut self, tunnel: &Tunnel, open: bool) -> Retired {
        let Some(committed) = &self.committed else {
            return Retired::default();
        };
        let Some(handler) = committed.handler.upgrade() else {
            return Retired::default();
        };
        let mut ports = if open {
            committed.ports.clone()
        } else {
            InboundPorts::default()
        };
        let door = self.https.wanted(tunnel.stack_id(), &ports);
        let door = door.filter(|door| open && !committed.own_ports.contains(&door.to));
        let mut retired = Retired::default();
        let mut taker = handler;
        if self.https.open != door {
            let mut others = ports.clone();
            others.tcp.remove(&HTTPS_PORT);
            retired.merge(tunnel.stack.admit_inbound(&others, &taker));
            self.https.open = door.and_then(|door| {
                taker = door.front(&taker, &tunnel.tasks)?;
                Some(door)
            });
        }
        if self.https.open.is_some() {
            ports.tcp.insert(HTTPS_PORT);
        }
        retired.merge(tunnel.stack.admit_inbound(&ports, &taker));
        retired
    }
}

impl SlotState {
    fn ready(&self) -> Option<&Arc<Tunnel>> {
        match &self.phase {
            SlotPhase::Active {
                tunnel: TunnelState::Ready(tunnel),
                ..
            } => Some(tunnel),
            _ => None,
        }
    }

    pub(super) fn detach_ready(&mut self) -> Retired {
        match self.ready().cloned() {
            Some(tunnel) => self.inbound.admit(&tunnel, false),
            None => Retired::default(),
        }
    }

    /// Settles admission after the tunnel state moved away from `before`.
    pub(super) fn tunnel_moved(&mut self, before: Option<Arc<Tunnel>>) -> Retired {
        let now = self.ready().cloned();
        let mut retired = Retired::default();
        if let Some(old) = before
            && now.as_ref().is_none_or(|now| !Arc::ptr_eq(now, &old))
        {
            retired.merge(self.inbound.admit(&old, false));
        }
        if let Some(now) = now {
            retired.merge(self.inbound.admit(&now, true));
        }
        retired
    }

    fn commit_inbound(&mut self, next: Option<Inbound>) -> Retired {
        let mut retired = match next {
            Some(_) => Retired::default(),
            None => self.detach_ready(),
        };
        self.inbound.committed = next.map(|next| Committed {
            ports: next.ports,
            own_ports: next.own_ports,
            handler: Arc::downgrade(&next.handler),
        });
        retired.merge(self.tunnel_moved(None));
        retired
    }
}

impl TailnetSlot {
    /// Makes `next` the slot's port table, for the stack it has now and any it gets. Callers
    /// hold the mesh's commit right, which orders tables against each other and a logout.
    pub(crate) fn set_inbound(&self, next: Option<Inbound>) {
        let revoked = self.lock_state().commit_inbound(next);
        drop(revoked);
    }

    pub(crate) fn set_own_ports(&self, own_ports: BTreeSet<u16>) {
        self.change_https(|state| {
            if let Some(committed) = &mut state.inbound.committed {
                committed.own_ports = own_ports;
            }
        });
    }
}
