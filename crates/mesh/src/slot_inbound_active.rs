use std::collections::BTreeSet;

use crate::slot::TailnetSlot;

impl TailnetSlot {
    pub(crate) fn own_ports(&self) -> Option<BTreeSet<u16>> {
        let state = self.lock_state();
        let committed = state.inbound.committed.as_ref();
        committed.map(|committed| committed.own_ports.clone())
    }
}
