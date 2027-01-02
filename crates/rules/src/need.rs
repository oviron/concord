use concord_common::{FlowProtocol, Network};

use crate::program::RuleRef;

/// What only a real connection carries and a condition asked for in a trial run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Need {
    Process,
    Source,
    Inbound,
    Http,
    /// What the client sends first.
    Opening,
    Script,
}

impl Need {
    const ALL: [Need; 6] = [
        Need::Process,
        Need::Source,
        Need::Inbound,
        Need::Http,
        Need::Opening,
        Need::Script,
    ];
}

/// What a list's rules read of a flow that it does not carry from its start.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Reads {
    /// URL-REGEX or USER-AGENT reads the HTTP request.
    pub(crate) http: bool,
    /// The networks over which PROTOCOL reads what the client sends first, by [`network_bit`].
    pub(crate) opening: u8,
}

impl Reads {
    pub(crate) fn protocol(&mut self, asked: FlowProtocol) {
        if let Some(network) = asked.network().filter(|_| asked.is_read()) {
            self.opening |= network_bit(network);
        }
    }
}

pub(crate) fn network_bit(network: Network) -> u8 {
    1 << network as u8
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Needs(u8);

impl Needs {
    pub(crate) fn add(&mut self, need: Need) {
        self.0 |= 1 << need as u8;
    }

    pub(crate) fn merge(&mut self, other: Needs) {
        self.0 |= other.0;
    }

    pub(crate) fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub(crate) fn list(self) -> Vec<Need> {
        let held = |need: &Need| self.0 & (1 << *need as u8) != 0;
        Need::ALL.into_iter().filter(held).collect()
    }
}

/// A rule a trial run passed over without knowing whether it holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Undecided {
    pub rule: RuleRef,
    pub needs: Vec<Need>,
}
