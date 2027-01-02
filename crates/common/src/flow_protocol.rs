use crate::Network;

macro_rules! protocols {
    ($($protocol:ident $name:literal $network:ident),* $(,)?) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum FlowProtocol {
            $($protocol,)*
            /// Bytes that begin none of the others.
            Other,
        }

        impl FlowProtocol {
            const NAMED: &[FlowProtocol] = &[$(FlowProtocol::$protocol),*];

            pub const fn name(self) -> &'static str {
                match self {
                    $(FlowProtocol::$protocol => $name,)*
                    FlowProtocol::Other => "",
                }
            }

            pub const fn network(self) -> Option<Network> {
                match self {
                    $(FlowProtocol::$protocol => Some(Network::$network),)*
                    FlowProtocol::Other => None,
                }
            }
        }
    };
}

protocols! {
    Http "HTTP" Tcp,
    Https "HTTPS" Tcp,
    MtProto "MTProto" Tcp,
    Quic "QUIC" Udp,
    Stun "STUN" Udp,
    Dns "DNS" Tcp,
    Dot "DOT" Tcp,
    Doh "DOH" Tcp,
    Doh3 "DOH3" Udp,
    Doq "DOQ" Udp,
}

impl FlowProtocol {
    pub fn named(name: &str) -> Option<FlowProtocol> {
        let mut named = Self::NAMED.iter().copied();
        named.find(|protocol| protocol.name().eq_ignore_ascii_case(name))
    }

    pub fn is(self, asked: FlowProtocol) -> bool {
        use FlowProtocol::{Doh, Doh3, Doq, Dot, Https, Quic};
        self == asked || matches!((self, asked), (Doh | Dot, Https) | (Doh3 | Doq, Quic))
    }

    /// Only the core's own queries are any of the DNS ones, and `MTProto` is Surge's own proxy.
    pub fn is_read(self) -> bool {
        use FlowProtocol::{Http, Https, Quic, Stun};
        matches!(self, Http | Https | Quic | Stun)
    }
}
