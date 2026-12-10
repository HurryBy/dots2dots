//! D2D/2: independently implemented overlay framing, discovery, clock sync, and path policy.
//! Cryptography is the standard Noise framework, implemented by `snow`.
pub mod address;
pub mod carrier;
pub mod config;
pub mod control;
pub mod crypto;
pub mod frame;
pub mod path;
pub mod punch_v2;
pub mod replay;
pub mod rendezvous;
pub mod stun;
pub mod timesync;

pub use ipnet::{Ipv4Net, Ipv6Net};
pub use url::Url;
pub const VERSION: u8 = 2;
pub const MTU: u16 = 1280;
pub const ETHERNET_MTU: usize = 1518;
pub const MAX_REASSEMBLED: usize = 1600;
pub const MAX_FRAME: usize = 2048;
pub const MAX_PEERS: usize = 128;
pub const MAX_CANDIDATES: usize = 24;
pub const QUEUE_DEPTH: usize = 256;
