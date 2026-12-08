//! D2D/1: independently implemented overlay framing, discovery and path policy.
//! Cryptography is the standard Noise framework, implemented by `snow`.
pub mod address;
pub mod carrier;
pub mod config;
pub mod control;
pub mod crypto;
pub mod frame;
pub mod path;
pub mod replay;
pub mod stun;

pub use ipnet::Ipv4Net;
pub const VERSION: u8 = 1;
pub const MTU: u16 = 1280;
pub const MAX_FRAME: usize = 2048;
pub const MAX_PEERS: usize = 128;
pub const MAX_CANDIDATES: usize = 24;
pub const QUEUE_DEPTH: usize = 256;
