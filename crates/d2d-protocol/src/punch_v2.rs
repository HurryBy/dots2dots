//! D2D/2 unified cross-platform hole-punching control plane & probe framing.
//! All messages travel inside authenticated E2E Noise transport frames.
use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};

/// Noise transport payload tag for D2D/2 JSON-encoded punch control messages.
pub const PUNCH_V2_CONTROL_TAG: u8 = 16;
/// Noise transport payload tag for D2D/2 compact binary punch probes.
pub const PUNCH_V2_PROBE_TAG: u8 = 17;

pub const MAX_WINDOWS_PER_PROPOSAL: usize = 16;
pub const MAX_SAMPLES_PER_REPORT: usize = 96;
pub const MAX_BLADES_PER_REPORT: usize = 16;
pub const MAX_PBA_BLOCKS_PER_REPORT: usize = 32;

pub const PROBE_V2_WIRE_LEN: usize = 29;
pub const PROBE_V2_PING: u8 = 0;
pub const PROBE_V2_PONG: u8 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
#[serde(rename_all = "snake_case")]
pub enum PunchStrategy {
    DirectFast = 0,
    ConeAndEasySym = 1,
    DualWanBracket = 2,
    EasySymAndHashed = 3,
    HardSymBirthday = 4,
    TcpSuite = 5,
    LongTailSweep = 6,
}

impl PunchStrategy {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::DirectFast),
            1 => Some(Self::ConeAndEasySym),
            2 => Some(Self::DualWanBracket),
            3 => Some(Self::EasySymAndHashed),
            4 => Some(Self::HardSymBirthday),
            5 => Some(Self::TcpSuite),
            6 => Some(Self::LongTailSweep),
            _ => None,
        }
    }

    pub fn label_zh(self) -> &'static str {
        match self {
            Self::DirectFast => "直连快速通道",
            Self::ConeAndEasySym => "同步锥形/轻对称打洞",
            Self::DualWanBracket => "双 WAN / 4-Blade 夹逼打洞",
            Self::EasySymAndHashed => "多队列/步进对称打洞",
            Self::HardSymBirthday => "同步生日攻击打洞",
            Self::TcpSuite => "同步 TCP 全套件打洞",
            Self::LongTailSweep => "长尾全策略轮巡",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PunchRole {
    DirectBoth,
    ConeSniper,
    SymmetricTarget,
    EasySymPeer,
    BirthdayPeer,
    TcpOpener,
    TcpDialer,
    TcpSimultaneous,
    TcpBirthday,
    LongTailSniper,
    LongTailTarget,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PunchCapability {
    pub protocol_version: u8,
    pub has_ipv4: bool,
    pub has_ipv6: bool,
    pub wan_ips: Vec<IpAddr>,
    pub mapping: String,
    pub filtering: String,
    pub port_mode: String,
    pub step: i16,
    pub drift_per_sec: u16,
    pub blades: Vec<IpAddr>,
    pub pba_blocks: Vec<(u16, u16)>,
    pub observed_ttl: u8,
    pub turbo_mode: bool,
    pub relay_rtt_ms: u32,
    pub clock_uncertainty_ms: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PunchWindow {
    pub window_id: u16,
    pub strategy: PunchStrategy,
    /// Role for the coordinator (larger NodeId).
    pub coordinator_role: PunchRole,
    /// Role for the participant (smaller NodeId).
    pub participant_role: PunchRole,
    /// Start offset from `epoch_start_ms` in milliseconds.
    pub start_offset_ms: u64,
    /// Total duration of this window in milliseconds.
    pub duration_ms: u64,
    /// Sub-window reserved at the start for Symmetric warmup + STUN_after bracket reporting.
    pub warmup_ms: u64,
    /// Safe send rate cap in packets/second for this window.
    pub pps_cap: u32,
    /// Socket pool budget for this window.
    pub socket_budget: u16,
    /// Which WAN index on the Cone/Dual-WAN peer this window exclusively targets (0 = WAN1, 1 = WAN2, etc.).
    pub target_wan_index: u8,
    /// Packets sent per candidate port (2 for lossy cellular / high-drift links).
    pub repeat_per_port: u8,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PunchV2Msg {
    Capability(PunchCapability),
    ScheduleProposal {
        session_id: u64,
        seq: u32,
        seed: u64,
        /// Absolute relay clock timestamp (ms) when Window 0 begins.
        epoch_start_ms: u64,
        windows: Vec<PunchWindow>,
    },
    ScheduleAck {
        session_id: u64,
        seq: u32,
        accepted: bool,
        local_clock_uncertainty_ms: u32,
    },
    BracketReport {
        session_id: u64,
        window_id: u16,
        seq: u32,
        target_wan_index: u8,
        pre_samples: Vec<SocketAddr>,
        post_samples: Vec<SocketAddr>,
        blades: Vec<IpAddr>,
        pba_blocks: Vec<(u16, u16)>,
        drift_per_sec: u16,
    },
    BracketAck {
        session_id: u64,
        window_id: u16,
        seq: u32,
    },
    Abort {
        session_id: u64,
        reason: String,
    },
}

impl PunchV2Msg {
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let mut out = Vec::with_capacity(256);
        out.push(PUNCH_V2_CONTROL_TAG);
        serde_json::to_writer(&mut out, self)?;
        ensure!(out.len() <= crate::MAX_FRAME - 64, "PunchV2Msg too large");
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() >= 2 && bytes[0] == PUNCH_V2_CONTROL_TAG,
            "invalid PunchV2Msg tag"
        );
        let msg: Self = serde_json::from_slice(&bytes[1..])?;
        msg.validate()?;
        Ok(msg)
    }

    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Capability(c) => {
                ensure!(c.wan_ips.len() <= MAX_BLADES_PER_REPORT, "too many WAN IPs");
                ensure!(c.blades.len() <= MAX_BLADES_PER_REPORT, "too many blades");
                ensure!(
                    c.pba_blocks.len() <= MAX_PBA_BLOCKS_PER_REPORT,
                    "too many PBA blocks"
                );
            }
            Self::ScheduleProposal { windows, .. } => {
                ensure!(
                    !windows.is_empty() && windows.len() <= MAX_WINDOWS_PER_PROPOSAL,
                    "invalid window count"
                );
                for w in windows {
                    ensure!(
                        w.duration_ms >= 200 && w.duration_ms <= 120_000,
                        "invalid window duration"
                    );
                    ensure!(w.warmup_ms < w.duration_ms, "warmup exceeds duration");
                    ensure!(w.pps_cap > 0 && w.pps_cap <= 5000, "invalid pps_cap");
                    ensure!(w.repeat_per_port >= 1 && w.repeat_per_port <= 4, "invalid repeat");
                }
            }
            Self::ScheduleAck { .. } => {}
            Self::BracketReport {
                pre_samples,
                post_samples,
                blades,
                pba_blocks,
                ..
            } => {
                ensure!(
                    pre_samples.len() <= MAX_SAMPLES_PER_REPORT
                        && post_samples.len() <= MAX_SAMPLES_PER_REPORT,
                    "too many bracket samples"
                );
                ensure!(blades.len() <= MAX_BLADES_PER_REPORT, "too many blades");
                ensure!(
                    pba_blocks.len() <= MAX_PBA_BLOCKS_PER_REPORT,
                    "too many PBA blocks"
                );
            }
            Self::BracketAck { .. } => {}
            Self::Abort { reason, .. } => {
                ensure!(reason.len() <= 128, "abort reason too long");
            }
        }
        Ok(())
    }
}

/// Compact 29-byte binary probe carried inside Noise transport frames during D2D/2 punch windows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PunchProbeV2 {
    pub is_pong: bool,
    pub session_id: u64,
    pub window_id: u16,
    pub strategy: PunchStrategy,
    pub seq: u32,
    pub nonce: u64,
    /// Lower 32 bits of sender's `relay_now_ms()` for arrival-skew diagnostics.
    pub relay_ts_ms: u32,
}

impl PunchProbeV2 {
    pub fn encode(self) -> [u8; PROBE_V2_WIRE_LEN] {
        let mut out = [0u8; PROBE_V2_WIRE_LEN];
        out[0] = PUNCH_V2_PROBE_TAG;
        out[1] = if self.is_pong {
            PROBE_V2_PONG
        } else {
            PROBE_V2_PING
        };
        out[2..10].copy_from_slice(&self.session_id.to_be_bytes());
        out[10..12].copy_from_slice(&self.window_id.to_be_bytes());
        out[12] = self.strategy as u8;
        out[13..17].copy_from_slice(&self.seq.to_be_bytes());
        out[17..25].copy_from_slice(&self.nonce.to_be_bytes());
        out[25..29].copy_from_slice(&self.relay_ts_ms.to_be_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        ensure!(
            bytes.len() == PROBE_V2_WIRE_LEN && bytes[0] == PUNCH_V2_PROBE_TAG,
            "invalid PunchProbeV2"
        );
        let is_pong = match bytes[1] {
            PROBE_V2_PING => false,
            PROBE_V2_PONG => true,
            _ => bail!("invalid PunchProbeV2 kind"),
        };
        let strategy = PunchStrategy::from_u8(bytes[12])
            .ok_or_else(|| anyhow::anyhow!("unknown PunchStrategy"))?;
        Ok(Self {
            is_pong,
            session_id: u64::from_be_bytes(bytes[2..10].try_into()?),
            window_id: u16::from_be_bytes(bytes[10..12].try_into()?),
            strategy,
            seq: u32::from_be_bytes(bytes[13..17].try_into()?),
            nonce: u64::from_be_bytes(bytes[17..25].try_into()?),
            relay_ts_ms: u32::from_be_bytes(bytes[25..29].try_into()?),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn punch_v2_control_and_probe_roundtrip() {
        let proposal = PunchV2Msg::ScheduleProposal {
            session_id: 0x1122_3344_5566_7788,
            seq: 1,
            seed: 0xdead_beef_cafe_babe,
            epoch_start_ms: 123_456,
            windows: vec![PunchWindow {
                window_id: 0,
                strategy: PunchStrategy::DualWanBracket,
                coordinator_role: PunchRole::ConeSniper,
                participant_role: PunchRole::SymmetricTarget,
                start_offset_ms: 0,
                duration_ms: 8_000,
                warmup_ms: 1_200,
                pps_cap: 300,
                socket_budget: 64,
                target_wan_index: 0,
                repeat_per_port: 2,
            }],
        };
        let encoded = proposal.encode().unwrap();
        assert_eq!(PunchV2Msg::decode(&encoded).unwrap(), proposal);

        let probe = PunchProbeV2 {
            is_pong: false,
            session_id: 0x1122_3344_5566_7788,
            window_id: 2,
            strategy: PunchStrategy::HardSymBirthday,
            seq: 99,
            nonce: 0xaabb_ccdd_eeff_0011,
            relay_ts_ms: 55_123,
        };
        let wire = probe.encode();
        assert_eq!(PunchProbeV2::decode(&wire).unwrap(), probe);
        assert!(PunchProbeV2::decode(&wire[..wire.len() - 1]).is_err());
    }

    #[test]
    fn punch_v2_rejects_invalid_windows() {
        let bad = PunchV2Msg::ScheduleProposal {
            session_id: 1,
            seq: 1,
            seed: 1,
            epoch_start_ms: 1000,
            windows: vec![PunchWindow {
                window_id: 0,
                strategy: PunchStrategy::DirectFast,
                coordinator_role: PunchRole::DirectBoth,
                participant_role: PunchRole::DirectBoth,
                start_offset_ms: 0,
                duration_ms: 1000,
                warmup_ms: 1000, // warmup must be < duration
                pps_cap: 300,
                socket_budget: 16,
                target_wan_index: 0,
                repeat_per_port: 1,
            }],
        };
        assert!(bad.encode().is_err());
    }
}
