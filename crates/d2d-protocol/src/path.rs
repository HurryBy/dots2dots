use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathKind {
    Udp,
    Quic,
    Tcp,
    PeerRelay,
    RelayUdp,
    RelayQuic,
    RelayTcp,
}
impl PathKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Udp => "udp",
            Self::Quic => "quic",
            Self::Tcp => "tcp",
            Self::PeerRelay => "peer_relay",
            Self::RelayUdp => "relay_udp",
            Self::RelayQuic => "relay_quic",
            Self::RelayTcp => "relay_tcp",
        }
    }
    pub fn is_relay(self) -> bool {
        matches!(
            self,
            Self::PeerRelay | Self::RelayUdp | Self::RelayQuic | Self::RelayTcp
        )
    }
    pub fn is_direct(self) -> bool {
        matches!(self, Self::Udp | Self::Quic | Self::Tcp)
    }
    fn penalty(self) -> f64 {
        match self {
            Self::Udp => 0.0,
            Self::Quic => 0.5,
            Self::Tcp => 2.0,
            Self::PeerRelay => 2.5,
            Self::RelayUdp => 3.0,
            Self::RelayQuic => 3.5,
            Self::RelayTcp => 5.0,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PathKey {
    pub kind: PathKind,
    pub endpoint: String,
    pub local_port: u16,
    pub connection_id: u64,
}
impl PathKey {
    pub fn new(kind: PathKind, endpoint: impl ToString) -> Self {
        Self {
            kind,
            endpoint: endpoint.to_string(),
            local_port: 0,
            connection_id: 0,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Metrics {
    pub srtt: f64,
    pub jitter: f64,
    pub loss: f64,
    pub samples: u64,
    pub last_ok: u64,
    pub last_seen: u64,
    pub failures: u32,
    confirmed: bool,
    recovering: bool,
    recovery_successes: u8,
}
impl Metrics {
    pub fn success(&mut self, rtt_ms: f64, now_ms: u64) {
        if self.samples == 0 {
            self.srtt = rtt_ms;
            self.jitter = 0.0;
        } else {
            self.jitter = self.jitter * 0.75 + (self.srtt - rtt_ms).abs() * 0.25;
            self.srtt = self.srtt * 0.875 + rtt_ms * 0.125;
        }
        self.loss *= 0.9;
        if self.recovering {
            self.recovery_successes += 1;
            if self.recovery_successes >= 3 {
                // Old outage history must not keep a repaired link on the relay indefinitely.
                self.loss = 0.0;
                self.jitter = 0.0;
                self.srtt = rtt_ms;
                self.recovering = false;
            }
        }
        self.samples += 1;
        self.last_ok = now_ms;
        self.last_seen = now_ms;
        self.failures = 0;
    }
    /// Liveness confirmation does not change the initial latency measurement.
    pub fn confirm(&mut self, now_ms: u64) {
        self.confirmed = true;
        self.last_seen = now_ms;
        self.failures = 0;
    }
    pub fn failure(&mut self) {
        self.loss = self.loss * 0.9 + 0.1;
        self.failures = self.failures.saturating_add(1);
        self.recovery_successes = 0;
        if self.failures >= 3 {
            self.recovering = true;
        }
    }
    pub fn healthy(&self, now_ms: u64) -> bool {
        (self.samples > 0 || self.confirmed)
            && now_ms.saturating_sub(self.last_seen) < 35000
            && self.failures < 3
    }
    pub fn score(&self, kind: PathKind) -> f64 {
        (if self.samples > 0 { self.srtt } else { 1000.0 })
            + self.jitter * 2.0
            + self.loss * 350.0
            + kind.penalty()
    }
}

#[derive(Default)]
pub struct Scheduler {
    pub metrics: BTreeMap<PathKey, Metrics>,
    pub selected: Option<PathKey>,
    pub locked: bool,
    challenger: Option<PathKey>,
    challenger_wins: u8,
    challenger_sample: u64,
}
impl Scheduler {
    /// Only peer negotiation may pin an application route. Discovery can keep
    /// collecting backup measurements without unpinning this selection.
    pub fn pin(&mut self, key: PathKey, now_ms: u64) {
        self.metrics.entry(key.clone()).or_default().confirm(now_ms);
        self.selected = Some(key);
        self.locked = true;
    }
    pub fn rediscover(&mut self) {
        self.locked = false;
        self.challenger = None;
        self.challenger_wins = 0;
        self.challenger_sample = 0;
    }
    /// Freeze the result after one finite discovery round. New measurements
    /// cannot move a healthy selected path until a new round is requested.
    pub fn settle(&mut self, now_ms: u64, forced: Option<&str>) {
        self.rediscover();
        self.selected = self
            .metrics
            .iter()
            .filter(|(key, m)| m.healthy(now_ms) && forced.is_none_or(|f| f == key.kind.as_str()))
            .min_by(|(ka, a), (kb, b)| a.score(ka.kind).total_cmp(&b.score(kb.kind)))
            .map(|(key, _)| key.clone());
        self.locked = self.selected.is_some();
    }
    /// Fast data-plane selection. The full score scan and hysteresis run from
    /// the 200 ms control tick; packet sends only re-check the cached
    /// route's health and forced transport. This avoids a full score scan
    /// without weakening failure detection (three failures still make it
    /// unhealthy and force the next packet onto a fallback).
    pub fn choose_cached(&self, now_ms: u64, forced: Option<&str>) -> Option<PathKey> {
        let key = self.selected.as_ref()?;
        let metric = self.metrics.get(key)?;
        if metric.healthy(now_ms) && forced.is_none_or(|f| f == key.kind.as_str()) {
            Some(key.clone())
        } else {
            None
        }
    }
    pub fn choose(&mut self, now_ms: u64, forced: Option<&str>) -> Option<PathKey> {
        if self.locked {
            if let Some(key) = self.choose_cached(now_ms, forced) {
                return Some(key);
            }
            self.rediscover();
        }
        let best = self
            .metrics
            .iter()
            .filter(|(key, metric)| {
                metric.healthy(now_ms) && forced.is_none_or(|f| f == key.kind.as_str())
            })
            .min_by(|(ka, a), (kb, b)| a.score(ka.kind).total_cmp(&b.score(kb.kind)))
            .map(|(k, _)| k.clone());
        let Some(best) = best else {
            self.selected = None;
            return None;
        };
        let current = self
            .selected
            .as_ref()
            .and_then(|k| self.metrics.get(k).map(|m| (k, m)));
        if let Some((key, metric)) = current
            .filter(|(key, m)| m.healthy(now_ms) && forced.is_none_or(|f| f == key.kind.as_str()))
        {
            if *key == best {
                self.challenger = None;
                self.challenger_wins = 0;
                return self.selected.clone();
            }
            let old_score = metric.score(key.kind);
            let new_score = self.metrics[&best].score(best.kind);
            if old_score - new_score < (old_score * 0.15).max(1.0) {
                return self.selected.clone();
            }
            let sample = self.metrics[&best].samples;
            if self.challenger.as_ref() == Some(&best) {
                if sample != self.challenger_sample {
                    self.challenger_wins += 1;
                    self.challenger_sample = sample;
                }
            } else {
                self.challenger = Some(best.clone());
                self.challenger_wins = 1;
                self.challenger_sample = sample;
            }
            if self.challenger_wins < 3 {
                return self.selected.clone();
            }
        }
        self.selected = Some(best.clone());
        self.challenger = None;
        self.challenger_wins = 0;
        Some(best)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cached_route_rejects_failures_expiry_and_forced_mismatch() {
        let udp = PathKey::new(PathKind::Udp, "peer");
        let mut scheduler = Scheduler::default();
        scheduler
            .metrics
            .entry(udp.clone())
            .or_default()
            .success(2.0, 100);
        scheduler.choose(101, None);
        assert_eq!(scheduler.choose_cached(102, None), Some(udp.clone()));
        assert!(scheduler.choose_cached(102, Some("tcp")).is_none());
        assert!(scheduler.choose_cached(35100, None).is_none());
        for _ in 0..3 {
            scheduler.metrics.get_mut(&udp).unwrap().failure();
        }
        assert!(scheduler.choose_cached(103, None).is_none());
    }
    #[test]
    fn repaired_link_needs_three_fresh_successes() {
        let mut m = Metrics::default();
        m.success(4.0, 0);
        for _ in 0..6 {
            m.failure();
        }
        m.success(3.0, 10);
        m.success(3.0, 20);
        assert!(m.loss > 0.1);
        m.success(3.0, 30);
        assert_eq!(m.loss, 0.0);
        assert!(m.healthy(30));
    }
    #[test]
    fn prefers_fast_path_but_falls_back_on_failure() {
        let udp = PathKey::new(PathKind::Udp, "a");
        let relay = PathKey::new(PathKind::RelayTcp, "r");
        let mut s = Scheduler::default();
        s.metrics.entry(udp.clone()).or_default().success(4.0, 10);
        s.metrics
            .entry(relay.clone())
            .or_default()
            .success(30.0, 10);
        assert_eq!(s.choose(20, None), Some(udp.clone()));
        for _ in 0..3 {
            s.metrics.get_mut(&udp).unwrap().failure();
        }
        assert_eq!(s.choose(30, None), Some(relay));
        assert!(s.choose(35010, None).is_none());
    }
    #[test]
    fn loss_can_outweigh_a_low_rtt() {
        let mut a = Metrics::default();
        a.success(2.0, 0);
        for _ in 0..5 {
            a.failure();
        }
        let mut b = Metrics::default();
        b.success(15.0, 0);
        assert!(a.score(PathKind::Udp) > b.score(PathKind::Quic));
    }
    #[test]
    fn selected_path_is_frozen_until_failure_or_explicit_rediscovery() {
        let udp = PathKey::new(PathKind::Udp, "a");
        let tcp = PathKey::new(PathKind::Tcp, "b");
        let mut s = Scheduler::default();
        s.metrics.entry(udp.clone()).or_default().success(10.0, 100);
        s.metrics.entry(tcp.clone()).or_default().success(50.0, 100);
        s.settle(101, None);
        assert!(s.locked);
        for _ in 0..12 {
            s.metrics.get_mut(&tcp).unwrap().success(0.1, 200);
        }
        assert_eq!(s.choose(201, None), Some(udp.clone()));
        s.metrics.get_mut(&udp).unwrap().confirm(20000);
        assert_eq!(s.metrics[&udp].srtt, 10.0);
        assert_eq!(s.choose(30000, None), Some(udp.clone()));
        for _ in 0..3 {
            s.metrics.get_mut(&udp).unwrap().failure();
        }
        assert_eq!(s.choose(30001, None), Some(tcp));
        assert!(!s.locked);
    }
}
