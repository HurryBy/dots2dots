//! NTP-style 4-timestamp monotonic clock synchronizer anchored to the Relay clock.
//! Uses a sliding window with minimum-RTT selection to stay immune to relay jitter and packet loss.
use std::{
    collections::VecDeque,
    sync::Mutex,
    time::Instant,
};

const WINDOW_SIZE: usize = 8;

#[derive(Clone, Copy, Debug)]
struct Sample {
    rtt_ms: u64,
    offset_ms: i64,
}

#[derive(Debug)]
struct Inner {
    epoch: Instant,
    samples: VecDeque<Sample>,
    best_offset_ms: i64,
    min_rtt_ms: u64,
    uncertainty_ms: u32,
    observed_ttl: u8,
    seq: u32,
}

/// Thread-safe relay-anchored monotonic clock estimator.
#[derive(Debug)]
pub struct RelayClock {
    inner: Mutex<Inner>,
}

impl Default for RelayClock {
    fn default() -> Self {
        Self::new()
    }
}

impl RelayClock {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(Inner {
                epoch: Instant::now(),
                samples: VecDeque::with_capacity(WINDOW_SIZE),
                best_offset_ms: 0,
                min_rtt_ms: 0,
                uncertainty_ms: 250,
                observed_ttl: 0,
                seq: 0,
            }),
        }
    }

    /// Monotonic local milliseconds since this `RelayClock` was created.
    pub fn local_now_ms(&self) -> u64 {
        self.inner.lock().unwrap().epoch.elapsed().as_millis() as u64
    }

    /// Allocates `(seq, client_tx_ms)` for an outgoing `TimeSyncPing`.
    pub fn next_ping(&self) -> (u32, u64) {
        let mut g = self.inner.lock().unwrap();
        g.seq = g.seq.wrapping_add(1);
        let t1 = g.epoch.elapsed().as_millis() as u64;
        (g.seq, t1)
    }

    /// Records a `TimeSyncPong` received at `client_rx_ms` (from `local_now_ms()`).
    /// Returns `(rtt_ms, offset_ms, uncertainty_ms)`.
    pub fn record_pong(
        &self,
        client_tx_ms: u64,
        relay_rx_ms: u64,
        relay_tx_ms: u64,
        client_rx_ms: u64,
        observed_ttl: u8,
    ) -> (u64, i64, u32) {
        let rtt_ms = client_rx_ms
            .saturating_sub(client_tx_ms)
            .saturating_sub(relay_tx_ms.saturating_sub(relay_rx_ms));
        // Classic NTP offset: ((t2 - t1) + (t3 - t4)) / 2
        let t1 = client_tx_ms as i128;
        let t2 = relay_rx_ms as i128;
        let t3 = relay_tx_ms as i128;
        let t4 = client_rx_ms as i128;
        let offset_ms = (((t2 - t1) + (t3 - t4)) / 2) as i64;

        let mut g = self.inner.lock().unwrap();
        if g.samples.len() == WINDOW_SIZE {
            g.samples.pop_front();
        }
        g.samples.push_back(Sample {
            rtt_ms,
            offset_ms,
        });
        if observed_ttl > 0 {
            g.observed_ttl = observed_ttl;
        }

        // Minimum-RTT sample minimizes queueing jitter asymmetry.
        if let Some(best) = g.samples.iter().min_by_key(|s| s.rtt_ms).copied() {
            g.best_offset_ms = best.offset_ms;
            g.min_rtt_ms = best.rtt_ms;
            let spread = rtt_ms.saturating_sub(best.rtt_ms) / 2;
            let unc = (best.rtt_ms / 2).saturating_add(spread).clamp(2, 500) as u32;
            g.uncertainty_ms = unc;
        }
        (rtt_ms, g.best_offset_ms, g.uncertainty_ms)
    }

    /// Returns whether at least one valid TimeSync sample has been recorded.
    pub fn is_synced(&self) -> bool {
        !self.inner.lock().unwrap().samples.is_empty()
    }

    /// Current estimated authoritative Relay clock time in milliseconds.
    pub fn relay_now_ms(&self) -> u64 {
        let g = self.inner.lock().unwrap();
        let local = g.epoch.elapsed().as_millis() as i128;
        (local + g.best_offset_ms as i128).max(0) as u64
    }

    /// Converts an absolute Relay clock timestamp into milliseconds remaining from now.
    pub fn ms_until_relay_time(&self, target_relay_ms: u64) -> u64 {
        target_relay_ms.saturating_sub(self.relay_now_ms())
    }

    /// Returns `(min_rtt_ms, uncertainty_ms, observed_ttl)`.
    pub fn stats(&self) -> (u32, u32, u8) {
        let g = self.inner.lock().unwrap();
        (
            g.min_rtt_ms.min(u32::MAX as u64) as u32,
            g.uncertainty_ms,
            g.observed_ttl,
        )
    }

    /// Resets synchronization state (e.g., when switching to a different relay server).
    pub fn reset(&self) {
        let mut g = self.inner.lock().unwrap();
        g.samples.clear();
        g.best_offset_ms = 0;
        g.min_rtt_ms = 0;
        g.uncertainty_ms = 250;
        g.observed_ttl = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn min_rtt_filter_rejects_asymmetric_jitter() {
        let clock = RelayClock::new();
        // True offset: relay = local + 50_000 ms, base one-way delay = 20 ms (RTT = 40 ms).
        let true_offset: i64 = 50_000;
        // Feed 8 samples with heavy asymmetric jitter (+100ms on outbound or inbound) and 1 clean sample.
        let cases: &[(u64, u64, u64)] = &[
            (100, 120, 20), // +100ms outbound jitter
            (200, 20, 120), // +100ms inbound jitter
            (300, 80, 30),  // +60ms outbound jitter
            (400, 20, 21),  // clean sample (RTT = 41ms)
            (500, 95, 45),  // heavy both ways
            (600, 22, 110), // +90ms inbound jitter
            (700, 21, 20),  // clean sample (RTT = 41ms)
            (800, 110, 25), // +90ms outbound jitter
        ];
        let mut last_offset = 0;
        for &(t1, fwd, rev) in cases {
            let t2 = (t1 as i64 + true_offset + fwd as i64) as u64;
            let t3 = t2 + 1;
            let t4 = t1 + fwd + 1 + rev;
            let (_rtt, off, _unc) = clock.record_pong(t1, t2, t3, t4, 55);
            last_offset = off;
        }
        assert!(
            (last_offset - true_offset).abs() <= 5,
            "expected offset within 5ms of {true_offset}, got {last_offset}"
        );
        let (min_rtt, _unc, ttl) = clock.stats();
        assert_eq!(min_rtt, 41);
        assert_eq!(ttl, 55);
        assert!(clock.is_synced());
    }
}
