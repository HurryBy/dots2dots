/// A 1984-packet window in a 2048-bit ring (one block is a clearing guard).
/// Check before authentication, commit only AFTER it. RFC 6479 ring principle.
#[derive(Clone)]
pub struct ReplayWindow {
    highest: Option<u64>,
    seen: [u64; 32],
}
impl Default for ReplayWindow {
    fn default() -> Self {
        Self {
            highest: None,
            seen: [0; 32],
        }
    }
}
impl ReplayWindow {
    pub fn accepts(&self, seq: u64) -> bool {
        match self.highest {
            None => true,
            Some(highest) if seq > highest => true,
            Some(highest) if highest - seq >= 1984 => false,
            _ => self.seen[(seq as usize / 64) % 32] & (1u64 << (seq % 64)) == 0,
        }
    }
    pub fn commit(&mut self, seq: u64) {
        if let Some(old) = self.highest {
            if seq > old {
                let a = old / 64;
                let b = seq / 64;
                if b - a >= 32 {
                    self.seen.fill(0);
                } else {
                    for block in a + 1..=b {
                        self.seen[block as usize % 32] = 0;
                    }
                }
                self.highest = Some(seq);
            }
        } else {
            self.highest = Some(seq);
        }
        self.seen[(seq as usize / 64) % 32] |= 1u64 << (seq % 64);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reorder_duplicate_and_large_jump() {
        let mut w = ReplayWindow::default();
        for i in [7, 2, 9, 0] {
            assert!(w.accepts(i));
            w.commit(i);
            assert!(!w.accepts(i));
        }
        assert!(w.accepts(5000));
        w.commit(5000);
        assert!(!w.accepts(9));
        assert!(!w.accepts(2952));
        assert!(w.accepts(3072));
        w.commit(3072);
        assert!(!w.accepts(3072));
        assert!(w.accepts(5064));
        w.commit(5064);
        assert!(!w.accepts(5000));
    }
    #[test]
    fn window_crossing_keeps_recent_packets() {
        let mut w = ReplayWindow::default();
        for i in 0..8000 {
            assert!(w.accepts(i));
            w.commit(i);
            if i > 2048 {
                assert!(!w.accepts(i - 2048));
            }
            assert!(!w.accepts(i));
        }
    }
}
