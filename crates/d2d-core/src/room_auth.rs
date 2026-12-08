//! Named-room password verifier and per-device attempt lock. The verifier is
//! separate from the E2E PSK; it is never included in diagnostics.
use anyhow::{Result, bail};
use std::collections::HashMap;
#[derive(Default)]
pub struct RoomAuth {
    verifier: Option<String>,
    attempts: HashMap<String, u8>,
}
impl RoomAuth {
    pub fn join(&mut self, node: &str, credential: &str) -> Result<()> {
        if self.attempts.get(node).copied().unwrap_or(0) >= 3 {
            bail!("密码错误已达3次，此设备已锁定，拒绝加入该网络");
        }
        let digest = hex::encode(sha2::Sha256::digest(credential.as_bytes()));
        use sha2::Digest;
        if let Some(expected) = &self.verifier {
            if crate::protocol::crypto::verify_mac(
                expected.as_bytes(),
                b"room verifier",
                &crate::protocol::crypto::mac(digest.as_bytes(), b"room verifier"),
            )
            .is_err()
            {
                if self.attempts.len() >= 4096 && !self.attempts.contains_key(node) {
                    bail!("密码尝试记录已满，暂时拒绝加入");
                }
                let count = self.attempts.entry(node.into()).or_default();
                *count += 1;
                if *count >= 3 {
                    bail!("密码错误已达3次，此设备已锁定，拒绝加入该网络");
                }
                bail!("密码错误（已失败{}次，3次后锁定此设备）", count);
            }
        } else {
            self.verifier = Some(digest);
        }
        self.attempts.remove(node);
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn three_failures_lock_only_offending_device() {
        let mut a = RoomAuth::default();
        a.join("owner", "correct").unwrap();
        for _ in 0..3 {
            assert!(a.join("bad", "wrong").is_err());
        }
        assert!(a.join("bad", "correct").is_err());
        assert!(a.join("owner", "correct").is_ok());
        assert!(a.join("new", "correct").is_ok());
    }
}
