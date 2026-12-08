//! Encrypted peer agreement. The smaller persistent NodeId controls nomination,
//! independently of join order. Candidate discovery never replaces a live primary.
use d2d_protocol::path::{PathKey, PathKind};
use serde::{Deserialize, Serialize};
use std::time::{Duration, Instant};

pub const MESSAGE: u8 = 8;
/// Anti-flap hold time after committing a non-direct fallback before background
/// hole-punching may promote a newly established higher-tier P2P route.
pub const UPGRADE_COOLDOWN: Duration = Duration::from_secs(6);
pub const RESPONDER_UPGRADE_COOLDOWN: Duration = Duration::from_secs(4);

pub fn route_tier(kind: PathKind) -> u8 {
    if kind.is_direct() {
        2
    } else if kind == PathKind::PeerRelay {
        1
    } else {
        0
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum Message {
    Ready {
        scope: u64,
    },
    Select {
        scope: u64,
        revision: u64,
        kind: PathKind,
    },
    Accept {
        scope: u64,
        revision: u64,
    },
    Commit {
        scope: u64,
        revision: u64,
    },
    Committed {
        scope: u64,
        revision: u64,
    },
    Failed {
        scope: u64,
        revision: u64,
    },
}
impl Message {
    pub fn scope(&self) -> u64 {
        match *self {
            Self::Ready { scope }
            | Self::Select { scope, .. }
            | Self::Accept { scope, .. }
            | Self::Commit { scope, .. }
            | Self::Committed { scope, .. }
            | Self::Failed { scope, .. } => scope,
        }
    }
    pub fn encode(&self) -> anyhow::Result<Vec<u8>> {
        let mut bytes = vec![MESSAGE];
        bytes.extend_from_slice(&serde_json::to_vec(self)?);
        Ok(bytes)
    }
}

pub struct Proposal {
    pub revision: u64,
    pub path: PathKey,
    pub accepted: bool,
    pub created: Instant,
    pub sent: Option<Instant>,
}

#[derive(Default)]
pub struct Agreement {
    pub scope: u64,
    pub ready: bool,
    pub ready_sent: Option<Instant>,
    pub next_revision: u64,
    pub active_revision: u64,
    pub active_kind: Option<PathKind>,
    pub committed_at: Option<Instant>,
    pub failed_revision: u64,
    pub failure_sent: Option<Instant>,
    pub proposal: Option<Proposal>,
    pub primary_changes: u64,
}
impl Agreement {
    pub fn new(scope: u64) -> Self {
        Self {
            scope,
            ..Default::default()
        }
    }
    pub fn failed(&mut self) {
        self.failed_revision = self
            .failed_revision
            .max(self.active_revision)
            .max(self.proposal.as_ref().map(|p| p.revision).unwrap_or(0));
        self.next_revision = self.next_revision.max(self.failed_revision);
        self.active_revision = 0;
        self.active_kind = None;
        self.committed_at = None;
        self.proposal = None;
        self.failure_sent = None;
    }
    #[cfg(test)]
    pub fn commit(&mut self, revision: u64) {
        self.commit_with_kind(revision, None);
    }
    pub fn commit_with_kind(&mut self, revision: u64, kind: Option<PathKind>) {
        if self.active_revision != revision {
            self.primary_changes += 1;
            self.committed_at = Some(Instant::now());
        }
        self.active_revision = revision;
        if kind.is_some() {
            self.active_kind = kind;
        }
        self.next_revision = self.next_revision.max(revision);
        self.proposal = None;
    }
    pub fn has_direct_primary(&self) -> bool {
        self.active_revision != 0 && self.active_kind.is_some_and(PathKind::is_direct)
    }
    pub fn can_nominate_upgrade(&self, now: Instant, candidate: PathKind) -> bool {
        if self.active_revision == 0 {
            return true;
        }
        let Some(current) = self.active_kind else {
            return false;
        };
        if route_tier(candidate) <= route_tier(current) {
            return false;
        }
        self.committed_at
            .is_some_and(|at| now.saturating_duration_since(at) >= UPGRADE_COOLDOWN)
    }
    pub fn can_accept_upgrade(&self, now: Instant, candidate: PathKind) -> bool {
        if self.active_revision == 0 {
            return true;
        }
        let Some(current) = self.active_kind else {
            return false;
        };
        if route_tier(candidate) <= route_tier(current) {
            return false;
        }
        self.committed_at
            .is_some_and(|at| now.saturating_duration_since(at) >= RESPONDER_UPGRADE_COOLDOWN)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn revision_history_survives_failure_and_duplicate_commit() {
        let mut agreement = Agreement::new(7);
        agreement.commit(1);
        agreement.commit(1);
        assert_eq!(agreement.primary_changes, 1);
        agreement.failed();
        assert_eq!(agreement.failed_revision, 1);
        assert_eq!(agreement.active_revision, 0);
        assert_eq!(agreement.next_revision, 1);
        agreement.commit(2);
        assert_eq!(agreement.primary_changes, 2);
        assert_eq!(agreement.failed_revision, 1);
        agreement.proposal = Some(Proposal {
            revision: 3,
            path: PathKey::new(PathKind::Udp, "peer"),
            accepted: true,
            created: Instant::now(),
            sent: None,
        });
        agreement.failed();
        assert_eq!(agreement.failed_revision, 3);
        assert_eq!(agreement.next_revision, 3);
    }
}
