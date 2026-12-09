use crate::{
    config::{IpConfig, IpMode},
    frame::NodeId,
};
use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, net::Ipv4Addr};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Lease {
    pub node: NodeId,
    pub address: Ipv4Addr,
    pub expires_at: u64,
    pub is_static: bool,
}

#[derive(Default)]
pub struct LeasePool {
    pub policy: Option<IpConfig>,
    pub leases: HashMap<NodeId, Lease>,
}
impl LeasePool {
    pub fn allocate(&mut self, node: NodeId, config: &IpConfig, now: u64) -> Result<Lease> {
        config.validate()?;
        self.leases.retain(|_, l| l.expires_at > now);
        if !self.leases.contains_key(&node) && self.leases.len() >= crate::MAX_PEERS * 4 {
            bail!("租约缓存已满；请等待离线租约过期");
        }
        if let Some(policy) = &self.policy {
            if !policy.same_network_policy(config) {
                bail!("网络地址策略与现有网络不同；请使用相同网段、地址池、租期及 DNS");
            }
        }
        if let Some(old) = self.leases.get_mut(&node) {
            if (config.mode == IpMode::Dhcp && !old.is_static)
                || (config.mode == IpMode::Static && config.address == Some(old.address))
            {
                old.expires_at = now + config.lease_seconds as u64;
                old.is_static = config.mode == IpMode::Static;
                return Ok(old.clone());
            }
        }
        let used = |ip: Ipv4Addr| {
            self.leases
                .values()
                .any(|l| l.node != node && l.address == ip)
        };
        let address = match config.mode {
            IpMode::Static => {
                let ip = config.address.unwrap();
                if used(ip) {
                    bail!("静态 IP 已被其他节点占用");
                }
                ip
            }
            IpMode::Dhcp => {
                let (start, end) = config.pool();
                let span = u32::from(end) - u32::from(start) + 1;
                let offset = u32::from_be_bytes(node.0[..4].try_into().unwrap()) % span;
                (0..span)
                    .map(|i| Ipv4Addr::from(u32::from(start) + (offset + i) % span))
                    .find(|ip| !used(*ip))
                    .ok_or_else(|| anyhow::anyhow!("DHCP 地址池已满"))?
            }
        };
        self.policy.get_or_insert_with(|| config.clone());
        let lease = Lease {
            node,
            address,
            expires_at: now + config.lease_seconds as u64,
            is_static: config.mode == IpMode::Static,
        };
        self.leases.insert(node, lease.clone());
        Ok(lease)
    }
    pub fn renew(&mut self, node: NodeId, now: u64) {
        if let (Some(lease), Some(policy)) = (self.leases.get_mut(&node), &self.policy) {
            lease.expires_at = now + policy.lease_seconds as u64;
        }
    }
    /// Records an active lease allocated on a peer relay in a multi-relay cluster so DHCP pools do not collide.
    pub fn reserve_remote(&mut self, node: NodeId, address: Ipv4Addr, expires_at: u64) {
        if self.leases.len() < crate::MAX_PEERS * 8 {
            self.leases.insert(
                node,
                Lease {
                    node,
                    address,
                    expires_at,
                    is_static: false,
                },
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn leases_are_unique_and_static_is_reserved() {
        let mut pool = LeasePool::default();
        let mut c = IpConfig::default();
        c.mode = IpMode::Static;
        c.address = Some("10.77.0.42".parse().unwrap());
        let first = pool.allocate(NodeId([1; 16]), &c, 100).unwrap();
        assert!(pool.allocate(NodeId([2; 16]), &c, 100).is_err());
        c.mode = IpMode::Dhcp;
        c.address = None;
        for n in 2..=120 {
            let lease = pool.allocate(NodeId([n; 16]), &c, 100).unwrap();
            assert_ne!(lease.address, first.address);
        }
        let set: std::collections::HashSet<_> = pool.leases.values().map(|l| l.address).collect();
        assert_eq!(set.len(), 120);
        assert_eq!(
            pool.allocate(NodeId([7; 16]), &c, 150).unwrap().address,
            pool.leases[&NodeId([7; 16])].address
        );
    }
    #[test]
    fn expiry_and_policy_conflicts() {
        let mut pool = LeasePool::default();
        let mut c = IpConfig::default();
        c.pool_start = Some("10.77.0.2".parse().unwrap());
        c.pool_end = c.pool_start;
        pool.allocate(NodeId([1; 16]), &c, 0).unwrap();
        assert!(pool.allocate(NodeId([2; 16]), &c, 1).is_err());
        assert!(pool.allocate(NodeId([2; 16]), &c, 3601).is_ok());
        c.cidr = "10.88.0.0/24".parse().unwrap();
        assert!(pool.allocate(NodeId([3; 16]), &c, 3602).is_err());
    }
}
