//! Dijkstra SPF computation, Segment Routing MPLS LFIB calculation, RFC 8405 SPF delay, and FIB diffing.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use isis_wire::{LspId, LspPdu, SrCapabilities, SystemId, Tlv};

use crate::types::{
    FibUpdate, InterfaceConfig, MplsLabelAction, MplsLabelEntry, Nexthop, RouteEntry,
    SegmentRoutingConfig, SpfDelayConfig,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BackoffState {
    Quiet,
    ShortWait,
    LongWait,
}

/// Deterministic IETF RFC 8405 SPF delay scheduler.
#[derive(Debug, Clone)]
pub struct SpfDelay {
    cfg: SpfDelayConfig,
    state: BackoffState,
    spf_due_ms: Option<u64>,
    holddown_until_ms: Option<u64>,
    time_to_learn_until_ms: Option<u64>,
}

impl SpfDelay {
    /// Create a new scheduler in `Quiet` state.
    #[must_use]
    pub const fn new(cfg: SpfDelayConfig) -> Self {
        Self {
            cfg,
            state: BackoffState::Quiet,
            spf_due_ms: None,
            holddown_until_ms: None,
            time_to_learn_until_ms: None,
        }
    }

    /// Update SPF delay parameters.
    pub const fn update_config(&mut self, cfg: SpfDelayConfig) {
        self.cfg = cfg;
    }

    /// Record an IGP topology event at `now_ms`.
    pub fn trigger(&mut self, now_ms: u64) {
        self.holddown_until_ms = Some(now_ms.saturating_add(self.cfg.holddown_ms));
        match self.state {
            BackoffState::Quiet => {
                self.state = BackoffState::ShortWait;
                self.time_to_learn_until_ms =
                    Some(now_ms.saturating_add(self.cfg.time_to_learn_ms));
                self.schedule(now_ms.saturating_add(self.cfg.init_delay_ms));
            }
            BackoffState::ShortWait => {
                self.schedule(now_ms.saturating_add(self.cfg.short_delay_ms));
            }
            BackoffState::LongWait => {
                self.schedule(now_ms.saturating_add(self.cfg.long_delay_ms));
            }
        }
    }

    fn schedule(&mut self, due_ms: u64) {
        if self.spf_due_ms.is_none() {
            self.spf_due_ms = Some(due_ms);
        }
    }

    /// Advance timers to `now_ms`; returns `true` when SPF should run.
    pub fn poll(&mut self, now_ms: u64) -> bool {
        if let Some(ttl) = self.time_to_learn_until_ms
            && now_ms >= ttl
        {
            self.time_to_learn_until_ms = None;
            if self.state == BackoffState::ShortWait {
                self.state = BackoffState::LongWait;
            }
        }
        if let Some(hd) = self.holddown_until_ms
            && now_ms >= hd
        {
            self.holddown_until_ms = None;
            self.time_to_learn_until_ms = None;
            self.state = BackoffState::Quiet;
        }
        if let Some(due) = self.spf_due_ms
            && now_ms >= due
        {
            self.spf_due_ms = None;
            return true;
        }
        false
    }
}

/// Peer adjacency info needed by SPF to build concrete next-hops and Adj-SID LFIB rules.
#[derive(Debug, Clone)]
pub struct PeerHopInfo {
    /// Outgoing interface name.
    pub interface: String,
    /// Neighbor System ID.
    pub system_id: SystemId,
    /// Neighbor IPv4 address if known.
    pub ipv4: Option<Ipv4Addr>,
    /// Neighbor IPv6 link-local address if known.
    pub ipv6: Option<Ipv6Addr>,
    /// Locally allocated Adjacency-SID label for this link, if SR-MPLS is enabled.
    pub local_adj_sid: Option<u32>,
}

/// Compute IPv4/IPv6 RIB and SR-MPLS LFIB from the IS-IS LSDB.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn compute_spf_and_sr(
    self_sys_id: SystemId,
    lsdb: &BTreeMap<LspId, LspPdu>,
    interfaces: &[InterfaceConfig],
    peers: &[PeerHopInfo],
    sr_cfg: SegmentRoutingConfig,
) -> (Vec<RouteEntry>, Vec<MplsLabelEntry>) {
    // Index non-purged base LSPs by SystemId.
    let mut lsps_by_sys: BTreeMap<SystemId, &LspPdu> = BTreeMap::new();
    let mut srgb_by_sys: BTreeMap<SystemId, SrCapabilities> = BTreeMap::new();
    for lsp in lsdb.values() {
        if lsp.remaining_lifetime == 0 || lsp.lsp_id.pseudonode != 0 || lsp.lsp_id.fragment != 0 {
            continue;
        }
        let sys = lsp.lsp_id.system_id;
        lsps_by_sys.insert(sys, lsp);
        for tlv in &lsp.tlvs {
            if let Tlv::RouterCapability { srgb: Some(sr), .. } = tlv {
                srgb_by_sys.insert(sys, *sr);
            }
        }
    }

    // Dijkstra from self_sys_id tracking both cost and first-hop peer SystemIds.
    let mut dist: BTreeMap<SystemId, u32> = BTreeMap::new();
    let mut first_peers: BTreeMap<SystemId, BTreeSet<SystemId>> = BTreeMap::new();
    let mut heap: BinaryHeap<Reverse<(u32, SystemId)>> = BinaryHeap::new();

    dist.insert(self_sys_id, 0);
    heap.push(Reverse((0, self_sys_id)));

    while let Some(Reverse((cost, u))) = heap.pop() {
        if dist.get(&u).is_some_and(|&best| cost > best) {
            continue;
        }
        let u_peers = first_peers.get(&u).cloned().unwrap_or_default();
        let Some(lsp) = lsps_by_sys.get(&u) else {
            continue;
        };
        for tlv in &lsp.tlvs {
            let Tlv::ExtendedIsReachability(nbrs) = tlv else {
                continue;
            };
            for nbr in nbrs {
                let v = nbr.neighbor_id;
                if v == u || !has_back_link(u, v, &lsps_by_sys) {
                    continue;
                }
                let next_cost = cost.saturating_add(nbr.metric);
                let nh_peers = if u == self_sys_id {
                    let mut set = BTreeSet::new();
                    if peers.iter().any(|p| p.system_id == v) {
                        set.insert(v);
                    }
                    set
                } else {
                    u_peers.clone()
                };
                if nh_peers.is_empty() {
                    continue;
                }
                match dist.get(&v).copied() {
                    None => {
                        dist.insert(v, next_cost);
                        first_peers.insert(v, nh_peers);
                        heap.push(Reverse((next_cost, v)));
                    }
                    Some(best) if next_cost < best => {
                        dist.insert(v, next_cost);
                        first_peers.insert(v, nh_peers);
                        heap.push(Reverse((next_cost, v)));
                    }
                    Some(best) if next_cost == best => {
                        first_peers.entry(v).or_default().extend(nh_peers);
                    }
                    Some(_) => {}
                }
            }
        }
    }

    let local_v4: BTreeSet<Ipv4Net> = interfaces
        .iter()
        .filter(|i| i.up)
        .filter_map(|i| i.ipv4.as_ref().map(Ipv4Net::trunc))
        .collect();
    let local_v6: BTreeSet<Ipv6Net> = interfaces
        .iter()
        .filter(|i| i.up)
        .flat_map(|i| i.ipv6_prefixes.iter().map(Ipv6Net::trunc))
        .collect();

    let mut ip_routes: BTreeMap<IpNet, (u32, BTreeSet<Nexthop>, Option<u32>)> = BTreeMap::new();
    let mut mpls_lfib: BTreeMap<u32, MplsLabelEntry> = BTreeMap::new();

    for (&sys, lsp) in &lsps_by_sys {
        if sys == self_sys_id {
            continue;
        }
        let Some(&node_cost) = dist.get(&sys) else {
            continue;
        };
        let Some(nh_sys_ids) = first_peers.get(&sys) else {
            continue;
        };
        for tlv in &lsp.tlvs {
            match tlv {
                Tlv::ExtendedIpReachability(prefixes) => {
                    for p in prefixes {
                        let Ok(net) = Ipv4Net::new(p.prefix, p.prefix_len) else {
                            continue;
                        };
                        let trunc = net.trunc();
                        if local_v4.contains(&trunc) {
                            continue;
                        }
                        let total = node_cost.saturating_add(p.metric);
                        let (hops, push_lbl) = resolve_hops_and_sr(
                            sys,
                            nh_sys_ids,
                            peers,
                            true,
                            p.prefix_sid.map(|s| s.sid),
                            sr_cfg,
                            &srgb_by_sys,
                            &mut mpls_lfib,
                        );
                        if !hops.is_empty() {
                            insert_ip_route(
                                &mut ip_routes,
                                IpNet::V4(trunc),
                                total,
                                &hops,
                                push_lbl,
                            );
                        }
                    }
                }
                Tlv::Ipv6Reachability(prefixes) => {
                    for p in prefixes {
                        let Ok(net) = Ipv6Net::new(p.prefix, p.prefix_len) else {
                            continue;
                        };
                        let trunc = net.trunc();
                        if local_v6.contains(&trunc) {
                            continue;
                        }
                        let total = node_cost.saturating_add(p.metric);
                        let (hops, push_lbl) = resolve_hops_and_sr(
                            sys,
                            nh_sys_ids,
                            peers,
                            false,
                            p.prefix_sid.map(|s| s.sid),
                            sr_cfg,
                            &srgb_by_sys,
                            &mut mpls_lfib,
                        );
                        if !hops.is_empty() {
                            insert_ip_route(
                                &mut ip_routes,
                                IpNet::V6(trunc),
                                total,
                                &hops,
                                push_lbl,
                            );
                        }
                    }
                }
                _ => {}
            }
        }
    }

    // Terminate traffic carrying this node's own Prefix-SID on loopback.
    if sr_cfg.enabled
        && let Some(index) = sr_cfg.node_prefix_sid_index
        && index < sr_cfg.srgb_range
        && let Some(label) = sr_cfg.srgb_base.checked_add(index)
        && let Some(lo) = interfaces.iter().find(|i| i.name == "lo" && i.up)
    {
        mpls_lfib.insert(
            label,
            MplsLabelEntry {
                in_label: label,
                action: MplsLabelAction::Pop,
                nexthop: Nexthop {
                    interface: lo.name.clone(),
                    gateway: None,
                },
            },
        );
    }

    // Install local Adjacency-SID Pop entries when SR-MPLS is enabled.
    if sr_cfg.enabled {
        for peer in peers {
            if let Some(adj_label) = peer.local_adj_sid {
                let gw = peer
                    .ipv4
                    .map(IpAddr::V4)
                    .or_else(|| peer.ipv6.map(IpAddr::V6));
                mpls_lfib.insert(
                    adj_label,
                    MplsLabelEntry {
                        in_label: adj_label,
                        action: MplsLabelAction::Pop,
                        nexthop: Nexthop {
                            interface: peer.interface.clone(),
                            gateway: gw,
                        },
                    },
                );
            }
        }
    }

    let routes = ip_routes
        .into_iter()
        .map(|(prefix, (metric, hops, mpls_push_label))| RouteEntry {
            prefix,
            nexthops: hops.into_iter().collect(),
            metric,
            mpls_push_label,
        })
        .collect();
    let labels = mpls_lfib.into_values().collect();
    (routes, labels)
}

#[allow(clippy::too_many_arguments)]
fn resolve_hops_and_sr(
    dest_sys: SystemId,
    nh_sys_ids: &BTreeSet<SystemId>,
    peers: &[PeerHopInfo],
    is_v4: bool,
    prefix_sid_index: Option<u32>,
    sr_cfg: SegmentRoutingConfig,
    srgb_by_sys: &BTreeMap<SystemId, SrCapabilities>,
    mpls_lfib: &mut BTreeMap<u32, MplsLabelEntry>,
) -> (BTreeSet<Nexthop>, Option<u32>) {
    let mut hops = BTreeSet::new();
    let mut push_label = None;

    for &nh_sys in nh_sys_ids {
        for peer in peers.iter().filter(|p| p.system_id == nh_sys) {
            let gw = if is_v4 {
                peer.ipv4.map(IpAddr::V4)
            } else {
                peer.ipv6.map(IpAddr::V6)
            };
            let hop = Nexthop {
                interface: peer.interface.clone(),
                gateway: gw,
            };
            hops.insert(hop.clone());

            if sr_cfg.enabled
                && let Some(sid_idx) = prefix_sid_index
                && sid_idx < sr_cfg.srgb_range
            {
                let in_label = sr_cfg.srgb_base.saturating_add(sid_idx);
                if let Some(peer_sr) = srgb_by_sys.get(&nh_sys)
                    && sid_idx < peer_sr.srgb_range
                {
                    let out_label = peer_sr.srgb_base.saturating_add(sid_idx);
                    if nh_sys == dest_sys {
                        // Penultimate Hop Popping: direct neighbor is the destination.
                        mpls_lfib.entry(in_label).or_insert(MplsLabelEntry {
                            in_label,
                            action: MplsLabelAction::Pop,
                            nexthop: hop,
                        });
                    } else {
                        // Transit: push/swap to peer's SRGB + sid_idx.
                        if push_label.is_none() {
                            push_label = Some(out_label);
                        }
                        mpls_lfib.entry(in_label).or_insert(MplsLabelEntry {
                            in_label,
                            action: MplsLabelAction::Swap(out_label),
                            nexthop: hop,
                        });
                    }
                }
            }
        }
    }
    (hops, push_label)
}

fn has_back_link(u: SystemId, v: SystemId, lsps: &BTreeMap<SystemId, &LspPdu>) -> bool {
    lsps.get(&v).is_some_and(|lsp| {
        lsp.tlvs.iter().any(|tlv| {
            matches!(tlv, Tlv::ExtendedIsReachability(nbrs) if nbrs.iter().any(|n| n.neighbor_id == u))
        })
    })
}

fn insert_ip_route(
    routes: &mut BTreeMap<IpNet, (u32, BTreeSet<Nexthop>, Option<u32>)>,
    prefix: IpNet,
    cost: u32,
    hops: &BTreeSet<Nexthop>,
    push_label: Option<u32>,
) {
    match routes.get_mut(&prefix) {
        None => {
            routes.insert(prefix, (cost, hops.clone(), push_label));
        }
        Some((best, existing, lbl)) if cost < *best => {
            *best = cost;
            existing.clone_from(hops);
            *lbl = push_label;
        }
        Some((best, existing, _)) if cost == *best => {
            existing.extend(hops.iter().cloned());
        }
        Some(_) => {}
    }
}

/// Compute minimal incremental IP and MPLS [`FibUpdate`] operations.
#[must_use]
pub fn diff_fib(
    old_ip: &[RouteEntry],
    new_ip: &[RouteEntry],
    old_mpls: &[MplsLabelEntry],
    new_mpls: &[MplsLabelEntry],
) -> Vec<FibUpdate> {
    let mut updates = Vec::new();

    // Sorted merge for IP routes.
    let (mut i, mut j) = (0, 0);
    while i < old_ip.len() && j < new_ip.len() {
        match old_ip[i].prefix.cmp(&new_ip[j].prefix) {
            std::cmp::Ordering::Less => {
                updates.push(FibUpdate::RemoveIp(old_ip[i].prefix));
                i += 1;
            }
            std::cmp::Ordering::Greater => {
                updates.push(FibUpdate::InstallIp(new_ip[j].clone()));
                j += 1;
            }
            std::cmp::Ordering::Equal => {
                if old_ip[i] != new_ip[j] {
                    updates.push(FibUpdate::InstallIp(new_ip[j].clone()));
                }
                i += 1;
                j += 1;
            }
        }
    }
    while i < old_ip.len() {
        updates.push(FibUpdate::RemoveIp(old_ip[i].prefix));
        i += 1;
    }
    while j < new_ip.len() {
        updates.push(FibUpdate::InstallIp(new_ip[j].clone()));
        j += 1;
    }

    // Sorted merge for MPLS LFIB entries (keyed by in_label).
    let (mut a, mut b) = (0, 0);
    while a < old_mpls.len() && b < new_mpls.len() {
        match old_mpls[a].in_label.cmp(&new_mpls[b].in_label) {
            std::cmp::Ordering::Less => {
                updates.push(FibUpdate::RemoveMpls(old_mpls[a].in_label));
                a += 1;
            }
            std::cmp::Ordering::Greater => {
                updates.push(FibUpdate::InstallMpls(new_mpls[b].clone()));
                b += 1;
            }
            std::cmp::Ordering::Equal => {
                if old_mpls[a] != new_mpls[b] {
                    updates.push(FibUpdate::InstallMpls(new_mpls[b].clone()));
                }
                a += 1;
                b += 1;
            }
        }
    }
    while a < old_mpls.len() {
        updates.push(FibUpdate::RemoveMpls(old_mpls[a].in_label));
        a += 1;
    }
    while b < new_mpls.len() {
        updates.push(FibUpdate::InstallMpls(new_mpls[b].clone()));
        b += 1;
    }

    updates
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spf_delay_backoff_works() {
        let mut d = SpfDelay::new(SpfDelayConfig {
            init_delay_ms: 50,
            short_delay_ms: 100,
            long_delay_ms: 500,
            holddown_ms: 1000,
            time_to_learn_ms: 200,
        });
        d.trigger(0);
        assert!(d.poll(50));
        d.trigger(60);
        assert!(d.poll(160));
        assert!(!d.poll(250));
        d.trigger(260);
        assert!(!d.poll(700));
        assert!(d.poll(760));
    }

    #[test]
    fn diff_fib_handles_ip_and_mpls() {
        let p = IpNet::V4(Ipv4Net::new(Ipv4Addr::new(10, 0, 1, 0), 24).unwrap_or_default());
        let nh = Nexthop {
            interface: "eth0".to_string(),
            gateway: Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
        };
        let r1 = RouteEntry {
            prefix: p,
            nexthops: vec![nh.clone()],
            metric: 10,
            mpls_push_label: Some(16002),
        };
        let l1 = MplsLabelEntry {
            in_label: 16002,
            action: MplsLabelAction::Pop,
            nexthop: nh,
        };
        let add = diff_fib(
            &[],
            std::slice::from_ref(&r1),
            &[],
            std::slice::from_ref(&l1),
        );
        assert_eq!(add.len(), 2);
        let del = diff_fib(&[r1], &[], &[l1], &[]);
        assert_eq!(del.len(), 2);
    }
}
