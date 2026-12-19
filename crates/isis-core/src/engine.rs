//! Sans-I/O IS-IS + Segment Routing MPLS protocol state machine.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr};

use isis_wire::{
    ALL_ISS_MAC, AdjSidSubTlv, CsnpPdu, DEFAULT_LSP_LIFETIME, ExtendedIpPrefix, ExtendedIsNeighbor,
    Ipv6Prefix, IsisPdu, LspId, LspPdu, LspSummary, NLPID_IPV4, NLPID_IPV6, P2pHelloPdu,
    PrefixSidSubTlv, PsnpPdu, SrCapabilities, SystemId, ThreeWayState, Tlv,
};

use crate::spf::{PeerHopInfo, SpfDelay, compute_spf_and_sr, diff_fib};
use crate::types::{
    AdjacencySnapshot, AdjacencyState, EngineConfig, EngineSnapshot, FibUpdate, InterfaceConfig,
    LsdbEntrySnapshot, MplsLabelEntry, RouteEntry,
};

/// Base label for locally allocated dynamic Adjacency-SIDs (outside default SRGB 16000..24000).
const ADJ_SID_BASE: u32 = 24000;

/// Input event fed into [`IsisEngine::handle_event`].
#[derive(Debug, Clone)]
pub enum IsisEvent {
    /// Periodic monotonic clock tick.
    Tick {
        /// Current monotonic timestamp in milliseconds.
        now_ms: u64,
    },
    /// Inbound IS-IS PDU received on `iface` (after stripping 802.3 + LLC headers).
    PduReceived {
        /// Receiving interface name.
        iface: String,
        /// Source MAC address.
        src_mac: [u8; 6],
        /// Raw IS-IS PDU bytes.
        bytes: Vec<u8>,
        /// Current monotonic timestamp in milliseconds.
        now_ms: u64,
    },
    /// Kernel link state change.
    LinkStateChanged {
        /// Interface name.
        iface: String,
        /// New link state (`true` = up, `false` = down).
        up: bool,
        /// Current monotonic timestamp in milliseconds.
        now_ms: u64,
    },
    /// Live configuration reload.
    ConfigUpdated {
        /// New configuration.
        config: EngineConfig,
        /// Current monotonic timestamp in milliseconds.
        now_ms: u64,
    },
}

/// Output side-effect emitted by [`IsisEngine`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IsisAction {
    /// Transmit an encoded IS-IS PDU out `iface` to `dst_mac`.
    SendPdu {
        /// Outgoing interface name.
        iface: String,
        /// Destination MAC address (e.g. `ALL_ISS_MAC`).
        dst_mac: [u8; 6],
        /// Encoded IS-IS PDU bytes (without LLC/Ethernet header).
        bytes: Vec<u8>,
    },
    /// Apply incremental IP and MPLS LFIB updates.
    Fib(Vec<FibUpdate>),
}

#[derive(Debug, Clone)]
struct Adjacency {
    system_id: SystemId,
    peer_circuit_id: u32,
    state: AdjacencyState,
    hold_until_ms: u64,
    ipv4: Option<Ipv4Addr>,
    ipv6: Option<Ipv6Addr>,
    local_adj_sid: Option<u32>,
}

/// Sans-I/O IS-IS + Segment Routing MPLS protocol engine.
#[derive(Debug)]
pub struct IsisEngine {
    config: EngineConfig,
    adjacencies: BTreeMap<String, Adjacency>,
    lsdb: BTreeMap<LspId, LspPdu>,
    next_hello_ms: BTreeMap<String, u64>,
    last_age_ms: u64,
    self_seq: u32,
    next_adj_sid: u32,
    spf_delay: SpfDelay,
    installed_ip: Vec<RouteEntry>,
    installed_mpls: Vec<MplsLabelEntry>,
}

impl IsisEngine {
    /// Create a new [`IsisEngine`] from `config`.
    #[must_use]
    pub fn new(config: EngineConfig) -> Self {
        let spf_delay = SpfDelay::new(config.spf_delay);
        let mut engine = Self {
            config,
            adjacencies: BTreeMap::new(),
            lsdb: BTreeMap::new(),
            next_hello_ms: BTreeMap::new(),
            last_age_ms: 0,
            self_seq: 0,
            next_adj_sid: ADJ_SID_BASE,
            spf_delay,
            installed_ip: Vec::new(),
            installed_mpls: Vec::new(),
        };
        let _ = engine.originate_self_lsp();
        engine
    }

    /// Return the current configuration.
    #[must_use]
    pub const fn config(&self) -> &EngineConfig {
        &self.config
    }

    /// Return currently installed IP routes.
    #[must_use]
    pub fn routes(&self) -> &[RouteEntry] {
        &self.installed_ip
    }

    /// Return currently installed MPLS LFIB entries.
    #[must_use]
    pub fn labels(&self) -> &[MplsLabelEntry] {
        &self.installed_mpls
    }

    /// Build a serializable status snapshot for `isis-rpc` / `isisctl`.
    #[must_use]
    pub fn snapshot(&self, now_ms: u64) -> EngineSnapshot {
        let adjacencies = self
            .adjacencies
            .iter()
            .map(|(iface, adj)| AdjacencySnapshot {
                interface: iface.clone(),
                system_id: adj.system_id.to_string(),
                ipv4: adj.ipv4,
                ipv6: adj.ipv6,
                state: adj.state,
                hold_remaining_ms: adj.hold_until_ms.saturating_sub(now_ms),
            })
            .collect();
        let lsdb = self
            .lsdb
            .values()
            .map(|lsp| {
                let hostname = lsp.tlvs.iter().find_map(|t| match t {
                    Tlv::DynamicHostname(h) => Some(h.clone()),
                    _ => None,
                });
                LsdbEntrySnapshot {
                    lsp_id: lsp.lsp_id.to_string(),
                    sequence_number: lsp.sequence_number,
                    remaining_lifetime: lsp.remaining_lifetime,
                    checksum: lsp.checksum,
                    hostname,
                }
            })
            .collect();
        EngineSnapshot {
            system_id: self.config.system_id.to_string(),
            router_id: self.config.router_id,
            adjacencies,
            lsdb,
            routes: self.installed_ip.clone(),
            labels: self.installed_mpls.clone(),
        }
    }

    /// Withdraw all installed IP and MPLS entries (used on graceful shutdown).
    pub fn withdraw_all(&mut self) -> Vec<FibUpdate> {
        let mut updates: Vec<FibUpdate> = self
            .installed_ip
            .iter()
            .map(|r| FibUpdate::RemoveIp(r.prefix))
            .collect();
        updates.extend(
            self.installed_mpls
                .iter()
                .map(|l| FibUpdate::RemoveMpls(l.in_label)),
        );
        self.installed_ip.clear();
        self.installed_mpls.clear();
        updates
    }

    /// Process one [`IsisEvent`] and return resulting [`IsisAction`]s.
    pub fn handle_event(&mut self, event: IsisEvent) -> Vec<IsisAction> {
        let mut actions = Vec::new();
        match event {
            IsisEvent::Tick { now_ms } => self.on_tick(now_ms, &mut actions),
            IsisEvent::PduReceived {
                iface,
                src_mac: _,
                bytes,
                now_ms,
            } => self.on_pdu(&iface, &bytes, now_ms, &mut actions),
            IsisEvent::LinkStateChanged { iface, up, now_ms } => {
                self.on_link_state(&iface, up, now_ms, &mut actions);
            }
            IsisEvent::ConfigUpdated { config, now_ms } => {
                self.on_config_updated(config, now_ms, &mut actions);
            }
        }
        actions
    }

    fn iface(&self, name: &str) -> Option<&InterfaceConfig> {
        self.config.interfaces.iter().find(|i| i.name == name)
    }

    fn on_tick(&mut self, now_ms: u64, actions: &mut Vec<IsisAction>) {
        // 1. Periodic P2P IIH transmission.
        let ifaces = self.config.interfaces.clone();
        for iface in &ifaces {
            if !iface.up || iface.passive {
                continue;
            }
            let due = self.next_hello_ms.get(&iface.name).copied().unwrap_or(0);
            if now_ms >= due {
                self.emit_hello(iface, actions);
                let interval_ms = u64::from(iface.hello_interval).max(1) * 1000;
                self.next_hello_ms
                    .insert(iface.name.clone(), now_ms.saturating_add(interval_ms));
            }
        }

        // 2. Expire timed-out adjacencies.
        let expired: Vec<String> = self
            .adjacencies
            .iter()
            .filter(|(_, a)| now_ms >= a.hold_until_ms)
            .map(|(k, _)| k.clone())
            .collect();
        let mut topo_changed = false;
        for iface in expired {
            if let Some(adj) = self.adjacencies.remove(&iface)
                && adj.state == AdjacencyState::Up
            {
                topo_changed = true;
            }
        }

        // 3. Decrement LSP remaining lifetimes once per second.
        if now_ms >= self.last_age_ms.saturating_add(1000) {
            let elapsed = u16::try_from((now_ms - self.last_age_ms) / 1000).unwrap_or(u16::MAX);
            self.last_age_ms = now_ms;
            let self_sys = self.config.system_id;
            let mut expired_lsp = false;
            self.lsdb.retain(|id, lsp| {
                lsp.remaining_lifetime = lsp.remaining_lifetime.saturating_sub(elapsed);
                if lsp.remaining_lifetime == 0 && id.system_id != self_sys {
                    expired_lsp = true;
                    return false;
                }
                true
            });
            if expired_lsp {
                self.spf_delay.trigger(now_ms);
            }
        }

        if topo_changed {
            let lsp = self.originate_self_lsp();
            self.flood_lsp(&lsp, None, actions);
            self.spf_delay.trigger(now_ms);
        }

        if self.spf_delay.poll(now_ms) {
            self.run_spf(actions);
        }
    }

    fn on_link_state(
        &mut self,
        iface_name: &str,
        up: bool,
        now_ms: u64,
        actions: &mut Vec<IsisAction>,
    ) {
        let mut changed = false;
        if let Some(iface) = self
            .config
            .interfaces
            .iter_mut()
            .find(|i| i.name == iface_name)
            && iface.up != up
        {
            iface.up = up;
            changed = true;
        }
        if !changed {
            return;
        }
        if up {
            self.next_hello_ms.insert(iface_name.to_string(), now_ms);
        } else {
            self.adjacencies.remove(iface_name);
        }
        let lsp = self.originate_self_lsp();
        self.flood_lsp(&lsp, None, actions);
        self.spf_delay.trigger(now_ms);
    }

    fn on_config_updated(
        &mut self,
        new_config: EngineConfig,
        now_ms: u64,
        actions: &mut Vec<IsisAction>,
    ) {
        let valid: BTreeSet<String> = new_config
            .interfaces
            .iter()
            .filter(|i| i.up && !i.passive)
            .map(|i| i.name.clone())
            .collect();
        self.adjacencies.retain(|k, _| valid.contains(k));
        self.spf_delay.update_config(new_config.spf_delay);
        self.config = new_config;
        let lsp = self.originate_self_lsp();
        self.flood_lsp(&lsp, None, actions);
        self.spf_delay.trigger(now_ms);
    }

    fn emit_hello(&self, iface: &InterfaceConfig, actions: &mut Vec<IsisAction>) {
        let hold_time = iface
            .hello_interval
            .saturating_mul(iface.hello_multiplier)
            .max(1);
        let mut protos = vec![NLPID_IPV4];
        if self.config.ipv6_enabled {
            protos.push(NLPID_IPV6);
        }
        let (three_way_state, nbr_sys, nbr_circ) = match self.adjacencies.get(&iface.name) {
            None => (ThreeWayState::Down, None, None),
            Some(adj) => (
                match adj.state {
                    AdjacencyState::Down => ThreeWayState::Down,
                    AdjacencyState::Init => ThreeWayState::Init,
                    AdjacencyState::Up => ThreeWayState::Up,
                },
                Some(adj.system_id),
                Some(adj.peer_circuit_id),
            ),
        };
        let mut tlvs = vec![
            Tlv::AreaAddresses(vec![self.config.area.clone()]),
            Tlv::ProtocolsSupported(protos),
            Tlv::P2pThreeWay {
                state: three_way_state,
                local_circuit_id: iface.if_index,
                neighbor_system_id: nbr_sys,
                neighbor_circuit_id: nbr_circ,
            },
        ];
        if let Some(v4) = iface.ipv4 {
            tlvs.push(Tlv::IpInterfaceAddresses(vec![v4.addr()]));
        }
        if let Some(ll) = iface.ipv6_link_local {
            tlvs.push(Tlv::Ipv6InterfaceAddresses(vec![ll]));
        }
        let pdu = IsisPdu::P2pHello(P2pHelloPdu {
            circuit_type: if self.config.level2 { 2 } else { 1 },
            source_id: self.config.system_id,
            holding_time: hold_time,
            local_circuit_id: u8::try_from(iface.if_index & 0xff).unwrap_or(1),
            tlvs,
        });
        actions.push(IsisAction::SendPdu {
            iface: iface.name.clone(),
            dst_mac: ALL_ISS_MAC,
            bytes: pdu.encode(),
        });
    }

    fn on_pdu(
        &mut self,
        iface_name: &str,
        bytes: &[u8],
        now_ms: u64,
        actions: &mut Vec<IsisAction>,
    ) {
        let Some(iface) = self.iface(iface_name).cloned() else {
            return;
        };
        if !iface.up || iface.passive {
            return;
        }
        let Ok(pdu) = IsisPdu::decode(bytes) else {
            return;
        };
        match pdu {
            IsisPdu::P2pHello(h) => self.handle_hello(&iface, &h, now_ms, actions),
            IsisPdu::Lsp(lsp) => self.handle_lsp(&iface, &lsp, now_ms, actions),
            IsisPdu::Csnp(csnp) => self.handle_csnp(&iface, &csnp, actions),
            IsisPdu::Psnp(psnp) => self.handle_psnp(&iface, &psnp, actions),
        }
    }

    fn handle_hello(
        &mut self,
        iface: &InterfaceConfig,
        hello: &P2pHelloPdu,
        now_ms: u64,
        actions: &mut Vec<IsisAction>,
    ) {
        if hello.source_id == self.config.system_id {
            return;
        }
        let mut peer_v4 = None;
        let mut peer_v6 = None;
        let mut peer_circ = u32::from(hello.local_circuit_id);
        let mut peer_sees_us = false;

        for tlv in &hello.tlvs {
            match tlv {
                Tlv::IpInterfaceAddresses(addrs) => peer_v4 = addrs.first().copied(),
                Tlv::Ipv6InterfaceAddresses(addrs) => peer_v6 = addrs.first().copied(),
                Tlv::P2pThreeWay {
                    local_circuit_id,
                    neighbor_system_id,
                    ..
                } => {
                    peer_circ = *local_circuit_id;
                    if *neighbor_system_id == Some(self.config.system_id) {
                        peer_sees_us = true;
                    }
                }
                _ => {}
            }
        }

        let hold_until = now_ms.saturating_add(u64::from(hello.holding_time).max(1) * 1000);
        let prev_state = self
            .adjacencies
            .get(&iface.name)
            .map_or(AdjacencyState::Down, |a| a.state);
        let new_state = if peer_sees_us {
            AdjacencyState::Up
        } else {
            AdjacencyState::Init
        };

        let existing_sid = self
            .adjacencies
            .get(&iface.name)
            .and_then(|a| a.local_adj_sid);
        let adj_sid = if self.config.sr.enabled {
            existing_sid.or_else(|| {
                let s = self.next_adj_sid;
                self.next_adj_sid = self.next_adj_sid.saturating_add(1);
                Some(s)
            })
        } else {
            None
        };

        self.adjacencies.insert(
            iface.name.clone(),
            Adjacency {
                system_id: hello.source_id,
                peer_circuit_id: peer_circ,
                state: new_state,
                hold_until_ms: hold_until,
                ipv4: peer_v4,
                ipv6: peer_v6,
                local_adj_sid: adj_sid,
            },
        );

        if new_state == AdjacencyState::Init && prev_state == AdjacencyState::Down {
            // Reply immediately with Init so peer transitions to Up without waiting a full hello interval.
            self.emit_hello(iface, actions);
        } else if new_state == AdjacencyState::Up && prev_state != AdjacencyState::Up {
            // Send our Up Hello + initial CSNP + updated self-LSP!
            self.emit_hello(iface, actions);
            let self_lsp = self.originate_self_lsp();
            self.emit_csnp(&iface.name, actions);
            self.flood_lsp(&self_lsp, None, actions);
            self.spf_delay.trigger(now_ms);
        }
    }

    fn emit_csnp(&self, iface_name: &str, actions: &mut Vec<IsisAction>) {
        let entries: Vec<LspSummary> = self
            .lsdb
            .values()
            .map(|l| LspSummary {
                remaining_lifetime: l.remaining_lifetime,
                lsp_id: l.lsp_id,
                sequence_number: l.sequence_number,
                checksum: l.checksum,
            })
            .collect();
        let csnp = IsisPdu::Csnp(CsnpPdu {
            level2: self.config.level2,
            source_id: self.config.system_id,
            start_lsp_id: LspId::default(),
            end_lsp_id: LspId {
                system_id: SystemId([0xff; 6]),
                pseudonode: 0xff,
                fragment: 0xff,
            },
            tlvs: vec![Tlv::LspEntries(entries)],
        });
        actions.push(IsisAction::SendPdu {
            iface: iface_name.to_string(),
            dst_mac: ALL_ISS_MAC,
            bytes: csnp.encode(),
        });
    }

    fn handle_csnp(&self, iface: &InterfaceConfig, csnp: &CsnpPdu, actions: &mut Vec<IsisAction>) {
        let mut peer_map: BTreeMap<LspId, LspSummary> = BTreeMap::new();
        for tlv in &csnp.tlvs {
            if let Tlv::LspEntries(entries) = tlv {
                for e in entries {
                    peer_map.insert(e.lsp_id, *e);
                }
            }
        }
        // Request any LSPs peer has that we lack or that are newer (ISO 10589 §7.3.15.3).
        let mut to_request = Vec::new();
        for (id, summary) in &peer_map {
            match self.lsdb.get(id) {
                None => to_request.push(LspSummary {
                    remaining_lifetime: 0,
                    lsp_id: *id,
                    sequence_number: 0,
                    checksum: 0,
                }),
                Some(local) if summary.sequence_number > local.sequence_number => {
                    to_request.push(LspSummary {
                        remaining_lifetime: local.remaining_lifetime,
                        lsp_id: *id,
                        sequence_number: local.sequence_number,
                        checksum: local.checksum,
                    });
                }
                Some(_) => {}
            }
        }
        if !to_request.is_empty() {
            let psnp = IsisPdu::Psnp(PsnpPdu {
                level2: self.config.level2,
                source_id: self.config.system_id,
                tlvs: vec![Tlv::LspEntries(to_request)],
            });
            actions.push(IsisAction::SendPdu {
                iface: iface.name.clone(),
                dst_mac: ALL_ISS_MAC,
                bytes: psnp.encode(),
            });
        }
        // Send any LSPs we have that peer is missing or has older.
        for (id, local) in &self.lsdb {
            let peer_stale = match peer_map.get(id) {
                None => true,
                Some(s) => local.sequence_number > s.sequence_number,
            };
            if peer_stale {
                actions.push(IsisAction::SendPdu {
                    iface: iface.name.clone(),
                    dst_mac: ALL_ISS_MAC,
                    bytes: local.encode(),
                });
            }
        }
    }

    fn handle_psnp(&self, iface: &InterfaceConfig, psnp: &PsnpPdu, actions: &mut Vec<IsisAction>) {
        for tlv in &psnp.tlvs {
            if let Tlv::LspEntries(entries) = tlv {
                for e in entries {
                    if let Some(local) = self.lsdb.get(&e.lsp_id)
                        && local.sequence_number > e.sequence_number
                    {
                        actions.push(IsisAction::SendPdu {
                            iface: iface.name.clone(),
                            dst_mac: ALL_ISS_MAC,
                            bytes: local.encode(),
                        });
                    }
                }
            }
        }
    }

    fn handle_lsp(
        &mut self,
        iface: &InterfaceConfig,
        lsp: &LspPdu,
        now_ms: u64,
        actions: &mut Vec<IsisAction>,
    ) {
        if lsp.level2 != self.config.level2 {
            return;
        }
        let is_newer = match self.lsdb.get(&lsp.lsp_id) {
            None => true,
            Some(existing) => lsp.sequence_number > existing.sequence_number,
        };
        // Acknowledge with PSNP back on receiving interface.
        let ack = IsisPdu::Psnp(PsnpPdu {
            level2: self.config.level2,
            source_id: self.config.system_id,
            tlvs: vec![Tlv::LspEntries(vec![LspSummary {
                remaining_lifetime: lsp.remaining_lifetime,
                lsp_id: lsp.lsp_id,
                sequence_number: lsp.sequence_number,
                checksum: lsp.checksum,
            }])],
        });
        actions.push(IsisAction::SendPdu {
            iface: iface.name.clone(),
            dst_mac: ALL_ISS_MAC,
            bytes: ack.encode(),
        });

        if is_newer {
            self.lsdb.insert(lsp.lsp_id, lsp.clone());
            self.flood_lsp(lsp, Some(&iface.name), actions);
            self.spf_delay.trigger(now_ms);
        }
    }

    #[allow(clippy::too_many_lines)]
    fn originate_self_lsp(&mut self) -> LspPdu {
        self.self_seq = self.self_seq.saturating_add(1);
        let mut protos = vec![NLPID_IPV4];
        if self.config.ipv6_enabled {
            protos.push(NLPID_IPV6);
        }
        let mut is_nbrs = Vec::new();
        let mut v4_prefixes = Vec::new();
        let mut v6_prefixes = Vec::new();
        let mut v4_if_addrs = Vec::new();
        let mut v6_if_addrs = Vec::new();

        for iface in &self.config.interfaces {
            if !iface.up {
                continue;
            }
            if let Some(adj) = self.adjacencies.get(&iface.name)
                && adj.state == AdjacencyState::Up
            {
                let mut adj_sids = Vec::new();
                if let Some(sid) = adj.local_adj_sid {
                    adj_sids.push(AdjSidSubTlv {
                        flags: 0x30, // V | L (local 20-bit label)
                        weight: 0,
                        sid,
                    });
                }
                is_nbrs.push(ExtendedIsNeighbor {
                    neighbor_id: adj.system_id,
                    pseudonode: 0,
                    metric: iface.metric,
                    adj_sids,
                });
            }
            if let Some(v4) = iface.ipv4 {
                v4_if_addrs.push(v4.addr());
                let psid = if self.config.sr.enabled
                    && iface.passive
                    && v4.prefix_len() == 32
                    && let Some(idx) = self.config.sr.node_prefix_sid_index
                {
                    Some(PrefixSidSubTlv {
                        flags: 0x40, // N-flag (Node-SID)
                        algorithm: 0,
                        sid: idx,
                    })
                } else {
                    None
                };
                v4_prefixes.push(ExtendedIpPrefix {
                    metric: if iface.passive { 0 } else { iface.metric },
                    prefix_len: v4.prefix_len(),
                    prefix: v4.network(),
                    prefix_sid: psid,
                });
            }
            if self.config.ipv6_enabled {
                if let Some(ll) = iface.ipv6_link_local {
                    v6_if_addrs.push(ll);
                }
                for p in &iface.ipv6_prefixes {
                    v6_prefixes.push(Ipv6Prefix {
                        metric: if iface.passive { 0 } else { iface.metric },
                        prefix_len: p.prefix_len(),
                        prefix: p.network(),
                        prefix_sid: None,
                    });
                }
            }
        }

        let mut tlvs = vec![
            Tlv::AreaAddresses(vec![self.config.area.clone()]),
            Tlv::ProtocolsSupported(protos),
            Tlv::DynamicHostname(self.config.hostname.clone()),
        ];
        if !v4_if_addrs.is_empty() {
            tlvs.push(Tlv::IpInterfaceAddresses(v4_if_addrs));
        }
        if !v6_if_addrs.is_empty() {
            tlvs.push(Tlv::Ipv6InterfaceAddresses(v6_if_addrs));
        }
        if self.config.sr.enabled {
            tlvs.push(Tlv::RouterCapability {
                router_id: self.config.router_id,
                flags: 0,
                srgb: Some(SrCapabilities {
                    flags: 0xC0, // I (IPv4 MPLS) | V (IPv6 MPLS)
                    srgb_base: self.config.sr.srgb_base,
                    srgb_range: self.config.sr.srgb_range,
                }),
                node_msd: Some(self.config.sr.node_msd),
            });
        }
        if !is_nbrs.is_empty() {
            tlvs.push(Tlv::ExtendedIsReachability(is_nbrs));
        }
        if !v4_prefixes.is_empty() {
            tlvs.push(Tlv::ExtendedIpReachability(v4_prefixes));
        }
        if !v6_prefixes.is_empty() {
            tlvs.push(Tlv::Ipv6Reachability(v6_prefixes));
        }

        let lsp_id = LspId {
            system_id: self.config.system_id,
            pseudonode: 0,
            fragment: 0,
        };
        let mut lsp = LspPdu {
            level2: self.config.level2,
            remaining_lifetime: DEFAULT_LSP_LIFETIME,
            lsp_id,
            sequence_number: self.self_seq,
            checksum: 0,
            type_block: if self.config.level2 { 0x03 } else { 0x01 },
            tlvs,
        };
        lsp.finalize();
        self.lsdb.insert(lsp_id, lsp.clone());
        lsp
    }

    fn flood_lsp(&self, lsp: &LspPdu, exclude_iface: Option<&str>, actions: &mut Vec<IsisAction>) {
        let bytes = lsp.encode();
        for (iface, adj) in &self.adjacencies {
            if adj.state != AdjacencyState::Up {
                continue;
            }
            if exclude_iface == Some(iface.as_str()) {
                continue;
            }
            actions.push(IsisAction::SendPdu {
                iface: iface.clone(),
                dst_mac: ALL_ISS_MAC,
                bytes: bytes.clone(),
            });
        }
    }

    fn run_spf(&mut self, actions: &mut Vec<IsisAction>) {
        let peers: Vec<PeerHopInfo> = self
            .adjacencies
            .iter()
            .filter(|(_, a)| a.state == AdjacencyState::Up)
            .map(|(iface, a)| PeerHopInfo {
                interface: iface.clone(),
                system_id: a.system_id,
                ipv4: a.ipv4,
                ipv6: a.ipv6,
                local_adj_sid: a.local_adj_sid,
            })
            .collect();
        let (new_ip, new_mpls) = compute_spf_and_sr(
            self.config.system_id,
            &self.lsdb,
            &self.config.interfaces,
            &peers,
            self.config.sr,
        );
        let updates = diff_fib(&self.installed_ip, &new_ip, &self.installed_mpls, &new_mpls);
        self.installed_ip = new_ip;
        self.installed_mpls = new_mpls;
        if !updates.is_empty() {
            actions.push(IsisAction::Fib(updates));
        }
    }
}
