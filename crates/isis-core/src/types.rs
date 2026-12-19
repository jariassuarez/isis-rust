//! Core domain types, SR-MPLS configuration, RIB/LFIB entries, and snapshots for `isis-core`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use isis_wire::SystemId;
use serde::{Deserialize, Serialize};

/// IS-IS P2P adjacency state (RFC 5303).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum AdjacencyState {
    /// No recent Hellos from neighbor.
    Down,
    /// Neighbor Hello received, 3-way handshake in progress.
    Init,
    /// Bidirectional 3-way adjacency established.
    Up,
}

/// IETF RFC 8405 SPF delay parameters (milliseconds).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpfDelayConfig {
    /// Initial delay before first SPF run (ms).
    pub init_delay_ms: u64,
    /// Short delay during transient bursts (ms).
    pub short_delay_ms: u64,
    /// Long delay during sustained instability (ms).
    pub long_delay_ms: u64,
    /// Holddown timer before returning to Quiet state (ms).
    pub holddown_ms: u64,
    /// Time-to-learn window before entering `LongWait` (ms).
    pub time_to_learn_ms: u64,
}

impl Default for SpfDelayConfig {
    fn default() -> Self {
        Self {
            init_delay_ms: 50,
            short_delay_ms: 100,
            long_delay_ms: 5000,
            holddown_ms: 5000,
            time_to_learn_ms: 500,
        }
    }
}

/// Segment Routing MPLS (RFC 8667) node configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SegmentRoutingConfig {
    /// Enable IS-IS Segment Routing MPLS.
    pub enabled: bool,
    /// SRGB start label (default `16000`).
    pub srgb_base: u32,
    /// SRGB label count (default `8000`, covering `16000..=23999`).
    pub srgb_range: u32,
    /// Node Maximum SID Depth (RFC 8491, default `8`).
    pub node_msd: u8,
    /// Optional Prefix-SID index advertised for this node's loopback `/32`.
    pub node_prefix_sid_index: Option<u32>,
}

impl Default for SegmentRoutingConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            srgb_base: 16000,
            srgb_range: 8000,
            node_msd: 8,
            node_prefix_sid_index: None,
        }
    }
}

/// Per-interface runtime configuration passed into [`crate::IsisEngine`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceConfig {
    /// Linux interface name (e.g. `lo`, `eth0`).
    pub name: String,
    /// Kernel interface index (used as local circuit ID).
    pub if_index: u32,
    /// Primary IPv4 address + mask, if assigned.
    pub ipv4: Option<Ipv4Net>,
    /// Link-local IPv6 address, if assigned.
    pub ipv6_link_local: Option<Ipv6Addr>,
    /// Global/ULA IPv6 prefixes assigned on this interface.
    pub ipv6_prefixes: Vec<Ipv6Net>,
    /// Wide metric (`1..=16_777_214`).
    pub metric: u32,
    /// Hello interval in seconds.
    pub hello_interval: u16,
    /// Hello multiplier (`hold_time = hello_interval * hello_multiplier`).
    pub hello_multiplier: u16,
    /// Passive interface (prefixes advertised without sending Hellos).
    pub passive: bool,
    /// Whether the interface link is currently up.
    pub up: bool,
}

/// Complete engine configuration snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineConfig {
    /// Router hostname advertised in Dynamic Hostname TLV (137).
    pub hostname: String,
    /// 32-bit Router ID (used in TLV 242 Router Capability).
    pub router_id: Ipv4Addr,
    /// ISO Area address bytes (e.g. `[0x49, 0x00, 0x01]`).
    pub area: Vec<u8>,
    /// 6-byte ISO System ID.
    pub system_id: SystemId,
    /// Run at Level 2 (`true`, default) or Level 1 (`false`).
    pub level2: bool,
    /// Enable IPv6 routing (RFC 5308).
    pub ipv6_enabled: bool,
    /// Minimum LSP regeneration interval in milliseconds.
    pub lsp_gen_interval_ms: u64,
    /// IETF RFC 8405 SPF delay parameters.
    pub spf_delay: SpfDelayConfig,
    /// Segment Routing MPLS configuration.
    pub sr: SegmentRoutingConfig,
    /// Participating interfaces.
    pub interfaces: Vec<InterfaceConfig>,
}

/// Single next-hop for an IP or MPLS route.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Nexthop {
    /// Outgoing interface name.
    pub interface: String,
    /// Next-hop IP address, if resolved.
    pub gateway: Option<IpAddr>,
}

/// Computed IPv4/IPv6 routing table entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteEntry {
    /// Destination prefix.
    pub prefix: IpNet,
    /// Equal-cost next-hops.
    pub nexthops: Vec<Nexthop>,
    /// Wide metric path cost.
    pub metric: u32,
    /// Optional MPLS label to push on ingress when SR-MPLS is active.
    pub mpls_push_label: Option<u32>,
}

/// MPLS LFIB switching action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MplsLabelAction {
    /// Pop top label (Penultimate Hop Popping / Adj-SID).
    Pop,
    /// Swap top label for `out_label`.
    Swap(u32),
}

/// Computed MPLS LFIB entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MplsLabelEntry {
    /// Incoming local MPLS label (`16..=1_048_575`).
    pub in_label: u32,
    /// Switching action (`Pop` or `Swap`).
    pub action: MplsLabelAction,
    /// Outgoing next-hop.
    pub nexthop: Nexthop,
}

/// Incremental IP + MPLS FIB update emitted by [`crate::IsisEngine`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum FibUpdate {
    /// Install or replace an IPv4/IPv6 route (optionally with MPLS push encap).
    InstallIp(RouteEntry),
    /// Remove a previously installed IP route.
    RemoveIp(IpNet),
    /// Install or replace an MPLS LFIB label entry.
    InstallMpls(MplsLabelEntry),
    /// Remove a previously installed MPLS LFIB label entry.
    RemoveMpls(u32),
}

/// Serializable adjacency snapshot for RPC/CLI inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdjacencySnapshot {
    /// Interface name.
    pub interface: String,
    /// Neighbor System ID string.
    pub system_id: String,
    /// Neighbor IPv4 address if learned.
    pub ipv4: Option<Ipv4Addr>,
    /// Neighbor IPv6 link-local address if learned.
    pub ipv6: Option<Ipv6Addr>,
    /// Current 3-way state.
    pub state: AdjacencyState,
    /// Remaining hold timer in milliseconds.
    pub hold_remaining_ms: u64,
}

/// Serializable LSDB entry summary for RPC/CLI inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LsdbEntrySnapshot {
    /// LSP ID string.
    pub lsp_id: String,
    /// Sequence number.
    pub sequence_number: u32,
    /// Remaining lifetime in seconds.
    pub remaining_lifetime: u16,
    /// Checksum.
    pub checksum: u16,
    /// Dynamic hostname if advertised.
    pub hostname: Option<String>,
}

/// Full daemon status snapshot returned over `isis-rpc`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineSnapshot {
    /// Local System ID.
    pub system_id: String,
    /// Local Router ID.
    pub router_id: Ipv4Addr,
    /// Active adjacencies.
    pub adjacencies: Vec<AdjacencySnapshot>,
    /// Installed LSDB summaries.
    pub lsdb: Vec<LsdbEntrySnapshot>,
    /// Installed IP routes.
    pub routes: Vec<RouteEntry>,
    /// Installed MPLS LFIB entries.
    pub labels: Vec<MplsLabelEntry>,
}
