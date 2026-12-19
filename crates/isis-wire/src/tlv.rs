//! IS-IS TLV and Segment Routing MPLS Sub-TLV codecs (ISO 10589, RFC 5303/5305/5308/8491/8667).

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::error::WireError;
use crate::types::{LspId, SystemId, ThreeWayState};

/// TLV type constants.
pub const TLV_AREA_ADDRESSES: u8 = 1;
/// LSP Entries TLV (used in CSNP/PSNP).
pub const TLV_LSP_ENTRIES: u8 = 9;
/// Extended IS Reachability TLV (RFC 5305 wide metrics).
pub const TLV_EXT_IS_REACH: u8 = 22;
/// Protocols Supported NLPID TLV (RFC 1195).
pub const TLV_PROTOCOLS_SUPPORTED: u8 = 129;
/// IPv4 Interface Address TLV.
pub const TLV_IPV4_IF_ADDR: u8 = 132;
/// Extended IPv4 Reachability TLV (RFC 5305).
pub const TLV_EXT_IPV4_REACH: u8 = 135;
/// Dynamic Hostname TLV (RFC 5301).
pub const TLV_DYNAMIC_HOSTNAME: u8 = 137;
/// IPv6 Interface Address TLV (RFC 5308).
pub const TLV_IPV6_IF_ADDR: u8 = 232;
/// IPv6 Reachability TLV (RFC 5308).
pub const TLV_IPV6_REACH: u8 = 236;
/// P2P Three-Way Adjacency TLV (RFC 5303).
pub const TLV_P2P_THREE_WAY: u8 = 240;
/// Router Capability TLV (RFC 7981 / RFC 8667).
pub const TLV_ROUTER_CAPABILITY: u8 = 242;

/// NLPID for IPv4 (`0xCC`).
pub const NLPID_IPV4: u8 = 0xCC;
/// NLPID for IPv6 (`0x8E`).
pub const NLPID_IPV6: u8 = 0x8E;

/// SR-Capabilities Sub-TLV (RFC 8667 §3.1) inside TLV 242.
pub const SUBTLV_SR_CAPABILITIES: u8 = 2;
/// Node MSD Sub-TLV (RFC 8491) inside TLV 242.
pub const SUBTLV_NODE_MSD: u8 = 23;
/// Prefix-SID Sub-TLV (RFC 8667 §2.1) inside TLV 135 / TLV 236.
pub const SUBTLV_PREFIX_SID: u8 = 3;
/// Adjacency-SID Sub-TLV (RFC 8667 §2.2) inside TLV 22.
pub const SUBTLV_ADJ_SID: u8 = 31;

/// LSP summary entry carried inside CSNP/PSNP (TLV 9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LspSummary {
    /// Remaining lifetime in seconds.
    pub remaining_lifetime: u16,
    /// 8-byte LSP ID.
    pub lsp_id: LspId,
    /// 32-bit sequence number.
    pub sequence_number: u32,
    /// Fletcher-16 checksum.
    pub checksum: u16,
}

/// Adjacency-SID Sub-TLV (RFC 8667 §2.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdjSidSubTlv {
    /// Flags (`F|B|V|L|S|P`). For local dynamic label: `V=0x20 | L=0x10` (`0x30`).
    pub flags: u8,
    /// Load-balancing weight.
    pub weight: u8,
    /// 20-bit MPLS label value (when V & L are set) or 32-bit SID index.
    pub sid: u32,
}

/// Extended IS Reachability neighbor entry (TLV 22, RFC 5305).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtendedIsNeighbor {
    /// Neighbor System ID.
    pub neighbor_id: SystemId,
    /// Pseudonode ID (0 for P2P).
    pub pseudonode: u8,
    /// 24-bit wide metric.
    pub metric: u32,
    /// Optional Adjacency-SID Sub-TLVs.
    pub adj_sids: Vec<AdjSidSubTlv>,
}

/// Prefix-SID Sub-TLV (RFC 8667 §2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrefixSidSubTlv {
    /// Flags (`R=0x80, N=0x40, P=0x20, E=0x10, V=0x08, L=0x04`).
    pub flags: u8,
    /// Algorithm (0 = SPF).
    pub algorithm: u8,
    /// SID index into SRGB (or absolute label when V & L set).
    pub sid: u32,
}

/// Extended IPv4 Reachability entry (TLV 135, RFC 5305).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtendedIpPrefix {
    /// 32-bit wide metric.
    pub metric: u32,
    /// Prefix length (`0..=32`).
    pub prefix_len: u8,
    /// Masked IPv4 prefix.
    pub prefix: Ipv4Addr,
    /// Optional Prefix-SID Sub-TLV (RFC 8667).
    pub prefix_sid: Option<PrefixSidSubTlv>,
}

/// IPv6 Reachability entry (TLV 236, RFC 5308).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv6Prefix {
    /// 32-bit wide metric.
    pub metric: u32,
    /// Prefix length (`0..=128`).
    pub prefix_len: u8,
    /// Masked IPv6 prefix.
    pub prefix: Ipv6Addr,
    /// Optional Prefix-SID Sub-TLV (RFC 8667).
    pub prefix_sid: Option<PrefixSidSubTlv>,
}

/// SR-Capabilities Sub-TLV (RFC 8667 §3.1) advertising the SRGB.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SrCapabilities {
    /// Flags (`I=0x80` MPLS IPv4, `V=0x40` MPLS IPv6).
    pub flags: u8,
    /// SRGB start label (20-bit).
    pub srgb_base: u32,
    /// SRGB range size (number of labels).
    pub srgb_range: u32,
}

/// Typed IS-IS TLV.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tlv {
    /// TLV 1: Area Addresses.
    AreaAddresses(Vec<Vec<u8>>),
    /// TLV 9: LSP Entries (CSNP/PSNP).
    LspEntries(Vec<LspSummary>),
    /// TLV 22: Extended IS Reachability (wide metrics + Adj-SID).
    ExtendedIsReachability(Vec<ExtendedIsNeighbor>),
    /// TLV 129: Protocols Supported.
    ProtocolsSupported(Vec<u8>),
    /// TLV 132: IPv4 Interface Addresses.
    IpInterfaceAddresses(Vec<Ipv4Addr>),
    /// TLV 135: Extended IPv4 Reachability (wide metrics + Prefix-SID).
    ExtendedIpReachability(Vec<ExtendedIpPrefix>),
    /// TLV 137: Dynamic Hostname.
    DynamicHostname(String),
    /// TLV 232: IPv6 Interface Addresses.
    Ipv6InterfaceAddresses(Vec<Ipv6Addr>),
    /// TLV 236: IPv6 Reachability (wide metrics + Prefix-SID).
    Ipv6Reachability(Vec<Ipv6Prefix>),
    /// TLV 240: P2P Three-Way Adjacency (RFC 5303).
    P2pThreeWay {
        /// Adjacency state (`Up`, `Init`, `Down`).
        state: ThreeWayState,
        /// Sender's extended local circuit ID.
        local_circuit_id: u32,
        /// Peer System ID if known.
        neighbor_system_id: Option<SystemId>,
        /// Peer extended circuit ID if known.
        neighbor_circuit_id: Option<u32>,
    },
    /// TLV 242: Router Capability (SR-Capabilities + Node MSD).
    RouterCapability {
        /// 32-bit Router ID.
        router_id: Ipv4Addr,
        /// Capability flags (`S=0x01`, `D=0x02`).
        flags: u8,
        /// Optional SR-Capabilities Sub-TLV (SRGB).
        srgb: Option<SrCapabilities>,
        /// Optional Base MPLS Imposition MSD (Sub-TLV 23, type 1).
        node_msd: Option<u8>,
    },
    /// Unknown TLV preserved verbatim.
    Unknown {
        /// TLV type code.
        tlv_type: u8,
        /// Raw value bytes.
        value: Vec<u8>,
    },
}

impl Tlv {
    /// Encode this TLV into `out` (type + 1-byte length + value).
    #[allow(clippy::too_many_lines)]
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        let mut val = Vec::new();
        let tlv_type = match self {
            Self::AreaAddresses(areas) => {
                for a in areas {
                    val.push(u8::try_from(a.len()).unwrap_or(u8::MAX));
                    val.extend_from_slice(a);
                }
                TLV_AREA_ADDRESSES
            }
            Self::LspEntries(entries) => {
                for e in entries {
                    val.extend_from_slice(&e.remaining_lifetime.to_be_bytes());
                    val.extend_from_slice(&e.lsp_id.to_bytes());
                    val.extend_from_slice(&e.sequence_number.to_be_bytes());
                    val.extend_from_slice(&e.checksum.to_be_bytes());
                }
                TLV_LSP_ENTRIES
            }
            Self::ExtendedIsReachability(nbrs) => {
                for n in nbrs {
                    val.extend_from_slice(&n.neighbor_id.0);
                    val.push(n.pseudonode);
                    let m = n.metric.to_be_bytes();
                    val.extend_from_slice(&m[1..4]);
                    let mut subs = Vec::new();
                    for adj in &n.adj_sids {
                        subs.push(SUBTLV_ADJ_SID);
                        let is_label = (adj.flags & 0x30) == 0x30;
                        if is_label {
                            subs.push(5); // flags(1) + weight(1) + 24-bit label(3)
                            subs.push(adj.flags);
                            subs.push(adj.weight);
                            let l = adj.sid.to_be_bytes();
                            subs.extend_from_slice(&l[1..4]);
                        } else {
                            subs.push(6);
                            subs.push(adj.flags);
                            subs.push(adj.weight);
                            subs.extend_from_slice(&adj.sid.to_be_bytes());
                        }
                    }
                    val.push(u8::try_from(subs.len()).unwrap_or(u8::MAX));
                    val.extend_from_slice(&subs);
                }
                TLV_EXT_IS_REACH
            }
            Self::ProtocolsSupported(protos) => {
                val.extend_from_slice(protos);
                TLV_PROTOCOLS_SUPPORTED
            }
            Self::IpInterfaceAddresses(addrs) => {
                for a in addrs {
                    val.extend_from_slice(&a.octets());
                }
                TLV_IPV4_IF_ADDR
            }
            Self::ExtendedIpReachability(prefixes) => {
                for p in prefixes {
                    val.extend_from_slice(&p.metric.to_be_bytes());
                    let has_sub = p.prefix_sid.is_some();
                    let ctrl = (p.prefix_len & 0x3f) | if has_sub { 0x40 } else { 0x00 };
                    val.push(ctrl);
                    let byte_len = usize::from(p.prefix_len).div_ceil(8);
                    val.extend_from_slice(&p.prefix.octets()[..byte_len]);
                    if let Some(psid) = p.prefix_sid {
                        let sub = encode_prefix_sid(psid);
                        val.push(u8::try_from(sub.len()).unwrap_or(u8::MAX));
                        val.extend_from_slice(&sub);
                    }
                }
                TLV_EXT_IPV4_REACH
            }
            Self::DynamicHostname(name) => {
                val.extend_from_slice(name.as_bytes());
                TLV_DYNAMIC_HOSTNAME
            }
            Self::Ipv6InterfaceAddresses(addrs) => {
                for a in addrs {
                    val.extend_from_slice(&a.octets());
                }
                TLV_IPV6_IF_ADDR
            }
            Self::Ipv6Reachability(prefixes) => {
                for p in prefixes {
                    val.extend_from_slice(&p.metric.to_be_bytes());
                    let ctrl = if p.prefix_sid.is_some() { 0x20 } else { 0x00 };
                    val.push(ctrl);
                    val.push(p.prefix_len);
                    let byte_len = usize::from(p.prefix_len).div_ceil(8);
                    val.extend_from_slice(&p.prefix.octets()[..byte_len]);
                    if let Some(psid) = p.prefix_sid {
                        let sub = encode_prefix_sid(psid);
                        val.push(u8::try_from(sub.len()).unwrap_or(u8::MAX));
                        val.extend_from_slice(&sub);
                    }
                }
                TLV_IPV6_REACH
            }
            Self::P2pThreeWay {
                state,
                local_circuit_id,
                neighbor_system_id,
                neighbor_circuit_id,
            } => {
                val.push(*state as u8);
                val.extend_from_slice(&local_circuit_id.to_be_bytes());
                if let (Some(nsys), Some(ncirc)) = (neighbor_system_id, neighbor_circuit_id) {
                    val.extend_from_slice(&nsys.0);
                    val.extend_from_slice(&ncirc.to_be_bytes());
                }
                TLV_P2P_THREE_WAY
            }
            Self::RouterCapability {
                router_id,
                flags,
                srgb,
                node_msd,
            } => {
                val.extend_from_slice(&router_id.octets());
                val.push(*flags);
                if let Some(sr) = srgb {
                    // Sub-TLV 2: flags(1) + range(3) + SID/Label sub-sub-TLV (type=1, len=3, label(3))
                    val.push(SUBTLV_SR_CAPABILITIES);
                    val.push(9);
                    val.push(sr.flags);
                    let r = sr.srgb_range.to_be_bytes();
                    val.extend_from_slice(&r[1..4]);
                    val.push(1); // SID/Label Sub-TLV
                    val.push(3);
                    let b = sr.srgb_base.to_be_bytes();
                    val.extend_from_slice(&b[1..4]);
                }
                if let Some(msd) = node_msd {
                    val.push(SUBTLV_NODE_MSD);
                    val.push(2);
                    val.push(1); // BMI (Base MPLS Imposition MSD)
                    val.push(*msd);
                }
                TLV_ROUTER_CAPABILITY
            }
            Self::Unknown { tlv_type, value } => {
                val.extend_from_slice(value);
                *tlv_type
            }
        };
        out.push(tlv_type);
        out.push(u8::try_from(val.len()).unwrap_or(u8::MAX));
        out.extend_from_slice(&val);
    }

    /// Decode a sequence of TLVs from `buf`.
    ///
    /// # Errors
    ///
    /// Returns [`WireError`] on truncated or malformed TLV payloads.
    pub fn decode_all(buf: &[u8]) -> Result<Vec<Self>, WireError> {
        let mut out = Vec::new();
        let mut offset = 0;
        while offset < buf.len() {
            if offset + 2 > buf.len() {
                return Err(WireError::Truncated {
                    context: "TLV header",
                    needed: offset + 2,
                    actual: buf.len(),
                });
            }
            let tlv_type = buf[offset];
            let len = usize::from(buf[offset + 1]);
            offset += 2;
            if offset + len > buf.len() {
                return Err(WireError::Truncated {
                    context: "TLV value",
                    needed: offset + len,
                    actual: buf.len(),
                });
            }
            let val = &buf[offset..offset + len];
            offset += len;
            out.push(Self::decode_one(tlv_type, val)?);
        }
        Ok(out)
    }

    fn decode_one(tlv_type: u8, val: &[u8]) -> Result<Self, WireError> {
        match tlv_type {
            TLV_AREA_ADDRESSES => decode_area_addresses(val),
            TLV_LSP_ENTRIES => decode_lsp_entries(val),
            TLV_EXT_IS_REACH => decode_ext_is_reach(val),
            TLV_PROTOCOLS_SUPPORTED => Ok(Self::ProtocolsSupported(val.to_vec())),
            TLV_IPV4_IF_ADDR => Ok(Self::IpInterfaceAddresses(
                val.chunks_exact(4)
                    .map(|c| Ipv4Addr::new(c[0], c[1], c[2], c[3]))
                    .collect(),
            )),
            TLV_EXT_IPV4_REACH => decode_ext_ipv4_reach(val),
            TLV_DYNAMIC_HOSTNAME => Ok(Self::DynamicHostname(
                String::from_utf8_lossy(val).into_owned(),
            )),
            TLV_IPV6_IF_ADDR => Ok(Self::Ipv6InterfaceAddresses(
                val.chunks_exact(16)
                    .map(|c| {
                        let mut a = [0u8; 16];
                        a.copy_from_slice(c);
                        Ipv6Addr::from(a)
                    })
                    .collect(),
            )),
            TLV_IPV6_REACH => decode_ipv6_reach(val),
            TLV_P2P_THREE_WAY => decode_p2p_three_way(val),
            TLV_ROUTER_CAPABILITY => decode_router_cap(val),
            _ => Ok(Self::Unknown {
                tlv_type,
                value: val.to_vec(),
            }),
        }
    }
}

fn encode_prefix_sid(psid: PrefixSidSubTlv) -> Vec<u8> {
    let mut sub = Vec::with_capacity(8);
    sub.push(SUBTLV_PREFIX_SID);
    sub.push(6); // flags(1) + algo(1) + 32-bit index(4)
    sub.push(psid.flags);
    sub.push(psid.algorithm);
    sub.extend_from_slice(&psid.sid.to_be_bytes());
    sub
}

fn decode_prefix_sid_subtlvs(sub: &[u8]) -> Option<PrefixSidSubTlv> {
    let mut off = 0;
    while off + 2 <= sub.len() {
        let st = sub[off];
        let slen = usize::from(sub[off + 1]);
        off += 2;
        if off + slen > sub.len() {
            break;
        }
        let sval = &sub[off..off + slen];
        off += slen;
        if st == SUBTLV_PREFIX_SID && sval.len() >= 5 {
            let flags = sval[0];
            let algorithm = sval[1];
            let sid = if sval.len() >= 6 {
                u32::from_be_bytes([sval[2], sval[3], sval[4], sval[5]])
            } else {
                u32::from_be_bytes([0, sval[2], sval[3], sval[4]])
            };
            return Some(PrefixSidSubTlv {
                flags,
                algorithm,
                sid,
            });
        }
    }
    None
}

fn decode_area_addresses(val: &[u8]) -> Result<Tlv, WireError> {
    let mut areas = Vec::new();
    let mut off = 0;
    while off < val.len() {
        let len = usize::from(val[off]);
        off += 1;
        if off + len > val.len() {
            return Err(WireError::Truncated {
                context: "Area Address",
                needed: off + len,
                actual: val.len(),
            });
        }
        areas.push(val[off..off + len].to_vec());
        off += len;
    }
    Ok(Tlv::AreaAddresses(areas))
}

fn decode_lsp_entries(val: &[u8]) -> Result<Tlv, WireError> {
    let mut entries = Vec::new();
    for c in val.chunks_exact(16) {
        entries.push(LspSummary {
            remaining_lifetime: u16::from_be_bytes([c[0], c[1]]),
            lsp_id: LspId::from_slice(&c[2..10])?,
            sequence_number: u32::from_be_bytes([c[10], c[11], c[12], c[13]]),
            checksum: u16::from_be_bytes([c[14], c[15]]),
        });
    }
    Ok(Tlv::LspEntries(entries))
}

fn decode_ext_is_reach(val: &[u8]) -> Result<Tlv, WireError> {
    let mut nbrs = Vec::new();
    let mut off = 0;
    while off + 11 <= val.len() {
        let neighbor_id = SystemId([
            val[off],
            val[off + 1],
            val[off + 2],
            val[off + 3],
            val[off + 4],
            val[off + 5],
        ]);
        let pseudonode = val[off + 6];
        let metric = u32::from_be_bytes([0, val[off + 7], val[off + 8], val[off + 9]]);
        let sub_len = usize::from(val[off + 10]);
        off += 11;
        if off + sub_len > val.len() {
            return Err(WireError::Truncated {
                context: "Extended IS Reachability sub-TLVs",
                needed: off + sub_len,
                actual: val.len(),
            });
        }
        let sub = &val[off..off + sub_len];
        off += sub_len;
        let mut adj_sids = Vec::new();
        let mut soff = 0;
        while soff + 2 <= sub.len() {
            let st = sub[soff];
            let slen = usize::from(sub[soff + 1]);
            soff += 2;
            if soff + slen > sub.len() {
                break;
            }
            let sval = &sub[soff..soff + slen];
            soff += slen;
            if st == SUBTLV_ADJ_SID && sval.len() >= 5 {
                let flags = sval[0];
                let weight = sval[1];
                let sid = if sval.len() == 5 {
                    u32::from_be_bytes([0, sval[2], sval[3], sval[4]])
                } else {
                    u32::from_be_bytes([sval[2], sval[3], sval[4], sval[5]])
                };
                adj_sids.push(AdjSidSubTlv { flags, weight, sid });
            }
        }
        nbrs.push(ExtendedIsNeighbor {
            neighbor_id,
            pseudonode,
            metric,
            adj_sids,
        });
    }
    Ok(Tlv::ExtendedIsReachability(nbrs))
}

fn decode_ext_ipv4_reach(val: &[u8]) -> Result<Tlv, WireError> {
    let mut prefixes = Vec::new();
    let mut off = 0;
    while off + 5 <= val.len() {
        let metric = u32::from_be_bytes([val[off], val[off + 1], val[off + 2], val[off + 3]]);
        let ctrl = val[off + 4];
        off += 5;
        let has_sub = (ctrl & 0x40) != 0;
        let prefix_len = ctrl & 0x3f;
        if prefix_len > 32 {
            return Err(WireError::InvalidPrefixLength(prefix_len));
        }
        let byte_len = usize::from(prefix_len).div_ceil(8);
        if off + byte_len > val.len() {
            return Err(WireError::Truncated {
                context: "Extended IPv4 prefix",
                needed: off + byte_len,
                actual: val.len(),
            });
        }
        let mut octets = [0u8; 4];
        octets[..byte_len].copy_from_slice(&val[off..off + byte_len]);
        off += byte_len;
        let mut prefix_sid = None;
        if has_sub {
            if off >= val.len() {
                return Err(WireError::Truncated {
                    context: "Extended IPv4 sub-TLV length",
                    needed: off + 1,
                    actual: val.len(),
                });
            }
            let sub_len = usize::from(val[off]);
            off += 1;
            if off + sub_len > val.len() {
                return Err(WireError::Truncated {
                    context: "Extended IPv4 sub-TLVs",
                    needed: off + sub_len,
                    actual: val.len(),
                });
            }
            prefix_sid = decode_prefix_sid_subtlvs(&val[off..off + sub_len]);
            off += sub_len;
        }
        prefixes.push(ExtendedIpPrefix {
            metric,
            prefix_len,
            prefix: Ipv4Addr::from(octets),
            prefix_sid,
        });
    }
    Ok(Tlv::ExtendedIpReachability(prefixes))
}

fn decode_ipv6_reach(val: &[u8]) -> Result<Tlv, WireError> {
    let mut prefixes = Vec::new();
    let mut off = 0;
    while off + 6 <= val.len() {
        let metric = u32::from_be_bytes([val[off], val[off + 1], val[off + 2], val[off + 3]]);
        let ctrl = val[off + 4];
        let prefix_len = val[off + 5];
        off += 6;
        if prefix_len > 128 {
            return Err(WireError::InvalidPrefixLength(prefix_len));
        }
        let byte_len = usize::from(prefix_len).div_ceil(8);
        if off + byte_len > val.len() {
            return Err(WireError::Truncated {
                context: "IPv6 Reachability prefix",
                needed: off + byte_len,
                actual: val.len(),
            });
        }
        let mut octets = [0u8; 16];
        octets[..byte_len].copy_from_slice(&val[off..off + byte_len]);
        off += byte_len;
        let mut prefix_sid = None;
        if (ctrl & 0x20) != 0 {
            if off >= val.len() {
                return Err(WireError::Truncated {
                    context: "IPv6 Reachability sub-TLV length",
                    needed: off + 1,
                    actual: val.len(),
                });
            }
            let sub_len = usize::from(val[off]);
            off += 1;
            if off + sub_len > val.len() {
                return Err(WireError::Truncated {
                    context: "IPv6 Reachability sub-TLVs",
                    needed: off + sub_len,
                    actual: val.len(),
                });
            }
            prefix_sid = decode_prefix_sid_subtlvs(&val[off..off + sub_len]);
            off += sub_len;
        }
        prefixes.push(Ipv6Prefix {
            metric,
            prefix_len,
            prefix: Ipv6Addr::from(octets),
            prefix_sid,
        });
    }
    Ok(Tlv::Ipv6Reachability(prefixes))
}

fn decode_p2p_three_way(val: &[u8]) -> Result<Tlv, WireError> {
    if val.len() < 5 {
        return Err(WireError::Truncated {
            context: "P2P Three-Way TLV",
            needed: 5,
            actual: val.len(),
        });
    }
    let state = ThreeWayState::try_from(val[0])?;
    let local_circuit_id = u32::from_be_bytes([val[1], val[2], val[3], val[4]]);
    let (neighbor_system_id, neighbor_circuit_id) = if val.len() >= 15 {
        (
            Some(SystemId([val[5], val[6], val[7], val[8], val[9], val[10]])),
            Some(u32::from_be_bytes([val[11], val[12], val[13], val[14]])),
        )
    } else {
        (None, None)
    };
    Ok(Tlv::P2pThreeWay {
        state,
        local_circuit_id,
        neighbor_system_id,
        neighbor_circuit_id,
    })
}

fn decode_router_cap(val: &[u8]) -> Result<Tlv, WireError> {
    if val.len() < 5 {
        return Err(WireError::Truncated {
            context: "Router Capability TLV",
            needed: 5,
            actual: val.len(),
        });
    }
    let router_id = Ipv4Addr::new(val[0], val[1], val[2], val[3]);
    let flags = val[4];
    let mut srgb = None;
    let mut node_msd = None;
    let mut off = 5;
    while off + 2 <= val.len() {
        let st = val[off];
        let slen = usize::from(val[off + 1]);
        off += 2;
        if off + slen > val.len() {
            break;
        }
        let sval = &val[off..off + slen];
        off += slen;
        if st == SUBTLV_SR_CAPABILITIES && sval.len() >= 9 {
            let sr_flags = sval[0];
            let srgb_range = u32::from_be_bytes([0, sval[1], sval[2], sval[3]]);
            let srgb_base = u32::from_be_bytes([0, sval[6], sval[7], sval[8]]);
            srgb = Some(SrCapabilities {
                flags: sr_flags,
                srgb_base,
                srgb_range,
            });
        } else if st == SUBTLV_NODE_MSD && sval.len() >= 2 && sval[0] == 1 {
            node_msd = Some(sval[1]);
        }
    }
    Ok(Tlv::RouterCapability {
        router_id,
        flags,
        srgb,
        node_msd,
    })
}
