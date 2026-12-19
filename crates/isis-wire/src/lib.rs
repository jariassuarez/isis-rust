//! Zero-panic IS-IS (ISO/IEC 10589) and Segment Routing MPLS (RFC 8667) PDU/TLV codecs.

pub mod checksum;
pub mod error;
pub mod pdu;
pub mod tlv;
pub mod types;

pub use error::WireError;
pub use pdu::{CsnpPdu, ISIS_DISCRIMINATOR, IsisPdu, LspPdu, P2pHelloPdu, PsnpPdu};
pub use tlv::{
    AdjSidSubTlv, ExtendedIpPrefix, ExtendedIsNeighbor, Ipv6Prefix, LspSummary, NLPID_IPV4,
    NLPID_IPV6, PrefixSidSubTlv, SrCapabilities, Tlv,
};
pub use types::{Level, LspId, Net, PduType, SystemId, ThreeWayState};

/// IEEE 802.2 LLC header for IS-IS (`DSAP=0xFE, SSAP=0xFE, Control=0x03`).
pub const LLC_HEADER: [u8; 3] = [0xfe, 0xfe, 0x03];
/// `AllL1IS` multicast MAC address (`01:80:c2:00:00:14`).
pub const ALL_L1_IS_MAC: [u8; 6] = [0x01, 0x80, 0xc2, 0x00, 0x00, 0x14];
/// `AllL2IS` multicast MAC address (`01:80:c2:00:00:15`).
pub const ALL_L2_IS_MAC: [u8; 6] = [0x01, 0x80, 0xc2, 0x00, 0x00, 0x15];
/// `AllISs` multicast MAC address (`09:00:2b:00:00:05`, used on P2P links).
pub const ALL_ISS_MAC: [u8; 6] = [0x09, 0x00, 0x2b, 0x00, 0x00, 0x05];
/// Default LSP maximum lifetime in seconds (1200s, ISO 10589).
pub const DEFAULT_LSP_LIFETIME: u16 = 1200;

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use proptest::prelude::*;

    use super::*;

    #[test]
    #[allow(clippy::too_many_lines)]
    fn all_isis_pdus_and_sr_tlvs_roundtrip() {
        let sys1 = SystemId([0x19, 0x21, 0x68, 0x00, 0x10, 0x01]);
        let sys2 = SystemId([0x19, 0x21, 0x68, 0x00, 0x10, 0x02]);
        let lsp_id = LspId {
            system_id: sys1,
            pseudonode: 0,
            fragment: 0,
        };

        let mut lsp = LspPdu {
            level2: true,
            remaining_lifetime: 1200,
            lsp_id,
            sequence_number: 1,
            checksum: 0,
            type_block: 0x03,
            tlvs: vec![
                Tlv::AreaAddresses(vec![vec![0x49, 0x00, 0x01]]),
                Tlv::ProtocolsSupported(vec![NLPID_IPV4, NLPID_IPV6]),
                Tlv::DynamicHostname("sat-1".to_string()),
                Tlv::IpInterfaceAddresses(vec![Ipv4Addr::new(10, 0, 1, 1)]),
                Tlv::Ipv6InterfaceAddresses(vec![Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)]),
                Tlv::RouterCapability {
                    router_id: Ipv4Addr::new(10, 255, 0, 1),
                    flags: 0,
                    srgb: Some(SrCapabilities {
                        flags: 0xC0,
                        srgb_base: 16000,
                        srgb_range: 8000,
                    }),
                    node_msd: Some(8),
                },
                Tlv::ExtendedIsReachability(vec![ExtendedIsNeighbor {
                    neighbor_id: sys2,
                    pseudonode: 0,
                    metric: 10,
                    adj_sids: vec![AdjSidSubTlv {
                        flags: 0x30,
                        weight: 0,
                        sid: 24001,
                    }],
                }]),
                Tlv::ExtendedIpReachability(vec![ExtendedIpPrefix {
                    metric: 0,
                    prefix_len: 32,
                    prefix: Ipv4Addr::new(10, 255, 0, 1),
                    prefix_sid: Some(PrefixSidSubTlv {
                        flags: 0x40, // N-flag
                        algorithm: 0,
                        sid: 1,
                    }),
                }]),
                Tlv::Ipv6Reachability(vec![Ipv6Prefix {
                    metric: 0,
                    prefix_len: 128,
                    prefix: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
                    prefix_sid: Some(PrefixSidSubTlv {
                        flags: 0x40,
                        algorithm: 0,
                        sid: 101,
                    }),
                }]),
            ],
        };
        lsp.finalize();

        let summary = LspSummary {
            remaining_lifetime: 1200,
            lsp_id,
            sequence_number: 1,
            checksum: lsp.checksum,
        };

        let pdus = vec![
            IsisPdu::P2pHello(P2pHelloPdu {
                circuit_type: 2,
                source_id: sys1,
                holding_time: 6,
                local_circuit_id: 1,
                tlvs: vec![
                    Tlv::AreaAddresses(vec![vec![0x49, 0x00, 0x01]]),
                    Tlv::ProtocolsSupported(vec![NLPID_IPV4, NLPID_IPV6]),
                    Tlv::P2pThreeWay {
                        state: ThreeWayState::Up,
                        local_circuit_id: 1,
                        neighbor_system_id: Some(sys2),
                        neighbor_circuit_id: Some(2),
                    },
                ],
            }),
            IsisPdu::Lsp(lsp),
            IsisPdu::Csnp(CsnpPdu {
                level2: true,
                source_id: sys1,
                start_lsp_id: LspId::default(),
                end_lsp_id: LspId {
                    system_id: SystemId([0xff; 6]),
                    pseudonode: 0xff,
                    fragment: 0xff,
                },
                tlvs: vec![Tlv::LspEntries(vec![summary])],
            }),
            IsisPdu::Psnp(PsnpPdu {
                level2: true,
                source_id: sys1,
                tlvs: vec![Tlv::LspEntries(vec![summary])],
            }),
        ];

        for pdu in pdus {
            let bytes = pdu.encode();
            let decoded = IsisPdu::decode(&bytes);
            assert_eq!(decoded, Ok(pdu));
        }
    }

    proptest! {
        #[test]
        fn arbitrary_bytes_never_panic_isis_decode(data in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = IsisPdu::decode(&data);
        }
    }
}
