//! IS-IS PDU codecs (P2P IIH, LAN IIH, L1/L2 LSP, CSNP, PSNP).

use crate::checksum::{iso_fletcher16, verify_iso_fletcher16};
use crate::error::WireError;
use crate::tlv::Tlv;
use crate::types::{LspId, PduType, SystemId};

/// Intradomain Routing Protocol Discriminator for IS-IS (`0x83`).
pub const ISIS_DISCRIMINATOR: u8 = 0x83;

/// Point-to-Point IIH PDU (Type 17).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P2pHelloPdu {
    /// Circuit type (1=L1, 2=L2, 3=L1/L2).
    pub circuit_type: u8,
    /// Sender System ID.
    pub source_id: SystemId,
    /// Holding timer in seconds.
    pub holding_time: u16,
    /// Local circuit ID.
    pub local_circuit_id: u8,
    /// TLVs.
    pub tlvs: Vec<Tlv>,
}

/// Level 1 / Level 2 LSP PDU (Types 18 / 20).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LspPdu {
    /// `true` for Level 2 LSP, `false` for Level 1 LSP.
    pub level2: bool,
    /// Remaining lifetime in seconds (`0` = purge).
    pub remaining_lifetime: u16,
    /// 8-byte LSP ID.
    pub lsp_id: LspId,
    /// 32-bit sequence number.
    pub sequence_number: u32,
    /// ISO Fletcher-16 checksum.
    pub checksum: u16,
    /// Type block flags (`P | ATT | OL | IS-Type`).
    pub type_block: u8,
    /// TLVs.
    pub tlvs: Vec<Tlv>,
}

impl LspPdu {
    /// Compute and update `self.checksum` over the encoded LSP.
    pub fn finalize(&mut self) {
        let encoded = self.encode();
        if encoded.len() >= 26 {
            self.checksum = u16::from_be_bytes([encoded[24], encoded[25]]);
        }
    }

    /// Encode this LSP PDU into wire bytes (computing length and Fletcher-16 checksum).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let pdu_type = if self.level2 {
            PduType::L2Lsp
        } else {
            PduType::L1Lsp
        };
        let mut out = Vec::with_capacity(64);
        write_common_header(&mut out, 27, pdu_type);
        out.extend_from_slice(&0u16.to_be_bytes()); // pdu_length placeholder
        out.extend_from_slice(&self.remaining_lifetime.to_be_bytes());
        out.extend_from_slice(&self.lsp_id.to_bytes());
        out.extend_from_slice(&self.sequence_number.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes()); // checksum placeholder at byte 24
        out.push(self.type_block);
        for tlv in &self.tlvs {
            tlv.encode_into(&mut out);
        }
        let len = u16::try_from(out.len()).unwrap_or(u16::MAX);
        out[8..10].copy_from_slice(&len.to_be_bytes());
        let csum = iso_fletcher16(&out[12..], 12);
        out[24..26].copy_from_slice(&csum.to_be_bytes());
        out
    }
}

/// Complete Sequence Numbers PDU (CSNP, Types 24 / 25).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CsnpPdu {
    /// `true` for Level 2 CSNP, `false` for Level 1 CSNP.
    pub level2: bool,
    /// Source router System ID + circuit ID (7 bytes; stored as `SystemId` + 0).
    pub source_id: SystemId,
    /// Start LSP ID of range.
    pub start_lsp_id: LspId,
    /// End LSP ID of range.
    pub end_lsp_id: LspId,
    /// TLVs (typically `Tlv::LspEntries`).
    pub tlvs: Vec<Tlv>,
}

/// Partial Sequence Numbers PDU (PSNP, Types 26 / 27).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PsnpPdu {
    /// `true` for Level 2 PSNP, `false` for Level 1 PSNP.
    pub level2: bool,
    /// Source router System ID.
    pub source_id: SystemId,
    /// TLVs (typically `Tlv::LspEntries`).
    pub tlvs: Vec<Tlv>,
}

/// Decoded IS-IS PDU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IsisPdu {
    /// Point-to-Point IIH.
    P2pHello(P2pHelloPdu),
    /// Level 1 or Level 2 LSP.
    Lsp(LspPdu),
    /// Level 1 or Level 2 CSNP.
    Csnp(CsnpPdu),
    /// Level 1 or Level 2 PSNP.
    Psnp(PsnpPdu),
}

impl IsisPdu {
    /// Encode this PDU into wire bytes.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::P2pHello(h) => {
                let mut out = Vec::with_capacity(64);
                write_common_header(&mut out, 20, PduType::P2pIih);
                out.push(h.circuit_type);
                out.extend_from_slice(&h.source_id.0);
                out.extend_from_slice(&h.holding_time.to_be_bytes());
                out.extend_from_slice(&0u16.to_be_bytes()); // pdu_length at 17..19
                out.push(h.local_circuit_id);
                for tlv in &h.tlvs {
                    tlv.encode_into(&mut out);
                }
                let len = u16::try_from(out.len()).unwrap_or(u16::MAX);
                out[17..19].copy_from_slice(&len.to_be_bytes());
                out
            }
            Self::Lsp(lsp) => lsp.encode(),
            Self::Csnp(c) => {
                let pdu_type = if c.level2 {
                    PduType::L2Csnp
                } else {
                    PduType::L1Csnp
                };
                let mut out = Vec::with_capacity(64);
                write_common_header(&mut out, 33, pdu_type);
                out.extend_from_slice(&0u16.to_be_bytes()); // pdu_length at 8..10
                out.extend_from_slice(&c.source_id.0);
                out.push(0);
                out.extend_from_slice(&c.start_lsp_id.to_bytes());
                out.extend_from_slice(&c.end_lsp_id.to_bytes());
                for tlv in &c.tlvs {
                    tlv.encode_into(&mut out);
                }
                let len = u16::try_from(out.len()).unwrap_or(u16::MAX);
                out[8..10].copy_from_slice(&len.to_be_bytes());
                out
            }
            Self::Psnp(p) => {
                let pdu_type = if p.level2 {
                    PduType::L2Psnp
                } else {
                    PduType::L1Psnp
                };
                let mut out = Vec::with_capacity(64);
                write_common_header(&mut out, 17, pdu_type);
                out.extend_from_slice(&0u16.to_be_bytes()); // pdu_length at 8..10
                out.extend_from_slice(&p.source_id.0);
                out.push(0);
                for tlv in &p.tlvs {
                    tlv.encode_into(&mut out);
                }
                let len = u16::try_from(out.len()).unwrap_or(u16::MAX);
                out[8..10].copy_from_slice(&len.to_be_bytes());
                out
            }
        }
    }

    /// Decode and validate an IS-IS PDU from raw bytes (after the 3-byte LLC header).
    ///
    /// # Errors
    ///
    /// Returns [`WireError`] on truncation, bad discriminator, invalid checksum, or bad TLV.
    pub fn decode(buf: &[u8]) -> Result<Self, WireError> {
        if buf.len() < 8 {
            return Err(WireError::Truncated {
                context: "IS-IS common header",
                needed: 8,
                actual: buf.len(),
            });
        }
        if buf[0] != ISIS_DISCRIMINATOR {
            return Err(WireError::InvalidDiscriminator(buf[0]));
        }
        let pdu_type = PduType::try_from(buf[4])?;
        match pdu_type {
            PduType::P2pIih => decode_p2p_hello(buf),
            PduType::L1Lsp => decode_lsp(buf, false),
            PduType::L2Lsp => decode_lsp(buf, true),
            PduType::L1Csnp => decode_csnp(buf, false),
            PduType::L2Csnp => decode_csnp(buf, true),
            PduType::L1Psnp => decode_psnp(buf, false),
            PduType::L2Psnp => decode_psnp(buf, true),
            PduType::LanL1Iih | PduType::LanL2Iih => Err(WireError::InvalidPduType(pdu_type as u8)),
        }
    }
}

fn write_common_header(out: &mut Vec<u8>, hdr_len: u8, pdu_type: PduType) {
    out.push(ISIS_DISCRIMINATOR);
    out.push(hdr_len);
    out.push(1); // version/protocol ID extension
    out.push(0); // ID length (0 = 6 octets)
    out.push(pdu_type as u8);
    out.push(1); // version
    out.push(0); // reserved
    out.push(0); // max area addresses (0 = 3)
}

fn decode_p2p_hello(buf: &[u8]) -> Result<IsisPdu, WireError> {
    if buf.len() < 20 {
        return Err(WireError::Truncated {
            context: "P2P IIH",
            needed: 20,
            actual: buf.len(),
        });
    }
    let declared = usize::from(u16::from_be_bytes([buf[17], buf[18]]));
    if declared < 20 || declared > buf.len() {
        return Err(WireError::InvalidLength {
            declared,
            actual: buf.len(),
        });
    }
    let tlvs = Tlv::decode_all(&buf[20..declared])?;
    Ok(IsisPdu::P2pHello(P2pHelloPdu {
        circuit_type: buf[8],
        source_id: SystemId([buf[9], buf[10], buf[11], buf[12], buf[13], buf[14]]),
        holding_time: u16::from_be_bytes([buf[15], buf[16]]),
        local_circuit_id: buf[19],
        tlvs,
    }))
}

fn decode_lsp(buf: &[u8], level2: bool) -> Result<IsisPdu, WireError> {
    if buf.len() < 27 {
        return Err(WireError::Truncated {
            context: "LSP",
            needed: 27,
            actual: buf.len(),
        });
    }
    let declared = usize::from(u16::from_be_bytes([buf[8], buf[9]]));
    if declared < 27 || declared > buf.len() {
        return Err(WireError::InvalidLength {
            declared,
            actual: buf.len(),
        });
    }
    let slice = &buf[..declared];
    let actual_csum = u16::from_be_bytes([slice[24], slice[25]]);
    if actual_csum != 0 && !verify_iso_fletcher16(&slice[12..]) {
        let expected = iso_fletcher16(&slice[12..], 12);
        return Err(WireError::InvalidChecksum {
            expected,
            actual: actual_csum,
        });
    }
    let tlvs = Tlv::decode_all(&slice[27..])?;
    Ok(IsisPdu::Lsp(LspPdu {
        level2,
        remaining_lifetime: u16::from_be_bytes([slice[10], slice[11]]),
        lsp_id: LspId::from_slice(&slice[12..20])?,
        sequence_number: u32::from_be_bytes([slice[20], slice[21], slice[22], slice[23]]),
        checksum: actual_csum,
        type_block: slice[26],
        tlvs,
    }))
}

fn decode_csnp(buf: &[u8], level2: bool) -> Result<IsisPdu, WireError> {
    if buf.len() < 33 {
        return Err(WireError::Truncated {
            context: "CSNP",
            needed: 33,
            actual: buf.len(),
        });
    }
    let declared = usize::from(u16::from_be_bytes([buf[8], buf[9]]));
    if declared < 33 || declared > buf.len() {
        return Err(WireError::InvalidLength {
            declared,
            actual: buf.len(),
        });
    }
    let tlvs = Tlv::decode_all(&buf[33..declared])?;
    Ok(IsisPdu::Csnp(CsnpPdu {
        level2,
        source_id: SystemId([buf[10], buf[11], buf[12], buf[13], buf[14], buf[15]]),
        start_lsp_id: LspId::from_slice(&buf[17..25])?,
        end_lsp_id: LspId::from_slice(&buf[25..33])?,
        tlvs,
    }))
}

fn decode_psnp(buf: &[u8], level2: bool) -> Result<IsisPdu, WireError> {
    if buf.len() < 17 {
        return Err(WireError::Truncated {
            context: "PSNP",
            needed: 17,
            actual: buf.len(),
        });
    }
    let declared = usize::from(u16::from_be_bytes([buf[8], buf[9]]));
    if declared < 17 || declared > buf.len() {
        return Err(WireError::InvalidLength {
            declared,
            actual: buf.len(),
        });
    }
    let tlvs = Tlv::decode_all(&buf[17..declared])?;
    Ok(IsisPdu::Psnp(PsnpPdu {
        level2,
        source_id: SystemId([buf[10], buf[11], buf[12], buf[13], buf[14], buf[15]]),
        tlvs,
    }))
}
