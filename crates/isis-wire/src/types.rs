//! Fundamental IS-IS identifiers: `SystemId`, `LspId`, `Net`, `Level`, and `PduType`.

use std::fmt;
use std::str::FromStr;

use crate::error::WireError;

/// 6-byte IS-IS System ID (formatted as `xxxx.xxxx.xxxx`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct SystemId(pub [u8; 6]);

impl fmt::Display for SystemId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:02x}{:02x}.{:02x}{:02x}.{:02x}{:02x}",
            self.0[0], self.0[1], self.0[2], self.0[3], self.0[4], self.0[5]
        )
    }
}

impl FromStr for SystemId {
    type Err = WireError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let hex: String = s.chars().filter(|c| *c != '.').collect();
        if hex.len() != 12 {
            return Err(WireError::InvalidNet(format!(
                "SystemId must be 12 hex digits, got {s:?}"
            )));
        }
        let mut out = [0u8; 6];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
                .map_err(|_| WireError::InvalidNet(format!("invalid hex in SystemId {s:?}")))?;
        }
        Ok(Self(out))
    }
}

/// 8-byte IS-IS LSP identifier (`SystemId` + pseudonode ID + fragment number).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct LspId {
    /// Originating router System ID.
    pub system_id: SystemId,
    /// Pseudonode ID (0 for non-pseudonode LSP).
    pub pseudonode: u8,
    /// Fragment number (0 for base LSP).
    pub fragment: u8,
}

impl LspId {
    /// Encode into 8 bytes.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; 8] {
        [
            self.system_id.0[0],
            self.system_id.0[1],
            self.system_id.0[2],
            self.system_id.0[3],
            self.system_id.0[4],
            self.system_id.0[5],
            self.pseudonode,
            self.fragment,
        ]
    }

    /// Decode from an 8-byte slice.
    ///
    /// # Errors
    ///
    /// Returns [`WireError::Truncated`] if fewer than 8 bytes remain.
    pub fn from_slice(buf: &[u8]) -> Result<Self, WireError> {
        if buf.len() < 8 {
            return Err(WireError::Truncated {
                context: "LspId",
                needed: 8,
                actual: buf.len(),
            });
        }
        Ok(Self {
            system_id: SystemId([buf[0], buf[1], buf[2], buf[3], buf[4], buf[5]]),
            pseudonode: buf[6],
            fragment: buf[7],
        })
    }
}

impl fmt::Display for LspId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}.{:02x}-{:02x}",
            self.system_id, self.pseudonode, self.fragment
        )
    }
}

/// ISO Network Entity Title (e.g. `49.0001.1921.6800.1001.00`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Net {
    /// Area address bytes (1..=13 bytes, e.g. `[0x49, 0x00, 0x01]`).
    pub area: Vec<u8>,
    /// 6-byte System ID.
    pub system_id: SystemId,
    /// 1-byte N-Selector (typically `0x00`).
    pub nsel: u8,
}

impl FromStr for Net {
    type Err = WireError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let hex: String = s.chars().filter(|c| *c != '.').collect();
        if hex.len() % 2 != 0 || hex.len() < 16 || hex.len() > 40 {
            return Err(WireError::InvalidNet(format!(
                "NET must be 8..=20 bytes in hex, got {s:?}"
            )));
        }
        let mut bytes = Vec::with_capacity(hex.len() / 2);
        for i in (0..hex.len()).step_by(2) {
            let b = u8::from_str_radix(&hex[i..i + 2], 16)
                .map_err(|_| WireError::InvalidNet(format!("invalid hex in NET {s:?}")))?;
            bytes.push(b);
        }
        let n = bytes.len();
        let area = bytes[..n - 7].to_vec();
        let system_id = SystemId([
            bytes[n - 7],
            bytes[n - 6],
            bytes[n - 5],
            bytes[n - 4],
            bytes[n - 3],
            bytes[n - 2],
        ]);
        let nsel = bytes[n - 1];
        Ok(Self {
            area,
            system_id,
            nsel,
        })
    }
}

/// IS-IS routing level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Level {
    /// Level 1 only.
    L1 = 1,
    /// Level 2 only.
    L2 = 2,
    /// Both Level 1 and Level 2.
    L1L2 = 3,
}

/// IS-IS PDU type codes (ISO/IEC 10589 §9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PduType {
    /// Type 15: Level 1 LAN IIH.
    LanL1Iih = 15,
    /// Type 16: Level 2 LAN IIH.
    LanL2Iih = 16,
    /// Type 17: Point-to-Point IIH.
    P2pIih = 17,
    /// Type 18: Level 1 LSP.
    L1Lsp = 18,
    /// Type 20: Level 2 LSP.
    L2Lsp = 20,
    /// Type 24: Level 1 CSNP.
    L1Csnp = 24,
    /// Type 25: Level 2 CSNP.
    L2Csnp = 25,
    /// Type 26: Level 1 PSNP.
    L1Psnp = 26,
    /// Type 27: Level 2 PSNP.
    L2Psnp = 27,
}

impl TryFrom<u8> for PduType {
    type Error = WireError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value & 0x1f {
            15 => Ok(Self::LanL1Iih),
            16 => Ok(Self::LanL2Iih),
            17 => Ok(Self::P2pIih),
            18 => Ok(Self::L1Lsp),
            20 => Ok(Self::L2Lsp),
            24 => Ok(Self::L1Csnp),
            25 => Ok(Self::L2Csnp),
            26 => Ok(Self::L1Psnp),
            27 => Ok(Self::L2Psnp),
            other => Err(WireError::InvalidPduType(other)),
        }
    }
}

/// RFC 5303 Point-to-Point Three-Way Adjacency state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ThreeWayState {
    /// 0: Adjacency is Up.
    Up = 0,
    /// 1: Initializing (one-way Hello received).
    Init = 1,
    /// 2: Down (no neighbor seen).
    Down = 2,
}

impl TryFrom<u8> for ThreeWayState {
    type Error = WireError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Up),
            1 => Ok(Self::Init),
            2 => Ok(Self::Down),
            other => Err(WireError::InvalidAdjacencyState(other)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn net_and_system_id_parse_and_format() {
        let net: Result<Net, _> = "49.0001.1921.6800.1001.00".parse();
        assert!(net.is_ok());
        if let Ok(n) = net {
            assert_eq!(n.area, vec![0x49, 0x00, 0x01]);
            assert_eq!(n.system_id.to_string(), "1921.6800.1001");
            assert_eq!(n.nsel, 0);
        }
        assert!("invalid".parse::<Net>().is_err());
        assert!("1234".parse::<SystemId>().is_err());
    }
}
