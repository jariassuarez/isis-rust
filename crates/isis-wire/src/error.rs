//! Wire encoding and decoding errors for IS-IS PDUs and TLVs.

use thiserror::Error;

/// Errors produced when decoding or validating IS-IS wire frames.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum WireError {
    /// Input buffer ended before a fixed header or field could be read.
    #[error("truncated {context}: need at least {needed} bytes, got {actual}")]
    Truncated {
        /// Structure being parsed.
        context: &'static str,
        /// Minimum bytes required.
        needed: usize,
        /// Bytes available.
        actual: usize,
    },
    /// Intradomain Routing Protocol Discriminator was not `0x83`.
    #[error("invalid IS-IS discriminator: expected 0x83, got 0x{0:02x}")]
    InvalidDiscriminator(u8),
    /// Unknown or unsupported PDU type.
    #[error("invalid IS-IS PDU type: {0}")]
    InvalidPduType(u8),
    /// Declared PDU length is invalid for the buffer.
    #[error("invalid PDU length {declared} for buffer of {actual} bytes")]
    InvalidLength {
        /// Declared length.
        declared: usize,
        /// Actual buffer length.
        actual: usize,
    },
    /// ISO Fletcher-16 checksum validation failed.
    #[error("invalid LSP Fletcher-16 checksum: expected 0x{expected:04x}, got 0x{actual:04x}")]
    InvalidChecksum {
        /// Computed checksum.
        expected: u16,
        /// Checksum found in LSP.
        actual: u16,
    },
    /// Invalid ISO NET or System ID string.
    #[error("invalid ISO NET/System-ID: {0}")]
    InvalidNet(String),
    /// Invalid prefix length in IPv4/IPv6 reachability TLV.
    #[error("invalid prefix length: {0}")]
    InvalidPrefixLength(u8),
    /// Invalid 3-way adjacency state code.
    #[error("invalid 3-way adjacency state: {0}")]
    InvalidAdjacencyState(u8),
}
