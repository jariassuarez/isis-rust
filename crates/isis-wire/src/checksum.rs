//! ISO/IEC 10589 Fletcher-16 checksum for IS-IS LSPs.

/// Compute the ISO/IEC 10589 Fletcher-16 checksum over `lsp_from_id`
/// (starting at byte 12 of the LSP PDU, i.e., `LSP ID`, with the 2-byte
/// checksum field located at `checksum_offset` = 12 inside this slice).
#[must_use]
pub fn iso_fletcher16(lsp_from_id: &[u8], checksum_offset: usize) -> u16 {
    let mut c0: i32 = 0;
    let mut c1: i32 = 0;
    for (idx, &byte) in lsp_from_id.iter().enumerate() {
        let val = if idx == checksum_offset || idx == checksum_offset + 1 {
            0
        } else {
            i32::from(byte)
        };
        c0 = (c0 + val) % 255;
        c1 = (c1 + c0) % 255;
    }
    let len = i32::try_from(lsp_from_id.len()).unwrap_or(0);
    let offset_1based = i32::try_from(checksum_offset + 1).unwrap_or(0);
    let mut x = ((len - offset_1based) * c0 - c1).rem_euclid(255);
    if x == 0 {
        x = 255;
    }
    let mut y = (510 - c0 - x).rem_euclid(255);
    if y == 0 {
        y = 255;
    }
    let hi = u8::try_from(x).unwrap_or(0);
    let lo = u8::try_from(y).unwrap_or(0);
    u16::from_be_bytes([hi, lo])
}

/// Verify an ISO/IEC 10589 Fletcher-16 checksum over `lsp_from_id`.
#[must_use]
pub fn verify_iso_fletcher16(lsp_from_id: &[u8]) -> bool {
    let mut c0: u32 = 0;
    let mut c1: u32 = 0;
    for &byte in lsp_from_id {
        c0 = (c0 + u32::from(byte)) % 255;
        c1 = (c1 + c0) % 255;
    }
    c0 == 0 && c1 == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fletcher16_verifies_lsp_body() {
        let mut buf = vec![
            0x19, 0x21, 0x68, 0x00, 0x10, 0x01, 0x00, 0x00, // LSP ID (8)
            0x00, 0x00, 0x00, 0x01, // seq (4)
            0x00, 0x00, // checksum at offset 12
            0x03, // type block (L1/L2)
            0x01, 0x04, 0x03, 0x49, 0x00, 0x01, // Area TLV
        ];
        let csum = iso_fletcher16(&buf, 12);
        buf[12..14].copy_from_slice(&csum.to_be_bytes());
        assert!(verify_iso_fletcher16(&buf));
    }
}
