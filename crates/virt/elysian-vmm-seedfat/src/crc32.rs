//! Pure-Rust IEEE 802.3 CRC-32 (`0xEDB8_8320` reflected polynomial) for GPT
//! header and partition-entry-array checksums.

/// Reflected IEEE 802.3 CRC-32 polynomial.
const POLY: u32 = 0xEDB8_8320;

/// Computes the IEEE 802.3 CRC-32 checksum of `data`.
#[must_use]
pub const fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    let mut i = 0;
    while i < data.len() {
        crc ^= data[i] as u32;
        let mut bit = 0;
        while bit < 8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (POLY & mask);
            bit += 1;
        }
        i += 1;
    }
    !crc
}

/// Incrementally updates a running CRC-32 accumulator (before final inversion).
#[must_use]
pub const fn crc32_update(mut crc: u32, data: &[u8]) -> u32 {
    let mut i = 0;
    while i < data.len() {
        crc ^= data[i] as u32;
        let mut bit = 0;
        while bit < 8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (POLY & mask);
            bit += 1;
        }
        i += 1;
    }
    crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ieee_known_vector() {
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32_ieee(b""), 0x0000_0000);
    }

    #[test]
    fn incremental_matches_oneshot() {
        let mut acc = 0xFFFF_FFFFu32;
        acc = crc32_update(acc, b"1234");
        acc = crc32_update(acc, b"56789");
        assert_eq!(!acc, crc32_ieee(b"123456789"));
    }
}
