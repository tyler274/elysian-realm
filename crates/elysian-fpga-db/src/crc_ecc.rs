//! Pure table-free IEEE CRC-32C (`Castagnoli`) and Hamming SEC-DED frame ECC
//! primitives matching AMD/Xilinx UG470/UG570 configuration checks.

/// Reflected IEEE CRC-32C (`Castagnoli`) polynomial.
pub const CRC32C_POLY_REFLECTED: u32 = 0x82F6_3B78;

/// Feeds a single 32-bit word into a running CRC-32C accumulator (LSB-first).
#[inline]
#[must_use]
pub const fn crc32c_step_u32(mut crc: u32, word: u32) -> u32 {
    crc ^= word;
    let mut i = 0;
    while i < 32 {
        let mask = 0u32.wrapping_sub(crc & 1);
        crc = (crc >> 1) ^ (CRC32C_POLY_REFLECTED & mask);
        i += 1;
    }
    crc
}

/// Feeds a 5-bit register address and 32-bit data word (37 bits total) into a
/// running CRC-32C accumulator, matching UG470/UG570 configuration packet CRC.
#[inline]
#[must_use]
pub const fn crc32c_update_packet(mut crc: u32, reg_addr: u8, data: u32) -> u32 {
    let mut i = 0;
    while i < 32 {
        let bit = (data >> i) & 1;
        let top = crc & 1;
        crc >>= 1;
        if (bit ^ top) != 0 {
            crc ^= CRC32C_POLY_REFLECTED;
        }
        i += 1;
    }
    let mut j = 0;
    while j < 5 {
        let bit = ((reg_addr as u32) >> j) & 1;
        let top = crc & 1;
        crc >>= 1;
        if (bit ^ top) != 0 {
            crc ^= CRC32C_POLY_REFLECTED;
        }
        j += 1;
    }
    crc
}

/// Computes CRC-32C over a slice of 32-bit configuration words (initial `0`).
#[must_use]
pub fn crc32c_words(words: &[u32]) -> u32 {
    let mut crc = 0u32;
    for &w in words {
        crc = crc32c_step_u32(crc, w);
    }
    crc
}

/// Classification of a configuration frame Hamming SEC-DED check.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EccStatus {
    /// Syndrome is zero; no bit errors detected.
    Clean,
    /// Single-bit error located and correctable at `(word_idx, bit_idx)`.
    SingleBitError {
        /// 32-bit word index inside the frame.
        word_idx: u16,
        /// Bit index (`0..=31`) inside the word.
        bit_idx: u8,
    },
    /// Uncorrectable multi-bit error detected (overall parity mismatch == 0 with non-zero syndrome).
    UncorrectableDoubleError,
}

/// Computes a 13-bit SEC-DED syndrome (`[11:0]` position parity, `[12]` overall
/// parity) over `words`, skipping the ECC word slot if `ecc_word_idx` is `Some`.
#[must_use]
pub fn compute_frame_ecc(words: &[u32], ecc_word_idx: Option<usize>) -> u16 {
    let mut syndrome = 0u16;
    let mut overall = 0u16;
    for (wi, &word) in words.iter().enumerate() {
        let effective = if ecc_word_idx == Some(wi) {
            word & !0x1FFF
        } else {
            word
        };
        let mut bi = 0usize;
        while bi < 32 {
            if ((effective >> bi) & 1) != 0 {
                // 1-based bit code leaves 0 exclusively for "no error".
                let pos = ((wi * 32 + bi + 1) & 0x0FFF) as u16;
                syndrome ^= pos;
                overall ^= 1;
            }
            bi += 1;
        }
    }
    (overall << 12) | (syndrome & 0x0FFF)
}

/// Checks a frame against its stored 13-bit SEC-DED ECC value.
#[must_use]
pub fn verify_frame_ecc(words: &[u32], stored_ecc: u16, ecc_word_idx: Option<usize>) -> EccStatus {
    let calc = compute_frame_ecc(words, ecc_word_idx);
    let diff = calc ^ (stored_ecc & 0x1FFF);
    if diff == 0 {
        return EccStatus::Clean;
    }
    let pos = diff & 0x0FFF;
    let overall = (diff >> 12) & 1;
    if overall == 1 && pos > 0 {
        let zero_based = (pos - 1) as usize;
        let word_idx = (zero_based / 32) as u16;
        let bit_idx = (zero_based % 32) as u8;
        if (word_idx as usize) < words.len() {
            return EccStatus::SingleBitError { word_idx, bit_idx };
        }
    }
    EccStatus::UncorrectableDoubleError
}
