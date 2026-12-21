//! Pure-Rust RFC 8878 Zstandard compressed block (`type = 2`) decoder and
//! XXH64 content-checksum verifier for `.ko.zst` kernel modules.
//!
//! Zero `unsafe` and zero external runtime dependencies. Covers:
//! - Literal sections: Raw (`0`), RLE (`1`), Huffman Compressed (`2`), and
//!   Huffman Treeless (`3`), single-stream and 4-stream jump-table layouts,
//!   with both direct 4-bit and FSE-compressed Huffman weights.
//! - Sequences sections: predefined RFC 8878 §3.1.1.3.2.2 distributions, RLE
//!   mode, custom FSE distributions, repeat mode, and 3-entry repeat-offset
//!   history (RFC 8878 §3.1.1.5).
//! - XXH64 (RFC 8878 §3.1.1.4 optional 32-bit `Content_Checksum`).

use crate::rkmod::RkmodError;

/// Maximum RFC 8878 compressed block size (128 KiB).
pub(crate) const MAX_BLOCK_SIZE: usize = 128 * 1024;
/// Maximum FSE accuracy log for literals/match lengths.
const MAX_FSE_LOG: u8 = 9;
/// Maximum FSE accuracy log for offsets.
const MAX_OF_FSE_LOG: u8 = 8;
/// Maximum FSE accuracy log for Huffman weights.
const MAX_WEIGHT_FSE_LOG: u8 = 6;
/// Maximum Huffman table log (`11` bits -> 2048 entries).
const MAX_HUFF_LOG: u8 = 11;

/// Persistent cross-block decoding state within a single ZSTD frame.
pub(crate) struct FrameDecodeState {
    huff: Option<HuffTable>,
    ll_table: Option<FseTable>,
    of_table: Option<FseTable>,
    ml_table: Option<FseTable>,
    rep: [usize; 3],
}

impl FrameDecodeState {
    pub(crate) const fn new() -> Self {
        Self {
            huff: None,
            ll_table: None,
            of_table: None,
            ml_table: None,
            rep: [1, 4, 8],
        }
    }
}

/// Decodes a single RFC 8878 `Compressed_Block` (`block_type == 2`), appending
/// decoded bytes to `output` without exceeding `max_output_bytes`.
pub(crate) fn decode_compressed_block(
    block: &[u8],
    state: &mut FrameDecodeState,
    output: &mut Vec<u8>,
    max_output_bytes: usize,
) -> Result<(), RkmodError> {
    let (literals, seq_offset) = decode_literals_section(block, &mut state.huff)?;
    if seq_offset > block.len() {
        return Err(RkmodError::InvalidZstdFrame);
    }
    decode_sequences_section(
        &block[seq_offset..],
        &literals,
        state,
        output,
        max_output_bytes,
    )
}

// ---------------------------------------------------------------------------
// Literals Section (Raw, RLE, Huffman Compressed & Treeless)
// ---------------------------------------------------------------------------

fn decode_literals_section(
    block: &[u8],
    cached_huff: &mut Option<HuffTable>,
) -> Result<(Vec<u8>, usize), RkmodError> {
    let &b0 = block.first().ok_or(RkmodError::Truncated)?;
    let lit_type = b0 & 0x03;
    let size_format = (b0 >> 2) & 0x03;

    match lit_type {
        0 | 1 => {
            // Raw_Literals_Block (0) or RLE_Literals_Block (1)
            let (regen_size, hdr_len) = match size_format {
                0 | 2 => ((b0 >> 3) as usize, 1usize),
                1 => {
                    let &b1 = block.get(1).ok_or(RkmodError::Truncated)?;
                    (((b0 >> 4) as usize) | ((b1 as usize) << 4), 2usize)
                }
                3 => {
                    let &b1 = block.get(1).ok_or(RkmodError::Truncated)?;
                    let &b2 = block.get(2).ok_or(RkmodError::Truncated)?;
                    (
                        ((b0 >> 4) as usize) | ((b1 as usize) << 4) | ((b2 as usize) << 12),
                        3usize,
                    )
                }
                _ => unreachable!(),
            };
            if regen_size > MAX_BLOCK_SIZE {
                return Err(RkmodError::ZstdLimitExceeded);
            }
            if lit_type == 0 {
                let end = hdr_len
                    .checked_add(regen_size)
                    .ok_or(RkmodError::OutOfBounds)?;
                let lit_slice = block.get(hdr_len..end).ok_or(RkmodError::Truncated)?;
                Ok((lit_slice.to_vec(), end))
            } else {
                let &fill = block.get(hdr_len).ok_or(RkmodError::Truncated)?;
                let end = hdr_len.checked_add(1).ok_or(RkmodError::OutOfBounds)?;
                Ok((vec![fill; regen_size], end))
            }
        }
        2 | 3 => {
            // Compressed_Literals_Block (2) or Treeless_Literals_Block (3)
            let (single_stream, regen_size, comp_size, hdr_len) = match size_format {
                0 | 1 => {
                    let h = block.get(0..3).ok_or(RkmodError::Truncated)?;
                    let v = u32::from(h[0]) | (u32::from(h[1]) << 8) | (u32::from(h[2]) << 16);
                    let regen = ((v >> 4) & 0x3FF) as usize;
                    let comp = ((v >> 14) & 0x3FF) as usize;
                    (size_format == 0, regen, comp, 3usize)
                }
                2 => {
                    let h = block.get(0..4).ok_or(RkmodError::Truncated)?;
                    let v = u32::from_le_bytes([h[0], h[1], h[2], h[3]]);
                    let regen = ((v >> 4) & 0x3FFF) as usize;
                    let comp = ((v >> 18) & 0x3FFF) as usize;
                    (false, regen, comp, 4usize)
                }
                3 => {
                    let h = block.get(0..5).ok_or(RkmodError::Truncated)?;
                    let v = u64::from(h[0])
                        | (u64::from(h[1]) << 8)
                        | (u64::from(h[2]) << 16)
                        | (u64::from(h[3]) << 24)
                        | (u64::from(h[4]) << 32);
                    let regen = ((v >> 4) & 0x3_FFFF) as usize;
                    let comp = ((v >> 22) & 0x3_FFFF) as usize;
                    (false, regen, comp, 5usize)
                }
                _ => unreachable!(),
            };

            if regen_size > MAX_BLOCK_SIZE {
                return Err(RkmodError::ZstdLimitExceeded);
            }
            let end = hdr_len
                .checked_add(comp_size)
                .ok_or(RkmodError::OutOfBounds)?;
            let payload = block.get(hdr_len..end).ok_or(RkmodError::Truncated)?;
            let streams = if lit_type == 2 {
                let (table, consumed) = HuffTable::decode(payload)?;
                *cached_huff = Some(table);
                payload
                    .get(consumed..)
                    .ok_or(RkmodError::InvalidZstdFrame)?
            } else {
                payload
            };

            let table = cached_huff.as_ref().ok_or(RkmodError::InvalidZstdFrame)?;

            let mut out = Vec::with_capacity(regen_size);
            if single_stream {
                table.decode_stream(streams, regen_size, &mut out)?;
            } else {
                let jt = streams.get(0..6).ok_or(RkmodError::Truncated)?;
                let s1 = u16::from_le_bytes([jt[0], jt[1]]) as usize;
                let s2 = u16::from_le_bytes([jt[2], jt[3]]) as usize;
                let s3 = u16::from_le_bytes([jt[4], jt[5]]) as usize;
                let o1 = 6usize;
                let o2 = o1.checked_add(s1).ok_or(RkmodError::OutOfBounds)?;
                let o3 = o2.checked_add(s2).ok_or(RkmodError::OutOfBounds)?;
                let o4 = o3.checked_add(s3).ok_or(RkmodError::OutOfBounds)?;
                if o4 > streams.len() {
                    return Err(RkmodError::InvalidZstdFrame);
                }
                let q = regen_size.div_ceil(4);
                let rem = regen_size
                    .checked_sub(3 * q)
                    .ok_or(RkmodError::InvalidZstdFrame)?;
                table.decode_stream(&streams[o1..o2], q, &mut out)?;
                table.decode_stream(&streams[o2..o3], q, &mut out)?;
                table.decode_stream(&streams[o3..o4], q, &mut out)?;
                table.decode_stream(&streams[o4..], rem, &mut out)?;
            }

            if out.len() != regen_size {
                return Err(RkmodError::InvalidZstdFrame);
            }
            Ok((out, end))
        }
        _ => unreachable!(),
    }
}

// ---------------------------------------------------------------------------
// Backward Bitstream Reader (RFC 8878 §4.1.1 / §4.2.2)
// ---------------------------------------------------------------------------

struct ReverseBitReader<'a> {
    data: &'a [u8],
    bits_remaining: usize,
}

impl<'a> ReverseBitReader<'a> {
    fn new(data: &'a [u8]) -> Result<Self, RkmodError> {
        let &last = data.last().ok_or(RkmodError::InvalidZstdFrame)?;
        if last == 0 {
            return Err(RkmodError::InvalidZstdFrame);
        }
        let leading_zeros = last.leading_zeros() as usize;
        let bits_remaining = data
            .len()
            .checked_mul(8)
            .ok_or(RkmodError::OutOfBounds)?
            .checked_sub(1 + leading_zeros)
            .ok_or(RkmodError::InvalidZstdFrame)?;
        Ok(Self {
            data,
            bits_remaining,
        })
    }

    fn read_bits(&mut self, n: u8) -> Result<u32, RkmodError> {
        let n = n as usize;
        if n == 0 {
            return Ok(0);
        }
        if n > self.bits_remaining {
            return Err(RkmodError::InvalidZstdFrame);
        }
        let mut val = 0u32;
        for _ in 0..n {
            self.bits_remaining -= 1;
            let byte_idx = self.bits_remaining / 8;
            let bit_idx = self.bits_remaining % 8;
            let bit = (self.data[byte_idx] >> bit_idx) & 1;
            val = (val << 1) | u32::from(bit);
        }
        Ok(val)
    }

    fn peek_bits_zero_padded(&self, n: u8) -> u32 {
        let n = n as usize;
        let mut val = 0u32;
        for i in 0..n {
            if i < self.bits_remaining {
                let pos = self.bits_remaining - 1 - i;
                let bit = (self.data[pos / 8] >> (pos % 8)) & 1;
                val = (val << 1) | u32::from(bit);
            } else {
                val <<= 1;
            }
        }
        val
    }

    fn consume_bits(&mut self, n: u8) -> Result<(), RkmodError> {
        let n = n as usize;
        if n > self.bits_remaining {
            return Err(RkmodError::InvalidZstdFrame);
        }
        self.bits_remaining -= n;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Huffman Table (RFC 8878 §4.2)
// ---------------------------------------------------------------------------

struct HuffTable {
    max_bits: u8,
    symbols: Vec<u8>,
    num_bits: Vec<u8>,
}

impl HuffTable {
    fn decode(src: &[u8]) -> Result<(Self, usize), RkmodError> {
        let &hdr_byte = src.first().ok_or(RkmodError::Truncated)?;
        let hdr = hdr_byte as usize;
        let mut weights = Vec::new();

        let consumed = if hdr >= 128 {
            let num_weights = hdr - 127;
            let bytes_needed = num_weights.div_ceil(2);
            let end = 1usize
                .checked_add(bytes_needed)
                .ok_or(RkmodError::OutOfBounds)?;
            if end > src.len() {
                return Err(RkmodError::Truncated);
            }
            for i in 0..num_weights {
                let b = src[1 + i / 2];
                let w = if i % 2 == 0 { b >> 4 } else { b & 0x0F };
                weights.push(w);
            }
            end
        } else {
            let fse_size = hdr;
            let end = 1usize
                .checked_add(fse_size)
                .ok_or(RkmodError::OutOfBounds)?;
            let fse_payload = src.get(1..end).ok_or(RkmodError::Truncated)?;
            let (fse_table, hdr_consumed) = FseTable::decode(fse_payload, MAX_WEIGHT_FSE_LOG, 12)?;
            if hdr_consumed >= fse_payload.len() {
                return Err(RkmodError::InvalidZstdFrame);
            }
            let mut br = ReverseBitReader::new(&fse_payload[hdr_consumed..])?;
            let mut st1 = br.read_bits(fse_table.accuracy_log)? as usize;
            let mut st2 = br.read_bits(fse_table.accuracy_log)? as usize;
            loop {
                if weights.len() >= 255 {
                    return Err(RkmodError::InvalidZstdFrame);
                }
                let e1 = fse_table.entry(st1)?;
                weights.push(e1.symbol);
                if br.bits_remaining < e1.num_bits as usize {
                    weights.push(fse_table.entry(st2)?.symbol);
                    break;
                }
                st1 = e1.baseline as usize + br.read_bits(e1.num_bits)? as usize;

                if weights.len() >= 255 {
                    return Err(RkmodError::InvalidZstdFrame);
                }
                let e2 = fse_table.entry(st2)?;
                weights.push(e2.symbol);
                if br.bits_remaining < e2.num_bits as usize {
                    weights.push(fse_table.entry(st1)?.symbol);
                    break;
                }
                st2 = e2.baseline as usize + br.read_bits(e2.num_bits)? as usize;
            }
            end
        };

        if weights.is_empty() || weights.len() > 255 {
            return Err(RkmodError::InvalidZstdFrame);
        }

        let mut weight_sum: u32 = 0;
        for &w in &weights {
            if w > MAX_HUFF_LOG {
                return Err(RkmodError::InvalidZstdFrame);
            }
            if w > 0 {
                weight_sum = weight_sum.saturating_add(1u32 << (w - 1));
            }
        }
        if weight_sum == 0 {
            return Err(RkmodError::InvalidZstdFrame);
        }
        let table_log = (32 - weight_sum.leading_zeros()) as u8;
        if table_log == 0 || table_log > MAX_HUFF_LOG {
            return Err(RkmodError::InvalidZstdFrame);
        }
        let target = 1u32 << table_log;
        let rem = target - weight_sum;
        if rem == 0 || !rem.is_power_of_two() {
            return Err(RkmodError::InvalidZstdFrame);
        }
        let last_weight = (rem.trailing_zeros() + 1) as u8;
        weights.push(last_weight);

        let mut rank_count = [0usize; (MAX_HUFF_LOG as usize) + 2];
        for &w in &weights {
            rank_count[w as usize] += 1;
        }

        let table_size = 1usize << table_log;
        let mut symbols = vec![0u8; table_size];
        let mut num_bits = vec![0u8; table_size];

        let mut rank_start = [0usize; (MAX_HUFF_LOG as usize) + 2];
        let mut next_idx = 0usize;
        for w in 1..=(table_log as usize) {
            rank_start[w] = next_idx;
            next_idx += rank_count[w] * (1usize << (w - 1));
        }
        if next_idx != table_size {
            return Err(RkmodError::InvalidZstdFrame);
        }

        for (sym, &w) in weights.iter().enumerate() {
            if w == 0 {
                continue;
            }
            let bits = table_log + 1 - w;
            let span = 1usize << (w - 1);
            let start = rank_start[w as usize];
            for i in 0..span {
                symbols[start + i] = sym as u8;
                num_bits[start + i] = bits;
            }
            rank_start[w as usize] += span;
        }

        Ok((
            Self {
                max_bits: table_log,
                symbols,
                num_bits,
            },
            consumed,
        ))
    }

    fn decode_stream(
        &self,
        stream: &[u8],
        expected_len: usize,
        out: &mut Vec<u8>,
    ) -> Result<(), RkmodError> {
        let mut br = ReverseBitReader::new(stream)?;
        for _ in 0..expected_len {
            let idx = br.peek_bits_zero_padded(self.max_bits) as usize;
            let sym = *self.symbols.get(idx).ok_or(RkmodError::InvalidZstdFrame)?;
            let nb = *self.num_bits.get(idx).ok_or(RkmodError::InvalidZstdFrame)?;
            br.consume_bits(nb)?;
            out.push(sym);
        }
        if br.bits_remaining != 0 {
            return Err(RkmodError::InvalidZstdFrame);
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// FSE Table (RFC 8878 §4.1)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
struct FseEntry {
    symbol: u8,
    num_bits: u8,
    baseline: u16,
}

#[derive(Clone, Debug)]
struct FseTable {
    accuracy_log: u8,
    entries: Vec<FseEntry>,
}

impl FseTable {
    fn rle(symbol: u8) -> Self {
        Self {
            accuracy_log: 0,
            entries: vec![FseEntry {
                symbol,
                num_bits: 0,
                baseline: 0,
            }],
        }
    }

    fn from_distribution(accuracy_log: u8, counts: &[i16]) -> Result<Self, RkmodError> {
        let table_size = 1usize << accuracy_log;
        let mut symbols = vec![0u8; table_size];
        let mut next_state = vec![0u16; counts.len()];
        let mut high_threshold = table_size;

        for (sym, &cnt) in counts.iter().enumerate() {
            if cnt == -1 {
                high_threshold = high_threshold
                    .checked_sub(1)
                    .ok_or(RkmodError::InvalidZstdFrame)?;
                symbols[high_threshold] = sym as u8;
                next_state[sym] = 1;
            } else if cnt > 0 {
                next_state[sym] = cnt as u16;
            }
        }

        let step = (table_size >> 1) + (table_size >> 3) + 3;
        let mask = table_size - 1;
        let mut pos = 0usize;

        for (sym, &cnt) in counts.iter().enumerate() {
            if cnt <= 0 {
                continue;
            }
            for _ in 0..(cnt as usize) {
                symbols[pos] = sym as u8;
                pos = (pos + step) & mask;
                while pos >= high_threshold {
                    pos = (pos + step) & mask;
                }
            }
        }
        if pos != 0 {
            return Err(RkmodError::InvalidZstdFrame);
        }

        let mut entries = Vec::with_capacity(table_size);
        for &sym in &symbols {
            let ns = next_state[sym as usize] as usize;
            next_state[sym as usize] = (ns + 1) as u16;
            let nb = accuracy_log - (usize::BITS as u8 - 1 - ns.leading_zeros() as u8);
            let baseline = ((ns << nb) - table_size) as u16;
            entries.push(FseEntry {
                symbol: sym,
                num_bits: nb,
                baseline,
            });
        }

        Ok(Self {
            accuracy_log,
            entries,
        })
    }

    fn decode(src: &[u8], max_log: u8, max_symbol: usize) -> Result<(Self, usize), RkmodError> {
        if src.is_empty() {
            return Err(RkmodError::Truncated);
        }
        let mut bit_pos = 0usize;
        let read_le_bits = |pos: &mut usize, n: usize| -> Result<u32, RkmodError> {
            let mut v = 0u32;
            for i in 0..n {
                let byte_idx = *pos / 8;
                let bit_idx = *pos % 8;
                let &byte = src.get(byte_idx).ok_or(RkmodError::Truncated)?;
                let bit = (byte >> bit_idx) & 1;
                v |= u32::from(bit) << i;
                *pos += 1;
            }
            Ok(v)
        };

        let accuracy_log = (read_le_bits(&mut bit_pos, 4)? as u8) + 5;
        if accuracy_log > max_log {
            return Err(RkmodError::InvalidZstdFrame);
        }

        let mut remaining: i32 = (1i32 << accuracy_log) + 1;
        let mut threshold: i32 = 1i32 << accuracy_log;
        let mut nb_bits: usize = (accuracy_log as usize) + 1;
        let mut counts = Vec::new();
        let mut prev_was_zero = false;

        while remaining > 1 && counts.len() <= max_symbol {
            if prev_was_zero {
                loop {
                    let repeat = read_le_bits(&mut bit_pos, 2)? as usize;
                    for _ in 0..repeat {
                        if counts.len() > max_symbol {
                            return Err(RkmodError::InvalidZstdFrame);
                        }
                        counts.push(0);
                    }
                    if repeat < 3 {
                        break;
                    }
                }
                if counts.len() > max_symbol {
                    break;
                }
            }

            let max = (2 * threshold - 1) - remaining;
            let low = read_le_bits(&mut bit_pos, nb_bits - 1)? as i32;
            let val = if low < max {
                low
            } else {
                let hi = read_le_bits(&mut bit_pos, 1)? as i32;
                let full = low | (hi << (nb_bits - 1));
                if full >= threshold { full - max } else { full }
            };

            let count = val - 1;
            if count == -1 {
                remaining -= 1;
            } else {
                remaining -= count;
            }
            if remaining < 1 {
                return Err(RkmodError::InvalidZstdFrame);
            }
            counts.push(count as i16);
            prev_was_zero = count == 0;

            while remaining < threshold && nb_bits > 1 {
                nb_bits -= 1;
                threshold >>= 1;
            }
        }

        if remaining != 1 {
            return Err(RkmodError::InvalidZstdFrame);
        }

        let bytes_consumed = bit_pos.div_ceil(8);
        let table = Self::from_distribution(accuracy_log, &counts)?;
        Ok((table, bytes_consumed))
    }

    #[inline]
    fn entry(&self, state: usize) -> Result<FseEntry, RkmodError> {
        self.entries
            .get(state)
            .copied()
            .ok_or(RkmodError::InvalidZstdFrame)
    }
}

// ---------------------------------------------------------------------------
// Predefined RFC 8878 §3.1.1.3.2.2 Distributions & Extra-Bit Tables
// ---------------------------------------------------------------------------

const LL_DEFAULT_DIST: [i16; 36] = [
    4, 3, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 1, 1, 1, 2, 2, 2, 2, 2, 2, 2, 2, 2, 3, 2, 1, 1, 1, 1, 1,
    -1, -1, -1, -1,
];

const ML_DEFAULT_DIST: [i16; 53] = [
    1, 4, 3, 2, 2, 2, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1,
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1, -1, -1,
];

const OF_DEFAULT_DIST: [i16; 29] = [
    1, 1, 1, 1, 1, 1, 2, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, -1, -1, -1, -1, -1,
];

const LL_BASELINES: [u32; 36] = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 18, 20, 22, 24, 28, 32, 40, 48, 64,
    128, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536,
];
const LL_EXTRA_BITS: [u8; 36] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 3, 3, 4, 6, 7, 8, 9, 10, 11,
    12, 13, 14, 15, 16,
];

const ML_BASELINES: [u32; 53] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27,
    28, 29, 30, 31, 32, 33, 34, 35, 37, 39, 41, 43, 47, 51, 59, 67, 83, 99, 131, 259, 515, 1027,
    2051, 4099, 8195, 16387, 32771, 65539,
];
const ML_EXTRA_BITS: [u8; 53] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    1, 1, 1, 1, 2, 2, 3, 3, 4, 4, 5, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
];

// ---------------------------------------------------------------------------
// Sequences Section Execution (RFC 8878 §3.1.1.3.2 & §3.1.1.4)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn load_seq_table(
    mode: u8,
    src: &[u8],
    pos: &mut usize,
    cached: &mut Option<FseTable>,
    default_log: u8,
    default_dist: &[i16],
    max_log: u8,
    max_symbol: usize,
) -> Result<(), RkmodError> {
    match mode {
        0 => {
            *cached = Some(FseTable::from_distribution(default_log, default_dist)?);
            Ok(())
        }
        1 => {
            let &sym = src.get(*pos).ok_or(RkmodError::Truncated)?;
            *pos += 1;
            if sym as usize > max_symbol {
                return Err(RkmodError::InvalidZstdFrame);
            }
            *cached = Some(FseTable::rle(sym));
            Ok(())
        }
        2 => {
            let rest = src.get(*pos..).ok_or(RkmodError::Truncated)?;
            let (tbl, consumed) = FseTable::decode(rest, max_log, max_symbol)?;
            *pos = pos.checked_add(consumed).ok_or(RkmodError::OutOfBounds)?;
            *cached = Some(tbl);
            Ok(())
        }
        3 => {
            if cached.is_none() {
                return Err(RkmodError::InvalidZstdFrame);
            }
            Ok(())
        }
        _ => unreachable!(),
    }
}

fn decode_sequences_section(
    sec: &[u8],
    literals: &[u8],
    state: &mut FrameDecodeState,
    output: &mut Vec<u8>,
    max_output_bytes: usize,
) -> Result<(), RkmodError> {
    let mut pos = 0usize;
    let b0 = usize::from(*sec.get(pos).ok_or(RkmodError::Truncated)?);
    pos += 1;

    let num_sequences = if b0 == 0 {
        0
    } else if b0 < 128 {
        b0
    } else if b0 < 255 {
        let b1 = usize::from(*sec.get(pos).ok_or(RkmodError::Truncated)?);
        pos += 1;
        ((b0 - 128) << 8) + b1
    } else {
        let b1 = usize::from(*sec.get(pos).ok_or(RkmodError::Truncated)?);
        let b2 = usize::from(*sec.get(pos + 1).ok_or(RkmodError::Truncated)?);
        pos += 2;
        b1 + (b2 << 8) + 0x7F00
    };

    if num_sequences == 0 {
        let next_out = output
            .len()
            .checked_add(literals.len())
            .ok_or(RkmodError::ZstdLimitExceeded)?;
        if next_out > max_output_bytes {
            return Err(RkmodError::ZstdLimitExceeded);
        }
        output.extend_from_slice(literals);
        return Ok(());
    }

    let modes = *sec.get(pos).ok_or(RkmodError::Truncated)?;
    pos += 1;
    if (modes & 0x03) != 0 {
        return Err(RkmodError::InvalidZstdFrame);
    }

    let ll_mode = (modes >> 6) & 0x03;
    let of_mode = (modes >> 4) & 0x03;
    let ml_mode = (modes >> 2) & 0x03;

    load_seq_table(
        ll_mode,
        sec,
        &mut pos,
        &mut state.ll_table,
        6,
        &LL_DEFAULT_DIST,
        MAX_FSE_LOG,
        35,
    )?;
    load_seq_table(
        of_mode,
        sec,
        &mut pos,
        &mut state.of_table,
        5,
        &OF_DEFAULT_DIST,
        MAX_OF_FSE_LOG,
        31,
    )?;
    load_seq_table(
        ml_mode,
        sec,
        &mut pos,
        &mut state.ml_table,
        6,
        &ML_DEFAULT_DIST,
        MAX_FSE_LOG,
        52,
    )?;

    let ll_tbl = state
        .ll_table
        .as_ref()
        .ok_or(RkmodError::InvalidZstdFrame)?;
    let of_tbl = state
        .of_table
        .as_ref()
        .ok_or(RkmodError::InvalidZstdFrame)?;
    let ml_tbl = state
        .ml_table
        .as_ref()
        .ok_or(RkmodError::InvalidZstdFrame)?;

    let mut br = ReverseBitReader::new(sec.get(pos..).ok_or(RkmodError::Truncated)?)?;
    let mut ll_state = br.read_bits(ll_tbl.accuracy_log)? as usize;
    let mut of_state = br.read_bits(of_tbl.accuracy_log)? as usize;
    let mut ml_state = br.read_bits(ml_tbl.accuracy_log)? as usize;

    let mut lit_pos = 0usize;

    for seq_idx in 0..num_sequences {
        let ll_e = ll_tbl.entry(ll_state)?;
        let of_e = of_tbl.entry(of_state)?;
        let ml_e = ml_tbl.entry(ml_state)?;

        let ll_code = ll_e.symbol as usize;
        let of_code = of_e.symbol;
        let ml_code = ml_e.symbol as usize;

        if ll_code >= LL_BASELINES.len() || ml_code >= ML_BASELINES.len() || of_code > 31 {
            return Err(RkmodError::InvalidZstdFrame);
        }

        // RFC 8878 §3.1.1.3.2.1.2: Read extra bits in order: OF -> ML -> LL.
        let of_extra = br.read_bits(of_code)?;
        let ml_extra = br.read_bits(ML_EXTRA_BITS[ml_code])?;
        let ll_extra = br.read_bits(LL_EXTRA_BITS[ll_code])?;

        let lit_len = (LL_BASELINES[ll_code] + ll_extra) as usize;
        let match_len = (ML_BASELINES[ml_code] + ml_extra) as usize;
        let offset_value = ((1u32 << of_code) + of_extra) as usize;

        // Update FSE states for next sequence in order: LL -> ML -> OF.
        if seq_idx + 1 < num_sequences {
            ll_state = ll_e.baseline as usize + br.read_bits(ll_e.num_bits)? as usize;
            ml_state = ml_e.baseline as usize + br.read_bits(ml_e.num_bits)? as usize;
            of_state = of_e.baseline as usize + br.read_bits(of_e.num_bits)? as usize;
        }

        // Resolve offset using repeat-offset history (RFC 8878 §3.1.1.5).
        let offset = if offset_value > 3 {
            let off = offset_value - 3;
            state.rep[2] = state.rep[1];
            state.rep[1] = state.rep[0];
            state.rep[0] = off;
            off
        } else {
            let rep_idx = if lit_len == 0 {
                offset_value
            } else {
                offset_value - 1
            };
            if rep_idx == 3 {
                let off = state.rep[0]
                    .checked_sub(1)
                    .ok_or(RkmodError::InvalidZstdFrame)?;
                if off == 0 {
                    return Err(RkmodError::InvalidZstdFrame);
                }
                state.rep[2] = state.rep[1];
                state.rep[1] = state.rep[0];
                state.rep[0] = off;
                off
            } else {
                let off = state.rep[rep_idx];
                if rep_idx == 2 {
                    state.rep[2] = state.rep[1];
                    state.rep[1] = state.rep[0];
                    state.rep[0] = off;
                } else if rep_idx == 1 {
                    state.rep[1] = state.rep[0];
                    state.rep[0] = off;
                }
                off
            }
        };

        // Copy literals.
        let lit_end = lit_pos
            .checked_add(lit_len)
            .ok_or(RkmodError::OutOfBounds)?;
        let next_after_lit = output
            .len()
            .checked_add(lit_len)
            .ok_or(RkmodError::ZstdLimitExceeded)?;
        if lit_end > literals.len() {
            return Err(RkmodError::InvalidZstdFrame);
        }
        if next_after_lit > max_output_bytes {
            return Err(RkmodError::ZstdLimitExceeded);
        }
        output.extend_from_slice(&literals[lit_pos..lit_end]);
        lit_pos = lit_end;

        // Copy match bytes (supports overlapping offset < match_len).
        if offset == 0 || offset > output.len() {
            return Err(RkmodError::InvalidZstdFrame);
        }
        let next_after_match = output
            .len()
            .checked_add(match_len)
            .ok_or(RkmodError::ZstdLimitExceeded)?;
        if next_after_match > max_output_bytes {
            return Err(RkmodError::ZstdLimitExceeded);
        }
        let start = output.len() - offset;
        for copy_from in start..start + match_len {
            let b = output[copy_from];
            output.push(b);
        }
    }

    if br.bits_remaining != 0 {
        return Err(RkmodError::InvalidZstdFrame);
    }

    let rem_lits = literals
        .get(lit_pos..)
        .ok_or(RkmodError::InvalidZstdFrame)?;
    let next_out = output
        .len()
        .checked_add(rem_lits.len())
        .ok_or(RkmodError::ZstdLimitExceeded)?;
    if next_out > max_output_bytes {
        return Err(RkmodError::ZstdLimitExceeded);
    }
    output.extend_from_slice(rem_lits);
    Ok(())
}

// ---------------------------------------------------------------------------
// XXH64 (RFC 8878 §3.1.1.4 optional Content_Checksum verification)
// ---------------------------------------------------------------------------

const XXH_PRIME64_1: u64 = 0x9E37_79B1_85EB_CA87;
const XXH_PRIME64_2: u64 = 0xC2B2_AE3D_27D4_EB4F;
const XXH_PRIME64_3: u64 = 0x1656_67B1_9E37_79F9;
const XXH_PRIME64_4: u64 = 0x85EB_CA77_C2B2_AE63;
const XXH_PRIME64_5: u64 = 0x27D4_EB2F_1656_67C5;

#[inline]
fn xxh64_round(acc: u64, input: u64) -> u64 {
    acc.wrapping_add(input.wrapping_mul(XXH_PRIME64_2))
        .rotate_left(31)
        .wrapping_mul(XXH_PRIME64_1)
}

#[inline]
fn xxh64_merge_round(acc: u64, val: u64) -> u64 {
    (acc ^ xxh64_round(0, val))
        .wrapping_mul(XXH_PRIME64_1)
        .wrapping_add(XXH_PRIME64_4)
}

/// Computes the pure-Rust XXH64 digest of `data` with the given `seed`.
///
/// RFC 8878 ZSTD frames store the low 32 bits of `xxh64(content, 0)` as the
/// optional little-endian trailing `Content_Checksum`.
#[must_use]
pub fn xxh64(data: &[u8], seed: u64) -> u64 {
    let mut pos = 0usize;
    let mut h64: u64;

    if data.len() >= 32 {
        let mut v1 = seed.wrapping_add(XXH_PRIME64_1).wrapping_add(XXH_PRIME64_2);
        let mut v2 = seed.wrapping_add(XXH_PRIME64_2);
        let mut v3 = seed;
        let mut v4 = seed.wrapping_sub(XXH_PRIME64_1);

        while pos + 32 <= data.len() {
            let l1 = u64::from_le_bytes(data[pos..pos + 8].try_into().unwrap());
            let l2 = u64::from_le_bytes(data[pos + 8..pos + 16].try_into().unwrap());
            let l3 = u64::from_le_bytes(data[pos + 16..pos + 24].try_into().unwrap());
            let l4 = u64::from_le_bytes(data[pos + 24..pos + 32].try_into().unwrap());
            v1 = xxh64_round(v1, l1);
            v2 = xxh64_round(v2, l2);
            v3 = xxh64_round(v3, l3);
            v4 = xxh64_round(v4, l4);
            pos += 32;
        }

        h64 = v1
            .rotate_left(1)
            .wrapping_add(v2.rotate_left(7))
            .wrapping_add(v3.rotate_left(12))
            .wrapping_add(v4.rotate_left(18));
        h64 = xxh64_merge_round(h64, v1);
        h64 = xxh64_merge_round(h64, v2);
        h64 = xxh64_merge_round(h64, v3);
        h64 = xxh64_merge_round(h64, v4);
    } else {
        h64 = seed.wrapping_add(XXH_PRIME64_5);
    }

    h64 = h64.wrapping_add(data.len() as u64);

    while pos + 8 <= data.len() {
        let k1 = xxh64_round(
            0,
            u64::from_le_bytes(data[pos..pos + 8].try_into().unwrap()),
        );
        h64 ^= k1;
        h64 = h64
            .rotate_left(27)
            .wrapping_mul(XXH_PRIME64_1)
            .wrapping_add(XXH_PRIME64_4);
        pos += 8;
    }

    if pos + 4 <= data.len() {
        let lane = u64::from(u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap()));
        h64 ^= lane.wrapping_mul(XXH_PRIME64_1);
        h64 = h64
            .rotate_left(23)
            .wrapping_mul(XXH_PRIME64_2)
            .wrapping_add(XXH_PRIME64_3);
        pos += 4;
    }

    while pos < data.len() {
        h64 ^= u64::from(data[pos]).wrapping_mul(XXH_PRIME64_5);
        h64 = h64.rotate_left(11).wrapping_mul(XXH_PRIME64_1);
        pos += 1;
    }

    h64 ^= h64 >> 33;
    h64 = h64.wrapping_mul(XXH_PRIME64_2);
    h64 ^= h64 >> 29;
    h64 = h64.wrapping_mul(XXH_PRIME64_3);
    h64 ^= h64 >> 32;
    h64
}
