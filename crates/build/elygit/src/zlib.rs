// SPDX-FileCopyrightText: Copyright 2026 Tyler Port
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure-Rust RFC 1950 zlib and RFC 1951 DEFLATE codec (zero external deps).
//!
//! - [`zlib_compress_stored`] emits valid RFC 1950 zlib streams using stored
//!   DEFLATE blocks (`BTYPE=00`) readable by upstream `git`.
//! - [`zlib_decompress`] decodes stored (`00`), fixed Huffman (`01`), and
//!   dynamic Huffman (`10`) DEFLATE blocks with strict header validation,
//!   Adler-32 verification, and a zip-bomb output ceiling.

use crate::CliError;
use std::sync::OnceLock;

/// Maximum uncompressed payload length permitted by [`zlib_decompress`] (256 MiB).
pub const MAX_DECOMPRESSED_BYTES: usize = 256 * 1024 * 1024;
/// Maximum raw bytes per RFC 1951 stored DEFLATE block.
pub const MAX_STORED_BLOCK_BYTES: usize = 65_535;
/// RFC 1950 Adler-32 prime modulus.
const ADLER_MOD: u32 = 65_521;
/// Largest chunk size for which `u32` Adler-32 accumulators cannot overflow
/// (`255 * n * (n + 1) / 2 + (n + 1) * (65521 - 1) <= u32::MAX`).
pub const ADLER_NMAX: usize = 5552;

fn adler32_update(mut s1: u32, mut s2: u32, data: &[u8]) -> (u32, u32) {
    for chunk in data.chunks(ADLER_NMAX) {
        for &b in chunk {
            s1 += u32::from(b);
            s2 += s1;
        }
        s1 %= ADLER_MOD;
        s2 %= ADLER_MOD;
    }
    (s1, s2)
}

/// Computes the RFC 1950 Adler-32 checksum of `data`.
#[must_use]
pub fn adler32(data: &[u8]) -> u32 {
    let (s1, s2) = adler32_update(1, 0, data);
    (s2 << 16) | s1
}

/// Validates a 2-byte RFC 1950 zlib header (`CMF`, `FLG`).
///
/// Requires DEFLATE method (`CM=8`), window info `<= 7`, no preset dictionary
/// (`FDICT=0`), and `(CMF << 8 | FLG) % 31 == 0`.
pub const fn validate_zlib_header(cmf: u8, flg: u8) -> Result<(), u8> {
    let cm = cmf & 0x0f;
    let cinfo = cmf >> 4;
    if cm != 8 || cinfo > 7 {
        return Err(1);
    }
    if (flg & 0x20) != 0 {
        return Err(2);
    }
    let check = ((cmf as u16) << 8) | (flg as u16);
    if !check.is_multiple_of(31) {
        return Err(3);
    }
    Ok(())
}

/// Wraps `data` in a valid RFC 1950 zlib stream using stored DEFLATE blocks.
#[must_use]
pub fn zlib_compress_stored(data: &[u8]) -> Vec<u8> {
    zlib_compress_stored_parts(data, &[])
}

/// Wraps the logical concatenation `part_a || part_b` in a valid RFC 1950 zlib
/// stream using stored DEFLATE blocks without allocating an intermediate frame.
pub(crate) fn zlib_compress_stored_parts(part_a: &[u8], part_b: &[u8]) -> Vec<u8> {
    let total_len = part_a
        .len()
        .checked_add(part_b.len())
        .expect("zlib input length overflow");
    let chunks = if total_len == 0 {
        1
    } else {
        total_len.div_ceil(MAX_STORED_BLOCK_BYTES)
    };
    let mut out = Vec::with_capacity(2 + total_len + chunks * 5 + 4);
    // CMF=0x78 (DEFLATE, 32 KiB window), FLG=0x01 (level 0, check bits satisfy %31==0).
    out.push(0x78);
    out.push(0x01);

    if total_len == 0 {
        out.extend_from_slice(&[0x01, 0x00, 0x00, 0xff, 0xff]);
    } else {
        let mut rem_a = part_a;
        let mut rem_b = part_b;
        let mut written = 0usize;
        while written < total_len {
            let block_len = (total_len - written).min(MAX_STORED_BLOCK_BYTES);
            let is_final = written + block_len == total_len;
            out.push(if is_final { 0x01 } else { 0x00 });
            let l16 = block_len as u16;
            out.extend_from_slice(&l16.to_le_bytes());
            out.extend_from_slice(&(!l16).to_le_bytes());

            let take_a = rem_a.len().min(block_len);
            if take_a > 0 {
                out.extend_from_slice(&rem_a[..take_a]);
                rem_a = &rem_a[take_a..];
            }
            let take_b = block_len - take_a;
            if take_b > 0 {
                out.extend_from_slice(&rem_b[..take_b]);
                rem_b = &rem_b[take_b..];
            }
            written += block_len;
        }
    }

    let (s1, s2) = adler32_update(1, 0, part_a);
    let (s1, s2) = adler32_update(s1, s2, part_b);
    let sum = (s2 << 16) | s1;
    out.extend_from_slice(&sum.to_be_bytes());
    out
}

struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_buf: u64,
    bit_count: u32,
}

impl<'a> BitReader<'a> {
    const fn new(data: &'a [u8], start: usize) -> Self {
        Self {
            data,
            byte_pos: start,
            bit_buf: 0,
            bit_count: 0,
        }
    }

    #[inline]
    fn fill(&mut self, needed: u32) {
        if self.bit_count < needed && self.bit_count <= 32 && self.byte_pos + 4 <= self.data.len() {
            let chunk = [
                self.data[self.byte_pos],
                self.data[self.byte_pos + 1],
                self.data[self.byte_pos + 2],
                self.data[self.byte_pos + 3],
            ];
            self.bit_buf |= u64::from(u32::from_le_bytes(chunk)) << self.bit_count;
            self.byte_pos += 4;
            self.bit_count += 32;
        }
        while self.bit_count < needed && self.byte_pos < self.data.len() {
            self.bit_buf |= u64::from(self.data[self.byte_pos]) << self.bit_count;
            self.byte_pos += 1;
            self.bit_count += 8;
        }
    }

    fn read_bits(&mut self, n: u32) -> Result<u32, CliError> {
        if n == 0 {
            return Ok(0);
        }
        self.fill(n);
        if self.bit_count < n {
            return Err(CliError::Zlib("unexpected end of deflate stream".into()));
        }
        let val = (self.bit_buf & ((1u64 << n) - 1)) as u32;
        self.bit_buf >>= n;
        self.bit_count -= n;
        Ok(val)
    }

    fn align_to_byte(&mut self) {
        let drop = self.bit_count & 7;
        self.bit_buf >>= drop;
        self.bit_count -= drop;
    }

    fn copy_exact_bytes_into(&mut self, count: usize, out: &mut Vec<u8>) -> Result<(), CliError> {
        let mut remaining = count;
        while remaining > 0 && self.bit_count >= 8 {
            out.push((self.bit_buf & 0xff) as u8);
            self.bit_buf >>= 8;
            self.bit_count -= 8;
            remaining -= 1;
        }
        if remaining > 0 {
            let end = self
                .byte_pos
                .checked_add(remaining)
                .ok_or_else(|| CliError::Zlib("unexpected end of deflate stream".into()))?;
            if end > self.data.len() {
                return Err(CliError::Zlib("unexpected end of deflate stream".into()));
            }
            out.extend_from_slice(&self.data[self.byte_pos..end]);
            self.byte_pos = end;
        }
        Ok(())
    }

    fn read_u16_le(&mut self) -> Result<u16, CliError> {
        let lo = self.read_bits(8)? as u8;
        let hi = self.read_bits(8)? as u8;
        Ok(u16::from_le_bytes([lo, hi]))
    }

    fn consume_trailer_u32_be(&mut self) -> Result<u32, CliError> {
        self.align_to_byte();
        let b0 = self.read_bits(8)? as u8;
        let b1 = self.read_bits(8)? as u8;
        let b2 = self.read_bits(8)? as u8;
        let b3 = self.read_bits(8)? as u8;
        Ok(u32::from_be_bytes([b0, b1, b2, b3]))
    }
}

const MAX_BITS: usize = 15;
const FAST_BITS: u32 = 9;
const FAST_SIZE: usize = 1 << FAST_BITS;
const FAST_MASK: usize = FAST_SIZE - 1;

fn reverse_low_bits(mut code: u32, len: u32) -> usize {
    let mut rev = 0u32;
    for _ in 0..len {
        rev = (rev << 1) | (code & 1);
        code >>= 1;
    }
    rev as usize
}

/// Canonical Huffman table matching RFC 1951 (MSB-first canonical codes, LSB-first bitstream),
/// accelerated by a bounded 9-bit direct lookup table.
struct HuffTable {
    counts: [u16; MAX_BITS + 1],
    symbols: Vec<u16>,
    fast: Box<[u32; FAST_SIZE]>,
}

impl HuffTable {
    fn from_lengths(lengths: &[u8]) -> Result<Self, CliError> {
        let mut counts = [0u16; MAX_BITS + 1];
        for &len in lengths {
            let l = len as usize;
            if l > MAX_BITS {
                return Err(CliError::Zlib("huffman code length exceeds 15".into()));
            }
            counts[l] = counts[l]
                .checked_add(1)
                .ok_or_else(|| CliError::Zlib("huffman symbol count overflow".into()))?;
        }
        let mut left: i32 = 1;
        for &c in &counts[1..] {
            left <<= 1;
            left -= i32::from(c);
            if left < 0 {
                return Err(CliError::Zlib("over-subscribed huffman tree".into()));
            }
        }
        let mut offsets = [0usize; MAX_BITS + 1];
        let mut total = 0usize;
        for len in 1..=MAX_BITS {
            offsets[len] = total;
            total += counts[len] as usize;
        }
        let mut symbols = vec![0u16; total];
        for (sym, &len) in lengths.iter().enumerate() {
            if len != 0 {
                let l = len as usize;
                symbols[offsets[l]] = sym as u16;
                offsets[l] += 1;
            }
        }
        let mut fast = Box::new([0u32; FAST_SIZE]);
        let mut next_code = 0u32;
        let mut idx = 0usize;
        for (len, &count_u16) in counts
            .iter()
            .enumerate()
            .take(FAST_BITS as usize + 1)
            .skip(1)
        {
            next_code <<= 1;
            let count = count_u16 as usize;
            let step = 1usize << len;
            for i in 0..count {
                let sym = symbols[idx + i];
                let entry = ((len as u32) << 16) | u32::from(sym);
                let mut slot = reverse_low_bits(next_code + i as u32, len as u32);
                while slot < FAST_SIZE {
                    fast[slot] = entry;
                    slot += step;
                }
            }
            next_code += count as u32;
            idx += count;
        }
        Ok(Self {
            counts,
            symbols,
            fast,
        })
    }

    #[inline]
    fn decode(&self, reader: &mut BitReader<'_>) -> Result<u16, CliError> {
        reader.fill(FAST_BITS);
        if reader.bit_count >= FAST_BITS {
            let entry = self.fast[(reader.bit_buf as usize) & FAST_MASK];
            if entry != 0 {
                let len = entry >> 16;
                reader.bit_buf >>= len;
                reader.bit_count -= len;
                return Ok((entry & 0xffff) as u16);
            }
        }
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: usize = 0;
        for len in 1..=MAX_BITS {
            code |= reader.read_bits(1)? as i32;
            let count = i32::from(self.counts[len]);
            if code - count < first {
                let pos = index + (code - first) as usize;
                return self
                    .symbols
                    .get(pos)
                    .copied()
                    .ok_or_else(|| CliError::Zlib("invalid huffman symbol index".into()));
            }
            index += count as usize;
            first += count;
            first <<= 1;
            code <<= 1;
        }
        Err(CliError::Zlib("invalid huffman code".into()))
    }
}

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
const CL_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

fn fixed_tables() -> Result<&'static (HuffTable, HuffTable), CliError> {
    static FIXED: OnceLock<(HuffTable, HuffTable)> = OnceLock::new();
    if let Some(pair) = FIXED.get() {
        return Ok(pair);
    }
    let mut litlen = [0u8; 288];
    for slot in &mut litlen[0..144] {
        *slot = 8;
    }
    for slot in &mut litlen[144..256] {
        *slot = 9;
    }
    for slot in &mut litlen[256..280] {
        *slot = 7;
    }
    for slot in &mut litlen[280..288] {
        *slot = 8;
    }
    let dist = [5u8; 32];
    let pair = (
        HuffTable::from_lengths(&litlen)?,
        HuffTable::from_lengths(&dist)?,
    );
    Ok(FIXED.get_or_init(|| pair))
}

fn dynamic_tables(reader: &mut BitReader<'_>) -> Result<(HuffTable, HuffTable), CliError> {
    let hlit = reader.read_bits(5)? as usize + 257;
    let hdist = reader.read_bits(5)? as usize + 1;
    let hclen = reader.read_bits(4)? as usize + 4;
    if hlit > 286 || hdist > 30 {
        return Err(CliError::Zlib("invalid dynamic huffman header".into()));
    }
    let mut cl_lengths = [0u8; 19];
    for &idx in &CL_ORDER[..hclen] {
        cl_lengths[idx] = reader.read_bits(3)? as u8;
    }
    let cl_table = HuffTable::from_lengths(&cl_lengths)?;
    let total = hlit + hdist;
    let mut lengths = Vec::with_capacity(total);
    while lengths.len() < total {
        let sym = cl_table.decode(reader)?;
        match sym {
            0..=15 => lengths.push(sym as u8),
            16 => {
                let prev = *lengths
                    .last()
                    .ok_or_else(|| CliError::Zlib("repeat code without previous length".into()))?;
                let repeat = reader.read_bits(2)? as usize + 3;
                if lengths.len() + repeat > total {
                    return Err(CliError::Zlib("huffman length table overflow".into()));
                }
                lengths.resize(lengths.len() + repeat, prev);
            }
            17 => {
                let repeat = reader.read_bits(3)? as usize + 3;
                if lengths.len() + repeat > total {
                    return Err(CliError::Zlib("huffman length table overflow".into()));
                }
                lengths.resize(lengths.len() + repeat, 0);
            }
            18 => {
                let repeat = reader.read_bits(7)? as usize + 11;
                if lengths.len() + repeat > total {
                    return Err(CliError::Zlib("huffman length table overflow".into()));
                }
                lengths.resize(lengths.len() + repeat, 0);
            }
            _ => return Err(CliError::Zlib("invalid code-length symbol".into())),
        }
    }
    let litlen = HuffTable::from_lengths(&lengths[..hlit])?;
    let dist = HuffTable::from_lengths(&lengths[hlit..])?;
    Ok((litlen, dist))
}

fn decode_huffman_block(
    reader: &mut BitReader<'_>,
    litlen: &HuffTable,
    dist_table: &HuffTable,
    out: &mut Vec<u8>,
    max_output: usize,
) -> Result<(), CliError> {
    loop {
        let sym = litlen.decode(reader)?;
        if sym < 256 {
            if out.len() >= max_output {
                return Err(CliError::Zlib("decompressed output exceeds limit".into()));
            }
            out.push(sym as u8);
        } else if sym == 256 {
            return Ok(());
        } else {
            let len_idx = (sym - 257) as usize;
            if len_idx >= LEN_BASE.len() {
                return Err(CliError::Zlib("invalid length symbol".into()));
            }
            let length = LEN_BASE[len_idx] as usize
                + reader.read_bits(u32::from(LEN_EXTRA[len_idx]))? as usize;
            let dist_sym = dist_table.decode(reader)? as usize;
            if dist_sym >= DIST_BASE.len() {
                return Err(CliError::Zlib("invalid distance symbol".into()));
            }
            let distance = DIST_BASE[dist_sym] as usize
                + reader.read_bits(u32::from(DIST_EXTRA[dist_sym]))? as usize;
            if distance == 0 || distance > out.len() {
                return Err(CliError::Zlib(
                    "back-reference exceeds output window".into(),
                ));
            }
            if out.len().saturating_add(length) > max_output {
                return Err(CliError::Zlib("decompressed output exceeds limit".into()));
            }
            if distance >= length {
                let start = out.len() - distance;
                out.extend_from_within(start..start + length);
            } else {
                out.reserve(length);
                let mut rem = length;
                while rem > 0 {
                    let take = rem.min(distance);
                    let start = out.len() - distance;
                    out.extend_from_within(start..start + take);
                    rem -= take;
                }
            }
        }
    }
}

/// Decompresses an RFC 1950 zlib stream with strict header, Adler-32, and size checks.
pub fn zlib_decompress(data: &[u8]) -> Result<Vec<u8>, CliError> {
    zlib_decompress_bounded(data, MAX_DECOMPRESSED_BYTES)
}

/// Decompresses an RFC 1950 zlib stream enforcing a caller-supplied output cap.
pub fn zlib_decompress_bounded(data: &[u8], max_output: usize) -> Result<Vec<u8>, CliError> {
    if data.len() < 6 {
        return Err(CliError::Zlib("zlib stream shorter than 6 bytes".into()));
    }
    validate_zlib_header(data[0], data[1])
        .map_err(|_| CliError::Zlib("invalid zlib header or preset dictionary".into()))?;

    let mut reader = BitReader::new(data, 2);
    let mut out = Vec::new();
    loop {
        let bfinal = reader.read_bits(1)?;
        let btype = reader.read_bits(2)?;
        match btype {
            0 => {
                reader.align_to_byte();
                let len = reader.read_u16_le()? as usize;
                let nlen = reader.read_u16_le()?;
                if (len as u16) != !nlen {
                    return Err(CliError::Zlib("stored block length mismatch".into()));
                }
                if out.len().saturating_add(len) > max_output {
                    return Err(CliError::Zlib("decompressed output exceeds limit".into()));
                }
                reader.copy_exact_bytes_into(len, &mut out)?;
            }
            1 => {
                let (litlen, dist) = fixed_tables()?;
                decode_huffman_block(&mut reader, litlen, dist, &mut out, max_output)?;
            }
            2 => {
                let (litlen, dist) = dynamic_tables(&mut reader)?;
                decode_huffman_block(&mut reader, &litlen, &dist, &mut out, max_output)?;
            }
            _ => return Err(CliError::Zlib("reserved deflate block type 3".into())),
        }
        if bfinal == 1 {
            break;
        }
    }

    let expected = reader.consume_trailer_u32_be()?;
    let actual = adler32(&out);
    if expected != actual {
        return Err(CliError::Zlib("adler32 checksum mismatch".into()));
    }
    Ok(out)
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn kani_zlib_header_rejects_fdict_and_bad_method() {
        let cmf: u8 = kani::any();
        let flg: u8 = kani::any();
        match validate_zlib_header(cmf, flg) {
            Ok(()) => {
                assert_eq!(cmf & 0x0f, 8);
                assert!((cmf >> 4) <= 7);
                assert_eq!(flg & 0x20, 0);
                assert_eq!((((cmf as u16) << 8) | (flg as u16)) % 31, 0);
            }
            Err(_) => {
                let bad = (cmf & 0x0f) != 8
                    || (cmf >> 4) > 7
                    || (flg & 0x20) != 0
                    || ((((cmf as u16) << 8) | (flg as u16)) % 31) != 0;
                assert!(bad);
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(8)]
    fn kani_adler32_components_in_mod_range() {
        let data: [u8; 4] = kani::any();
        let sum = adler32(&data);
        let s1 = sum & 0xffff;
        let s2 = sum >> 16;
        assert!(s1 < ADLER_MOD);
        assert!(s2 < ADLER_MOD);
    }

    #[kani::proof]
    fn kani_adler32_nmax_chunk_no_overflow() {
        let s1_raw: u16 = kani::any();
        let s2_raw: u16 = kani::any();
        let s1: u64 = u64::from(s1_raw % (ADLER_MOD as u16));
        let s2: u64 = u64::from(s2_raw % (ADLER_MOD as u16));
        let n = ADLER_NMAX as u64;
        let s1_max = s1 + n * 255;
        let s2_max = s2 + n * s1 + 255 * n * (n + 1) / 2;
        assert!(s1_max <= u64::from(u32::MAX));
        assert!(s2_max <= u64::from(u32::MAX));
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn zlib_stored_roundtrip_empty_and_payload() {
        for payload in [b"".as_slice(), b"hello elygit", &[0x5au8; 70_000]] {
            let compressed = zlib_compress_stored(payload);
            let restored = zlib_decompress(&compressed).expect("stored zlib decompresses");
            assert_eq!(restored, payload);
        }
    }

    #[test]
    fn zlib_rejects_corrupt_header_checksum_and_size_limit() {
        assert!(validate_zlib_header(0x78, 0x01).is_ok());
        assert!(validate_zlib_header(0x78, 0x9c).is_ok());
        assert!(validate_zlib_header(0x78, 0x20).is_err()); // FDICT
        assert!(validate_zlib_header(0x79, 0x01).is_err()); // bad CM
        assert!(validate_zlib_header(0x78, 0x02).is_err()); // bad checksum

        let mut z = zlib_compress_stored(b"tamper me");
        let last = z.len() - 1;
        z[last] ^= 0x01;
        assert!(zlib_decompress(&z).is_err());

        let big = zlib_compress_stored(b"abcdefghij");
        assert!(zlib_decompress_bounded(&big, 5).is_err());
    }

    #[test]
    fn adler32_chunked_matches_reference_at_nmax_boundaries() {
        fn adler32_ref(data: &[u8]) -> u32 {
            let (mut s1, mut s2) = (1u32, 0u32);
            for &b in data {
                s1 = (s1 + u32::from(b)) % ADLER_MOD;
                s2 = (s2 + s1) % ADLER_MOD;
            }
            (s2 << 16) | s1
        }
        let max_buf = vec![0xffu8; ADLER_NMAX * 2 + 17];
        for len in [
            0,
            1,
            ADLER_NMAX - 1,
            ADLER_NMAX,
            ADLER_NMAX + 1,
            ADLER_NMAX * 2,
            ADLER_NMAX * 2 + 1,
            ADLER_NMAX * 2 + 17,
        ] {
            let slice = &max_buf[..len];
            assert_eq!(adler32(slice), adler32_ref(slice), "len={len}");
        }
    }

    #[test]
    fn zlib_compress_stored_parts_matches_contiguous_encoding() {
        let hdr = b"blob 70000\0";
        let payload = vec![0x3cu8; 70_000];
        let mut combined = Vec::with_capacity(hdr.len() + payload.len());
        combined.extend_from_slice(hdr);
        combined.extend_from_slice(&payload);
        let a = zlib_compress_stored(&combined);
        let b = zlib_compress_stored_parts(hdr, &payload);
        assert_eq!(a, b);
        assert_eq!(zlib_decompress(&b).unwrap(), combined);
    }
}
