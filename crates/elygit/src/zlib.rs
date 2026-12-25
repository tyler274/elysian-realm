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

/// Maximum uncompressed payload length permitted by [`zlib_decompress`] (256 MiB).
pub const MAX_DECOMPRESSED_BYTES: usize = 256 * 1024 * 1024;
/// Maximum raw bytes per RFC 1951 stored DEFLATE block.
pub const MAX_STORED_BLOCK_BYTES: usize = 65_535;
/// RFC 1950 Adler-32 prime modulus.
const ADLER_MOD: u32 = 65_521;

/// Computes the RFC 1950 Adler-32 checksum of `data`.
#[must_use]
pub fn adler32(data: &[u8]) -> u32 {
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    let mut i = 0;
    while i < data.len() {
        s1 += u32::from(data[i]);
        if s1 >= ADLER_MOD {
            s1 -= ADLER_MOD;
        }
        s2 += s1;
        if s2 >= ADLER_MOD {
            s2 -= ADLER_MOD;
        }
        i += 1;
    }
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
    let chunks = if data.is_empty() {
        1
    } else {
        data.len().div_ceil(MAX_STORED_BLOCK_BYTES)
    };
    let mut out = Vec::with_capacity(2 + data.len() + chunks * 5 + 4);
    // CMF=0x78 (DEFLATE, 32 KiB window), FLG=0x01 (level 0, check bits satisfy %31==0).
    out.push(0x78);
    out.push(0x01);

    if data.is_empty() {
        out.extend_from_slice(&[0x01, 0x00, 0x00, 0xff, 0xff]);
    } else {
        let mut offset = 0;
        while offset < data.len() {
            let remaining = data.len() - offset;
            let len = remaining.min(MAX_STORED_BLOCK_BYTES);
            let is_final = offset + len == data.len();
            out.push(if is_final { 0x01 } else { 0x00 });
            let l16 = len as u16;
            out.extend_from_slice(&l16.to_le_bytes());
            out.extend_from_slice(&(!l16).to_le_bytes());
            out.extend_from_slice(&data[offset..offset + len]);
            offset += len;
        }
    }

    let sum = adler32(data);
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

    fn fill(&mut self, needed: u32) {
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

    fn read_exact_bytes(&mut self, count: usize) -> Result<Vec<u8>, CliError> {
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(self.read_bits(8)? as u8);
        }
        Ok(out)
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

/// Canonical Huffman table matching RFC 1951 (MSB-first canonical codes, LSB-first bitstream).
struct HuffTable {
    counts: [u16; MAX_BITS + 1],
    symbols: Vec<u16>,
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
        Ok(Self { counts, symbols })
    }

    fn decode(&self, reader: &mut BitReader<'_>) -> Result<u16, CliError> {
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

fn fixed_tables() -> Result<(HuffTable, HuffTable), CliError> {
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
    Ok((
        HuffTable::from_lengths(&litlen)?,
        HuffTable::from_lengths(&dist)?,
    ))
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
            for _ in 0..length {
                let b = out[out.len() - distance];
                out.push(b);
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
                let chunk = reader.read_exact_bytes(len)?;
                out.extend_from_slice(&chunk);
            }
            1 => {
                let (litlen, dist) = fixed_tables()?;
                decode_huffman_block(&mut reader, &litlen, &dist, &mut out, max_output)?;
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
}
