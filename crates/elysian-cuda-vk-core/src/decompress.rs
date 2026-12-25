//! Pure-safe, bounded decompressors for compressed CUDA fatbin payloads.
//!
//! Supports:
//! - Raw LZ4 block decompression ([`decompress_lz4_block`]) used by `nvfatbin`
//!   flags `0x2000` / `0x4000`.
//! - RFC 1950 zlib / RFC 1951 DEFLATE decompression ([`decompress_zlib`]) with
//!   stored (`BTYPE=00`), fixed Huffman (`BTYPE=01`), dynamic Huffman
//!   (`BTYPE=10`), and Adler-32 checksum verification, used by `nvfatbin` flag
//!   `0x1000` (and legacy `0x02` when an uncompressed size is recorded).

use crate::ptx::PtxError;

/// Maximum DEFLATE back-reference window distance (32 KiB, RFC 1951).
const DEFLATE_MAX_WINDOW: usize = 32 * 1024;
/// Maximum Huffman code bit length in RFC 1951.
const DEFLATE_MAX_BITS: usize = 15;
/// RFC 1951 code-length alphabet permutation order.
const CODE_LEN_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];
/// RFC 1951 length symbol base values (codes `257..=285`).
const LEN_BASE: [usize; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
/// RFC 1951 length symbol extra bits (codes `257..=285`).
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
/// RFC 1951 distance symbol base values (codes `0..=29`).
const DIST_BASE: [usize; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
/// RFC 1951 distance symbol extra bits (codes `0..=29`).
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];
/// Cap for initial output buffer pre-allocation to avoid trusting header sizes.
const INITIAL_RESERVE_CAP: usize = 64 * 1024;
/// Adler-32 prime modulus (RFC 1950).
const ADLER_MOD: u32 = 65_521;

/// Returns `true` iff an LZ4 back-reference `offset` points strictly inside
/// the already-produced output prefix of length `produced`.
#[must_use]
pub const fn is_valid_lz4_offset(offset: usize, produced: usize) -> bool {
    offset > 0 && offset <= produced
}

/// Checks whether appending `run_len` bytes to `produced` stays strictly
/// within `max_len` without integer overflow.
#[must_use]
pub const fn lz4_checked_output_len(
    produced: usize,
    run_len: usize,
    max_len: usize,
) -> Option<usize> {
    match produced.checked_add(run_len) {
        Some(next) if next <= max_len => Some(next),
        _ => None,
    }
}

/// Computes the RFC 1950 Adler-32 checksum of `data`.
#[must_use]
pub fn adler32(data: &[u8]) -> u32 {
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    for &b in data {
        s1 = (s1 + u32::from(b)) % ADLER_MOD;
        s2 = (s2 + s1) % ADLER_MOD;
    }
    (s2 << 16) | s1
}

/// Decompresses a raw LZ4 block (without framing header) with strict bounds
/// checks and a hard `max_len` output limit.
///
/// If `expected_len` is `Some(n)`, fails closed unless `n <= max_len` and the
/// decoded stream produces exactly `n` bytes.
pub fn decompress_lz4_block(
    src: &[u8],
    expected_len: Option<usize>,
    max_len: usize,
) -> Result<Vec<u8>, PtxError> {
    if let Some(exp) = expected_len
        && exp > max_len
    {
        return Err(PtxError::LimitExceeded("decompressed LZ4 output"));
    }
    if src.is_empty() {
        return match expected_len {
            Some(0) | None => Ok(Vec::new()),
            Some(_) => Err(PtxError::SyntaxError("empty LZ4 block".to_owned())),
        };
    }

    let reserve = expected_len
        .unwrap_or_else(|| src.len().saturating_mul(4))
        .min(max_len)
        .min(INITIAL_RESERVE_CAP);
    let mut out = Vec::with_capacity(reserve);
    let mut ip = 0usize;

    while ip < src.len() {
        let token = src[ip];
        ip += 1;

        // Literal run length.
        let mut lit_len = usize::from(token >> 4);
        if lit_len == 15 {
            loop {
                if ip >= src.len() {
                    return Err(PtxError::SyntaxError(
                        "truncated LZ4 literal length".to_owned(),
                    ));
                }
                let b = src[ip];
                ip += 1;
                lit_len = lit_len
                    .checked_add(usize::from(b))
                    .ok_or(PtxError::Overflow)?;
                if lit_len > max_len {
                    return Err(PtxError::LimitExceeded("decompressed LZ4 output"));
                }
                if b != 255 {
                    break;
                }
            }
        }

        let lit_end = ip.checked_add(lit_len).ok_or(PtxError::Overflow)?;
        if lit_end > src.len() {
            return Err(PtxError::SyntaxError("truncated LZ4 literals".to_owned()));
        }
        if lz4_checked_output_len(out.len(), lit_len, max_len).is_none() {
            return Err(PtxError::LimitExceeded("decompressed LZ4 output"));
        }
        out.extend_from_slice(&src[ip..lit_end]);
        ip = lit_end;

        // Final LZ4 sequence terminates after the literal run.
        if ip == src.len() {
            break;
        }

        // Match offset (16-bit little-endian, 1..=out.len()).
        let off_end = ip.checked_add(2).ok_or(PtxError::Overflow)?;
        if off_end > src.len() {
            return Err(PtxError::SyntaxError(
                "truncated LZ4 match offset".to_owned(),
            ));
        }
        let offset = usize::from(u16::from_le_bytes([src[ip], src[ip + 1]]));
        ip = off_end;
        if !is_valid_lz4_offset(offset, out.len()) {
            return Err(PtxError::SyntaxError("invalid LZ4 match offset".to_owned()));
        }

        // Match length (nibble + 4, plus optional varint bytes).
        let mut match_len = usize::from(token & 0x0F);
        if match_len == 15 {
            loop {
                if ip >= src.len() {
                    return Err(PtxError::SyntaxError(
                        "truncated LZ4 match length".to_owned(),
                    ));
                }
                let b = src[ip];
                ip += 1;
                match_len = match_len
                    .checked_add(usize::from(b))
                    .ok_or(PtxError::Overflow)?;
                if match_len > max_len {
                    return Err(PtxError::LimitExceeded("decompressed LZ4 output"));
                }
                if b != 255 {
                    break;
                }
            }
        }
        match_len = match_len.checked_add(4).ok_or(PtxError::Overflow)?;

        if lz4_checked_output_len(out.len(), match_len, max_len).is_none() {
            return Err(PtxError::LimitExceeded("decompressed LZ4 output"));
        }
        // Byte-by-byte copy handles overlapping RLE-style matches (`offset < match_len`).
        let start = out.len() - offset;
        for i in 0..match_len {
            let b = out[start + i];
            out.push(b);
        }
    }

    if let Some(exp) = expected_len
        && out.len() != exp
    {
        return Err(PtxError::SyntaxError(
            "LZ4 decompressed length mismatch".to_owned(),
        ));
    }

    Ok(out)
}

/// Decompresses an RFC 1950 zlib stream (RFC 1951 DEFLATE payload with
/// Adler-32 trailer) under a strict `max_len` output bound.
///
/// Supports stored (`BTYPE=00`), fixed Huffman (`BTYPE=01`), and dynamic
/// Huffman (`BTYPE=10`) blocks. Rejects preset dictionaries (`FDICT=1`),
/// bad headers, oversubscribed trees, out-of-window back-references, and
/// Adler-32 mismatches.
pub fn decompress_zlib(
    src: &[u8],
    expected_len: Option<usize>,
    max_len: usize,
) -> Result<Vec<u8>, PtxError> {
    if let Some(exp) = expected_len
        && exp > max_len
    {
        return Err(PtxError::LimitExceeded("decompressed zlib output"));
    }
    if src.len() < 6 {
        return Err(PtxError::SyntaxError("truncated zlib stream".to_owned()));
    }
    let cmf = src[0];
    let flg = src[1];
    let cm = cmf & 0x0F;
    let cinfo = cmf >> 4;
    if cm != 8 || cinfo > 7 {
        return Err(PtxError::SyntaxError("invalid zlib header".to_owned()));
    }
    if (((u16::from(cmf)) << 8) | u16::from(flg)) % 31 != 0 {
        return Err(PtxError::SyntaxError(
            "zlib header check bits failed".to_owned(),
        ));
    }
    if (flg & 0x20) != 0 {
        return Err(PtxError::Unsupported(
            "zlib preset dictionary is not supported".to_owned(),
        ));
    }

    let deflate_bytes = &src[2..src.len() - 4];
    let expected_adler = u32::from_be_bytes([
        src[src.len() - 4],
        src[src.len() - 3],
        src[src.len() - 2],
        src[src.len() - 1],
    ]);

    let reserve = expected_len
        .unwrap_or_else(|| deflate_bytes.len().saturating_mul(4))
        .min(max_len)
        .min(INITIAL_RESERVE_CAP);
    let mut out = Vec::with_capacity(reserve);
    let mut br = BitReader::new(deflate_bytes);

    loop {
        let bfinal = br.read_bits(1)?;
        let btype = br.read_bits(2)?;
        match btype {
            0 => decode_stored_block(&mut br, &mut out, max_len)?,
            1 => {
                let (litlen, dist) = build_fixed_tables()?;
                decode_huffman_block(&mut br, &litlen, &dist, &mut out, max_len)?;
            }
            2 => {
                let (litlen, dist) = read_dynamic_tables(&mut br)?;
                decode_huffman_block(&mut br, &litlen, &dist, &mut out, max_len)?;
            }
            _ => {
                return Err(PtxError::SyntaxError(
                    "invalid DEFLATE block type 3".to_owned(),
                ));
            }
        }
        if bfinal == 1 {
            break;
        }
    }

    if adler32(&out) != expected_adler {
        return Err(PtxError::SyntaxError("zlib Adler-32 mismatch".to_owned()));
    }
    if let Some(exp) = expected_len
        && out.len() != exp
    {
        return Err(PtxError::SyntaxError(
            "zlib decompressed length mismatch".to_owned(),
        ));
    }
    Ok(out)
}

struct BitReader<'a> {
    data: &'a [u8],
    pos: usize,
    buf: u64,
    bits: u32,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            pos: 0,
            buf: 0,
            bits: 0,
        }
    }

    fn read_bits(&mut self, count: u32) -> Result<u32, PtxError> {
        debug_assert!(count <= 24);
        while self.bits < count {
            if self.pos >= self.data.len() {
                return Err(PtxError::SyntaxError(
                    "unexpected end of DEFLATE bitstream".to_owned(),
                ));
            }
            self.buf |= u64::from(self.data[self.pos]) << self.bits;
            self.pos += 1;
            self.bits += 8;
        }
        let mask = (1u64 << count) - 1;
        let val = (self.buf & mask) as u32;
        self.buf >>= count;
        self.bits -= count;
        Ok(val)
    }

    fn align_to_byte(&mut self) {
        let drop = self.bits % 8;
        self.buf >>= drop;
        self.bits -= drop;
    }

    fn read_aligned_bytes(&mut self, count: usize) -> Result<Vec<u8>, PtxError> {
        self.align_to_byte();
        let mut out = Vec::with_capacity(count.min(INITIAL_RESERVE_CAP));
        while out.len() < count && self.bits >= 8 {
            out.push((self.buf & 0xFF) as u8);
            self.buf >>= 8;
            self.bits -= 8;
        }
        let rem = count - out.len();
        if rem > 0 {
            let end = self.pos.checked_add(rem).ok_or(PtxError::Overflow)?;
            if end > self.data.len() {
                return Err(PtxError::SyntaxError(
                    "truncated DEFLATE stored block".to_owned(),
                ));
            }
            out.extend_from_slice(&self.data[self.pos..end]);
            self.pos = end;
        }
        Ok(out)
    }
}

struct HuffmanTable {
    counts: [u16; DEFLATE_MAX_BITS + 1],
    symbols: Vec<u16>,
}

impl HuffmanTable {
    fn from_lengths(lengths: &[u8]) -> Result<Self, PtxError> {
        let mut counts = [0u16; DEFLATE_MAX_BITS + 1];
        for &len in lengths {
            if usize::from(len) > DEFLATE_MAX_BITS {
                return Err(PtxError::SyntaxError(
                    "Huffman code length exceeds 15 bits".to_owned(),
                ));
            }
            counts[usize::from(len)] = counts[usize::from(len)]
                .checked_add(1)
                .ok_or(PtxError::Overflow)?;
        }

        // Validate against oversubscription (RFC 1951 §3.2.2).
        let mut left: i32 = 1;
        for &c in &counts[1..] {
            left = left
                .checked_mul(2)
                .and_then(|v| v.checked_sub(i32::from(c)))
                .ok_or(PtxError::Overflow)?;
            if left < 0 {
                return Err(PtxError::SyntaxError(
                    "oversubscribed Huffman code table".to_owned(),
                ));
            }
        }

        let mut offsets = [0usize; DEFLATE_MAX_BITS + 1];
        for bits in 1..DEFLATE_MAX_BITS {
            offsets[bits + 1] = offsets[bits] + usize::from(counts[bits]);
        }
        let total: usize = counts[1..].iter().map(|&c| usize::from(c)).sum();
        let mut symbols = vec![0u16; total];
        for (sym, &len) in lengths.iter().enumerate() {
            if len != 0 {
                let idx = offsets[usize::from(len)];
                symbols[idx] = sym as u16;
                offsets[usize::from(len)] = idx + 1;
            }
        }
        Ok(Self { counts, symbols })
    }

    fn decode(&self, br: &mut BitReader<'_>) -> Result<u16, PtxError> {
        let mut code: i32 = 0;
        let mut first: i32 = 0;
        let mut index: usize = 0;
        for len in 1..=DEFLATE_MAX_BITS {
            code |= br.read_bits(1)? as i32;
            let count = i32::from(self.counts[len]);
            if code - count < first {
                let sym_idx = index + (code - first) as usize;
                return self.symbols.get(sym_idx).copied().ok_or_else(|| {
                    PtxError::SyntaxError("Huffman symbol index out of range".to_owned())
                });
            }
            index += count as usize;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err(PtxError::SyntaxError("invalid Huffman code".to_owned()))
    }
}

fn decode_stored_block(
    br: &mut BitReader<'_>,
    out: &mut Vec<u8>,
    max_len: usize,
) -> Result<(), PtxError> {
    let hdr = br.read_aligned_bytes(4)?;
    let len = u16::from_le_bytes([hdr[0], hdr[1]]);
    let nlen = u16::from_le_bytes([hdr[2], hdr[3]]);
    if len != !nlen {
        return Err(PtxError::SyntaxError(
            "DEFLATE stored block len/nlen mismatch".to_owned(),
        ));
    }
    let next_len = out
        .len()
        .checked_add(usize::from(len))
        .ok_or(PtxError::Overflow)?;
    if next_len > max_len {
        return Err(PtxError::LimitExceeded("decompressed zlib output"));
    }
    let bytes = br.read_aligned_bytes(usize::from(len))?;
    out.extend_from_slice(&bytes);
    Ok(())
}

fn build_fixed_tables() -> Result<(HuffmanTable, HuffmanTable), PtxError> {
    let mut litlen = [0u8; 288];
    for (sym, slot) in litlen.iter_mut().enumerate() {
        *slot = match sym {
            0..=143 => 8,
            144..=255 => 9,
            256..=279 => 7,
            _ => 8,
        };
    }
    let dist = [5u8; 32];
    Ok((
        HuffmanTable::from_lengths(&litlen)?,
        HuffmanTable::from_lengths(&dist)?,
    ))
}

fn read_dynamic_tables(br: &mut BitReader<'_>) -> Result<(HuffmanTable, HuffmanTable), PtxError> {
    let hlit = br.read_bits(5)? as usize + 257;
    let hdist = br.read_bits(5)? as usize + 1;
    let hclen = br.read_bits(4)? as usize + 4;
    if hlit > 286 || hdist > 30 {
        return Err(PtxError::SyntaxError(
            "invalid dynamic Huffman table counts".to_owned(),
        ));
    }

    let mut cl_lengths = [0u8; 19];
    for &idx in &CODE_LEN_ORDER[..hclen] {
        cl_lengths[idx] = br.read_bits(3)? as u8;
    }
    let cl_table = HuffmanTable::from_lengths(&cl_lengths)?;

    let total = hlit + hdist;
    let mut lengths = Vec::with_capacity(total);
    while lengths.len() < total {
        let sym = cl_table.decode(br)?;
        match sym {
            0..=15 => lengths.push(sym as u8),
            16 => {
                let Some(&prev) = lengths.last() else {
                    return Err(PtxError::SyntaxError(
                        "Huffman repeat code 16 with no previous length".to_owned(),
                    ));
                };
                let repeat = br.read_bits(2)? as usize + 3;
                if lengths.len() + repeat > total {
                    return Err(PtxError::SyntaxError(
                        "Huffman repeat code 16 overflows table".to_owned(),
                    ));
                }
                lengths.resize(lengths.len() + repeat, prev);
            }
            17 => {
                let repeat = br.read_bits(3)? as usize + 3;
                if lengths.len() + repeat > total {
                    return Err(PtxError::SyntaxError(
                        "Huffman repeat code 17 overflows table".to_owned(),
                    ));
                }
                lengths.resize(lengths.len() + repeat, 0);
            }
            18 => {
                let repeat = br.read_bits(7)? as usize + 11;
                if lengths.len() + repeat > total {
                    return Err(PtxError::SyntaxError(
                        "Huffman repeat code 18 overflows table".to_owned(),
                    ));
                }
                lengths.resize(lengths.len() + repeat, 0);
            }
            _ => {
                return Err(PtxError::SyntaxError(
                    "invalid code-length Huffman symbol".to_owned(),
                ));
            }
        }
    }

    let litlen = HuffmanTable::from_lengths(&lengths[..hlit])?;
    let dist = HuffmanTable::from_lengths(&lengths[hlit..])?;
    Ok((litlen, dist))
}

fn decode_huffman_block(
    br: &mut BitReader<'_>,
    litlen: &HuffmanTable,
    dist: &HuffmanTable,
    out: &mut Vec<u8>,
    max_len: usize,
) -> Result<(), PtxError> {
    loop {
        let sym = litlen.decode(br)?;
        if sym < 256 {
            if out.len() >= max_len {
                return Err(PtxError::LimitExceeded("decompressed zlib output"));
            }
            out.push(sym as u8);
        } else if sym == 256 {
            return Ok(());
        } else {
            let len_idx = usize::from(sym) - 257;
            if len_idx >= LEN_BASE.len() {
                return Err(PtxError::SyntaxError(
                    "invalid DEFLATE length symbol".to_owned(),
                ));
            }
            let extra_len = br.read_bits(u32::from(LEN_EXTRA[len_idx]))? as usize;
            let length = LEN_BASE[len_idx] + extra_len;

            let dist_sym = usize::from(dist.decode(br)?);
            if dist_sym >= DIST_BASE.len() {
                return Err(PtxError::SyntaxError(
                    "invalid DEFLATE distance symbol".to_owned(),
                ));
            }
            let extra_dist = br.read_bits(u32::from(DIST_EXTRA[dist_sym]))? as usize;
            let distance = DIST_BASE[dist_sym] + extra_dist;
            if distance == 0 || distance > DEFLATE_MAX_WINDOW || distance > out.len() {
                return Err(PtxError::SyntaxError(
                    "DEFLATE back-reference distance out of bounds".to_owned(),
                ));
            }
            let next_len = out.len().checked_add(length).ok_or(PtxError::Overflow)?;
            if next_len > max_len {
                return Err(PtxError::LimitExceeded("decompressed zlib output"));
            }
            let start = out.len() - distance;
            for i in 0..length {
                let b = out[start + i];
                out.push(b);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct BitWriter {
        bytes: Vec<u8>,
        cur: u64,
        bits: u32,
    }

    impl BitWriter {
        fn new() -> Self {
            Self {
                bytes: Vec::new(),
                cur: 0,
                bits: 0,
            }
        }

        fn write_bits_lsb(&mut self, val: u32, count: u32) {
            self.cur |= u64::from(val) << self.bits;
            self.bits += count;
            while self.bits >= 8 {
                self.bytes.push((self.cur & 0xFF) as u8);
                self.cur >>= 8;
                self.bits -= 8;
            }
        }

        fn write_huff_code_msb(&mut self, code: u32, len: u32) {
            for shift in (0..len).rev() {
                self.write_bits_lsb((code >> shift) & 1, 1);
            }
        }

        fn finish(mut self) -> Vec<u8> {
            if self.bits > 0 {
                self.bytes.push((self.cur & 0xFF) as u8);
            }
            self.bytes
        }
    }

    fn wrap_zlib(deflate: &[u8], payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(2 + deflate.len() + 4);
        out.extend_from_slice(&[0x78, 0x9C]); // CM=8, CINFO=7, valid FCHECK
        out.extend_from_slice(deflate);
        out.extend_from_slice(&adler32(payload).to_be_bytes());
        out
    }

    fn encode_fixed_huffman_zlib(payload: &[u8]) -> Vec<u8> {
        let mut bw = BitWriter::new();
        bw.write_bits_lsb(1, 1); // BFINAL=1
        bw.write_bits_lsb(1, 2); // BTYPE=01 (fixed Huffman)
        for &b in payload {
            let sym = u32::from(b);
            if sym <= 143 {
                bw.write_huff_code_msb(0b0011_0000 + sym, 8);
            } else {
                bw.write_huff_code_msb(0b1_1001_0000 + (sym - 144), 9);
            }
        }
        bw.write_huff_code_msb(0, 7); // End-of-block (256)
        wrap_zlib(&bw.finish(), payload)
    }

    #[test]
    fn lz4_literal_match_and_rle_overlap() {
        // Token 1: 4 literals "ABCD", offset=4, match_len=4+2=6 ("ABCDAB") -> "ABCDABCDAB".
        let mut block = Vec::new();
        block.push((4 << 4) | 2);
        block.extend_from_slice(b"ABCD");
        block.extend_from_slice(&4u16.to_le_bytes());
        // Token 2: 1 literal "!", offset=1, match_len=4+3=7 ("!!!!!!!") -> overlapping RLE.
        block.push((1 << 4) | 3);
        block.push(b'!');
        block.extend_from_slice(&1u16.to_le_bytes());
        // Trailing literal-only sequence: 2 literals "OK".
        block.push(2 << 4);
        block.extend_from_slice(b"OK");

        let expected = b"ABCDABCDAB!!!!!!!!OK";
        let got = decompress_lz4_block(&block, Some(expected.len()), 1024).unwrap();
        assert_eq!(got, expected);
    }

    #[test]
    fn lz4_rejects_bad_offset_truncation_and_bomb() {
        // Zero offset.
        let zero_off = [0x10, b'A', 0x00, 0x00];
        assert!(decompress_lz4_block(&zero_off, None, 64).is_err());

        // Offset past produced output.
        let oob_off = [0x10, b'A', 0x05, 0x00];
        assert!(decompress_lz4_block(&oob_off, None, 64).is_err());

        // Output exceeding max_len.
        let mut bomb = vec![(1 << 4) | 15, b'X', 1, 0];
        bomb.push(20); // match len = 15 + 20 + 4 = 39; total = 40
        assert_eq!(
            decompress_lz4_block(&bomb, None, 16),
            Err(PtxError::LimitExceeded("decompressed LZ4 output"))
        );

        // Truncated literal run.
        assert!(decompress_lz4_block(&[0x50, b'A', b'B'], None, 64).is_err());
    }

    #[test]
    fn zlib_stored_fixed_and_dynamic_roundtrip() {
        let payload = b".version 8.5\n.target sm_90a\n.entry k() { ret; }\n";

        // 1. Stored block (BTYPE=00).
        let mut stored = vec![0x01]; // BFINAL=1, BTYPE=00
        let len = payload.len() as u16;
        stored.extend_from_slice(&len.to_le_bytes());
        stored.extend_from_slice(&(!len).to_le_bytes());
        stored.extend_from_slice(payload);
        let z_stored = wrap_zlib(&stored, payload);
        assert_eq!(
            decompress_zlib(&z_stored, Some(payload.len()), 1024).unwrap(),
            payload
        );

        // 2. Fixed Huffman block (BTYPE=01).
        let z_fixed = encode_fixed_huffman_zlib(payload);
        assert_eq!(
            decompress_zlib(&z_fixed, Some(payload.len()), 1024).unwrap(),
            payload
        );

        // 3. Dynamic Huffman block (BTYPE=10): lit/len symbols {65='A'(1), 256=EOB(1)}, dist {0(1)}.
        //    Encodes "AAAA" (with match length 3, dist 1 -> "AAAA") followed by EOB.
        let dyn_payload = b"AAAA";
        let mut bw = BitWriter::new();
        bw.write_bits_lsb(1, 1); // BFINAL=1
        bw.write_bits_lsb(2, 2); // BTYPE=10
        bw.write_bits_lsb(0, 5); // HLIT = 257 (0..=256)
        bw.write_bits_lsb(0, 5); // HDIST = 1 (0)
        // HCLEN = 4 -> code length order [16, 17, 18, 0]; we only need codes 0, 1, 18.
        // Set HCLEN = 18 (14 -> 18 entries) so index 1 is included cleanly.
        bw.write_bits_lsb(14, 4); // HCLEN = 18
        // CODE_LEN_ORDER = [16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,...]
        // Assign length 2 to symbols: 0 (00), 1 (01), 18 (10).
        for &sym in &CODE_LEN_ORDER[..18] {
            let bits = if sym == 0 || sym == 1 || sym == 18 {
                2
            } else {
                0
            };
            bw.write_bits_lsb(bits, 3);
        }
        // Emit 257 lit/len lengths: 65 zeros, one 1, 190 zeros, one 1.
        // 65 zeros = sym 18 with extra 65 - 11 = 54.
        bw.write_huff_code_msb(0b10, 2);
        bw.write_bits_lsb(54, 7);
        // sym 1 for 'A' (index 65).
        bw.write_huff_code_msb(0b01, 2);
        // 190 zeros = 138 zeros (sym 18, extra 127) + 52 zeros (sym 18, extra 41).
        bw.write_huff_code_msb(0b10, 2);
        bw.write_bits_lsb(127, 7);
        bw.write_huff_code_msb(0b10, 2);
        bw.write_bits_lsb(41, 7);
        // sym 1 for EOB (index 256).
        bw.write_huff_code_msb(0b01, 2);
        // 1 distance length: sym 1 for dist 0.
        bw.write_huff_code_msb(0b01, 2);
        // Payload: 'A' (0), 'A' (0), 'A' (0), 'A' (0), EOB (1).
        for _ in 0..4 {
            bw.write_bits_lsb(0, 1);
        }
        bw.write_bits_lsb(1, 1);
        let z_dyn = wrap_zlib(&bw.finish(), dyn_payload);
        assert_eq!(
            decompress_zlib(&z_dyn, Some(dyn_payload.len()), 1024).unwrap(),
            dyn_payload
        );
    }

    #[test]
    fn zlib_rejects_bad_checksum_fdict_and_limit() {
        let payload = b"hello world";
        let mut z = encode_fixed_huffman_zlib(payload);
        // Corrupt Adler-32 trailer.
        let last = z.len() - 1;
        z[last] ^= 0xFF;
        assert!(decompress_zlib(&z, None, 1024).is_err());

        // FDICT preset dictionary must be rejected as Unsupported.
        let fdict_hdr = [0x78, 0xBB, 0, 0, 0, 0, 0, 0];
        assert!(matches!(
            decompress_zlib(&fdict_hdr, None, 1024),
            Err(PtxError::Unsupported(_))
        ));

        // Exceeding max_len must fail with LimitExceeded.
        let z_ok = encode_fixed_huffman_zlib(payload);
        assert_eq!(
            decompress_zlib(&z_ok, None, 4),
            Err(PtxError::LimitExceeded("decompressed zlib output"))
        );
    }
}
