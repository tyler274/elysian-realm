//! `.elysiatrace` (`ELYSIATRC1`) header codec, FNV-1a digest, and monotonic crash minimizer.

/// Canonical 10-byte magic identifying an `.elysiatrace` binary record.
pub const ELYSIATRACE_MAGIC: [u8; 10] = *b"ELYSIATRC1";

/// Supported `.elysiatrace` container format version.
pub const ELYSIATRACE_VERSION: u8 = 1;

/// Fixed byte length of an `.elysiatrace` header (`10` magic + `1` ver + `1` flags + `4` len).
pub const ELYSIATRACE_HEADER_LEN: usize = 16;

/// Hard upper bound on a single `.elysiatrace` payload accepted for promotion.
pub const MAX_ELYSIATRACE_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;

/// Errors returned by `.elysiatrace` header parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TraceError {
    /// Input slice was shorter than [`ELYSIATRACE_HEADER_LEN`].
    TooShort,
    /// First 10 bytes did not match [`ELYSIATRACE_MAGIC`].
    BadMagic,
    /// Format version byte was not [`ELYSIATRACE_VERSION`].
    UnsupportedVersion,
    /// Declared payload length exceeded [`MAX_ELYSIATRACE_PAYLOAD_BYTES`].
    PayloadTooLarge,
    /// Actual remaining bytes did not match declared payload length.
    LengthMismatch,
}

/// Validated `.elysiatrace` record header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraceHeader {
    /// Format version (`== ELYSIATRACE_VERSION`).
    pub version: u8,
    /// Trace flags bitfield.
    pub flags: u8,
    /// Exact payload length in bytes.
    pub payload_len: u32,
}

/// Encode a validated 16-byte `.elysiatrace` header.
#[must_use]
pub const fn encode_elysiatrace_header(
    flags: u8,
    payload_len: u32,
) -> [u8; ELYSIATRACE_HEADER_LEN] {
    let len_bytes = payload_len.to_le_bytes();
    [
        ELYSIATRACE_MAGIC[0],
        ELYSIATRACE_MAGIC[1],
        ELYSIATRACE_MAGIC[2],
        ELYSIATRACE_MAGIC[3],
        ELYSIATRACE_MAGIC[4],
        ELYSIATRACE_MAGIC[5],
        ELYSIATRACE_MAGIC[6],
        ELYSIATRACE_MAGIC[7],
        ELYSIATRACE_MAGIC[8],
        ELYSIATRACE_MAGIC[9],
        ELYSIATRACE_VERSION,
        flags,
        len_bytes[0],
        len_bytes[1],
        len_bytes[2],
        len_bytes[3],
    ]
}

/// Parse and validate an `.elysiatrace` binary record without allocating.
pub fn parse_elysiatrace(bytes: &[u8]) -> Result<(TraceHeader, &[u8]), TraceError> {
    if bytes.len() < ELYSIATRACE_HEADER_LEN {
        return Err(TraceError::TooShort);
    }
    if bytes[..10] != ELYSIATRACE_MAGIC {
        return Err(TraceError::BadMagic);
    }
    let version = bytes[10];
    if version != ELYSIATRACE_VERSION {
        return Err(TraceError::UnsupportedVersion);
    }
    let flags = bytes[11];
    let payload_len = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
    let len_usize = payload_len as usize;
    if len_usize > MAX_ELYSIATRACE_PAYLOAD_BYTES {
        return Err(TraceError::PayloadTooLarge);
    }
    let payload = &bytes[ELYSIATRACE_HEADER_LEN..];
    if payload.len() != len_usize {
        return Err(TraceError::LengthMismatch);
    }
    Ok((
        TraceHeader {
            version,
            flags,
            payload_len,
        },
        payload,
    ))
}

/// Compute a deterministic non-zero FNV-1a 64-bit digest (`0` reserved as empty slot sentinel).
#[must_use]
pub const fn fnv1a_digest_nonzero(payload: &[u8]) -> u64 {
    let mut h = 0xCBF2_9CE4_8422_2325u64;
    let mut i = 0usize;
    while i < payload.len() {
        h ^= payload[i] as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
        i += 1;
    }
    if h == 0 { 1 } else { h }
}

/// Result of deterministic monotonic crash payload minimization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MinimizedTrace<'a> {
    /// Reduced contiguous slice (guaranteed `payload.len() <= input.len()`).
    pub payload: &'a [u8],
    /// Number of successful shrinkage steps applied.
    pub shrink_steps: usize,
    /// True if the original input reproduced the failure predicate.
    pub reproduced: bool,
}

/// Deterministically shrink `input` while preserving `reproduces_crash`.
///
/// Uses bounded binary suffix/prefix trimming so shrinkage is strictly
/// monotone (`out.payload.len() <= input.len()`) and allocation-free.
pub fn minimize_crash_payload<F>(input: &[u8], mut reproduces_crash: F) -> MinimizedTrace<'_>
where
    F: FnMut(&[u8]) -> bool,
{
    if !reproduces_crash(input) {
        return MinimizedTrace {
            payload: input,
            shrink_steps: 0,
            reproduced: false,
        };
    }

    let mut cur = input;
    let mut steps = 0usize;

    // Trim trailing bytes via binary halving while failure reproduces.
    let mut chunk = cur.len() / 2;
    while chunk > 0 {
        while cur.len() > chunk {
            let candidate = &cur[..cur.len() - chunk];
            if reproduces_crash(candidate) {
                cur = candidate;
                steps += 1;
            } else {
                break;
            }
        }
        chunk /= 2;
    }

    // Trim leading bytes via binary halving while failure reproduces.
    let mut head_chunk = cur.len() / 2;
    while head_chunk > 0 {
        while cur.len() > head_chunk {
            let candidate = &cur[head_chunk..];
            if reproduces_crash(candidate) {
                cur = candidate;
                steps += 1;
            } else {
                break;
            }
        }
        head_chunk /= 2;
    }

    // Final single-byte checks on both ends.
    while cur.len() > 1 && reproduces_crash(&cur[..cur.len() - 1]) {
        cur = &cur[..cur.len() - 1];
        steps += 1;
    }
    while cur.len() > 1 && reproduces_crash(&cur[1..]) {
        cur = &cur[1..];
        steps += 1;
    }

    MinimizedTrace {
        payload: cur,
        shrink_steps: steps,
        reproduced: true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_reject_malformed_elysiatrace_records() {
        let hdr = encode_elysiatrace_header(0x05, 4);
        let mut buf = [0u8; 20];
        buf[..16].copy_from_slice(&hdr);
        buf[16..].copy_from_slice(b"BOOM");

        let (parsed, payload) = parse_elysiatrace(&buf).unwrap();
        assert_eq!(parsed.version, ELYSIATRACE_VERSION);
        assert_eq!(parsed.flags, 0x05);
        assert_eq!(parsed.payload_len, 4);
        assert_eq!(payload, b"BOOM");
        assert_ne!(fnv1a_digest_nonzero(payload), 0);

        assert_eq!(parse_elysiatrace(&buf[..8]), Err(TraceError::TooShort));
        let mut bad_magic = buf;
        bad_magic[0] = b'X';
        assert_eq!(parse_elysiatrace(&bad_magic), Err(TraceError::BadMagic));
        let mut bad_ver = buf;
        bad_ver[10] = 99;
        assert_eq!(
            parse_elysiatrace(&bad_ver),
            Err(TraceError::UnsupportedVersion)
        );
        assert_eq!(
            parse_elysiatrace(&buf[..18]),
            Err(TraceError::LengthMismatch)
        );
    }

    #[test]
    fn minimize_shrinks_monotonically_and_preserves_predicate() {
        let input = b"prefix-noise-CRASH-suffix-noise";
        let res = minimize_crash_payload(input, |s| s.windows(5).any(|w| w == b"CRASH"));
        assert!(res.reproduced);
        assert_eq!(res.payload, b"CRASH");
        assert!(res.payload.len() <= input.len());
        assert!(res.shrink_steps >= 1);

        let non_repro = minimize_crash_payload(input, |s| s.windows(4).any(|w| w == b"NOPE"));
        assert!(!non_repro.reproduced);
        assert_eq!(non_repro.payload, input);
        assert_eq!(non_repro.shrink_steps, 0);
    }
}
