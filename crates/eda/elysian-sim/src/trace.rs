//! Bounded VCD (IEEE 1364) and clean-room binary trace (`ELYFST01`) writer.

use crate::error::{Result, SimError};
use crate::logic::Logic4;
use crate::netlist::SignalId;

/// Supported waveform trace output formats.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TraceFormat {
    /// IEEE 1364 Value Change Dump (text).
    Vcd,
    /// Clean-room framed binary trace (`ELYFST01` magic + varint deltas + FNV-1a checksum).
    Fst,
}

/// Hard resource caps enforced before allocating or emitting trace output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TraceLimits {
    /// Maximum number of registered signals.
    pub max_signals: usize,
    /// Maximum number of recorded value-change samples.
    pub max_samples: usize,
    /// Maximum output buffer size in bytes.
    pub max_bytes: usize,
}

impl Default for TraceLimits {
    fn default() -> Self {
        Self {
            max_signals: 1_024,
            max_samples: 100_000,
            max_bytes: 4 * 1024 * 1024,
        }
    }
}

/// Magic header bytes for clean-room `ELYFST01` binary traces.
pub const FST_MAGIC: [u8; 8] = *b"ELYFST01";
/// Wire format version for clean-room `ELYFST01` binary traces.
pub const FST_VERSION: u16 = 1;
/// Maximum allowed identifier length inside traces.
pub const MAX_TRACE_ID_LEN: usize = 64;

/// Validates that a trace signal identifier is safe against VCD command or
/// newline injection (`[A-Za-z0-9_./\[\]:]`, non-empty, `<= MAX_TRACE_ID_LEN`).
pub fn is_safe_trace_id(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_TRACE_ID_LEN {
        return false;
    }
    name.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b'[' | b']' | b':'))
}

/// Pure-safe capacity check matching the formal model in `formal/verus/w85a_sim_timing.rs`.
#[inline]
pub const fn within_trace_byte_cap(current: usize, added: usize, max_bytes: usize) -> bool {
    match current.checked_add(added) {
        Some(total) => total <= max_bytes,
        None => false,
    }
}

#[derive(Clone, Debug)]
struct SignalHeader {
    id: SignalId,
    name: String,
    initial: Logic4,
}

#[derive(Clone, Copy, Debug)]
struct Sample {
    time_ps: u64,
    signal_idx: u32,
    value: Logic4,
}

/// Bounded waveform trace recorder producing deterministic VCD or `ELYFST01` bytes.
pub struct TraceWriter {
    limits: TraceLimits,
    signals: Vec<SignalHeader>,
    samples: Vec<Sample>,
}

impl TraceWriter {
    /// Creates a new bounded trace writer.
    pub fn new(limits: TraceLimits) -> Self {
        Self {
            limits,
            signals: Vec::new(),
            samples: Vec::new(),
        }
    }

    /// Registers a signal in the trace header, sanitizing its identifier and enforcing `max_signals`.
    pub fn register_signal(
        &mut self,
        id: SignalId,
        name: impl Into<String>,
        initial: Logic4,
    ) -> Result<()> {
        if self.signals.len() >= self.limits.max_signals {
            return Err(SimError::TraceLimitExceeded {
                resource: "signals",
                limit: self.limits.max_signals,
            });
        }
        let name = name.into();
        if !is_safe_trace_id(&name) {
            return Err(SimError::InvalidIdentifier);
        }
        self.signals.push(SignalHeader { id, name, initial });
        Ok(())
    }

    /// Records a scalar value change, enforcing `max_samples`.
    pub fn record(&mut self, time_ps: u64, signal: SignalId, value: Logic4) -> Result<()> {
        if self.samples.len() >= self.limits.max_samples {
            return Err(SimError::TraceLimitExceeded {
                resource: "samples",
                limit: self.limits.max_samples,
            });
        }
        let idx = self
            .signals
            .iter()
            .position(|s| s.id == signal)
            .ok_or(SimError::UnknownSignal(signal.0))?;
        self.samples.push(Sample {
            time_ps,
            signal_idx: idx as u32,
            value,
        });
        Ok(())
    }

    /// Number of recorded value-change samples.
    pub fn sample_count(&self) -> usize {
        self.samples.len()
    }

    /// Encodes the recorded trace in `format`, failing closed if output would exceed `max_bytes`.
    pub fn encode(&self, format: TraceFormat) -> Result<Vec<u8>> {
        match format {
            TraceFormat::Vcd => self.encode_vcd(),
            TraceFormat::Fst => self.encode_fst(),
        }
    }

    fn push_bounded(&self, buf: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
        if !within_trace_byte_cap(buf.len(), bytes.len(), self.limits.max_bytes) {
            return Err(SimError::TraceLimitExceeded {
                resource: "bytes",
                limit: self.limits.max_bytes,
            });
        }
        buf.extend_from_slice(bytes);
        Ok(())
    }

    fn encode_vcd(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.push_bounded(&mut out, b"$timescale 1ps $end\n$scope module top $end\n")?;
        for (idx, sig) in self.signals.iter().enumerate() {
            let line = format!("$var wire 1 s{idx} {} $end\n", sig.name);
            self.push_bounded(&mut out, line.as_bytes())?;
        }
        self.push_bounded(
            &mut out,
            b"$upscope $end\n$enddefinitions $end\n$dumpvars\n",
        )?;
        for (idx, sig) in self.signals.iter().enumerate() {
            let line = format!("{}s{idx}\n", sig.initial.to_ascii());
            self.push_bounded(&mut out, line.as_bytes())?;
        }
        self.push_bounded(&mut out, b"$end\n")?;

        let mut last_time: Option<u64> = None;
        for sample in &self.samples {
            if last_time != Some(sample.time_ps) {
                let ts = format!("#{}\n", sample.time_ps);
                self.push_bounded(&mut out, ts.as_bytes())?;
                last_time = Some(sample.time_ps);
            }
            let ch = format!("{}s{}\n", sample.value.to_ascii(), sample.signal_idx);
            self.push_bounded(&mut out, ch.as_bytes())?;
        }
        Ok(out)
    }

    fn encode_fst(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.push_bounded(&mut out, &FST_MAGIC)?;
        self.push_bounded(&mut out, &FST_VERSION.to_le_bytes())?;
        self.push_bounded(&mut out, &(self.signals.len() as u32).to_le_bytes())?;
        self.push_bounded(&mut out, &(self.samples.len() as u32).to_le_bytes())?;
        for sig in &self.signals {
            let nb = sig.name.as_bytes();
            self.push_bounded(&mut out, &[nb.len() as u8])?;
            self.push_bounded(&mut out, nb)?;
            self.push_bounded(&mut out, &[sig.initial.to_tag()])?;
        }
        let mut prev_time = 0u64;
        for sample in &self.samples {
            let dt = sample.time_ps.saturating_sub(prev_time);
            prev_time = sample.time_ps;
            let mut tmp = [0u8; 10];
            let n = encode_uleb128(dt, &mut tmp);
            self.push_bounded(&mut out, &tmp[..n])?;
            let n = encode_uleb128(sample.signal_idx as u64, &mut tmp);
            self.push_bounded(&mut out, &tmp[..n])?;
            self.push_bounded(&mut out, &[sample.value.to_tag()])?;
        }
        let cksum = fnv1a_64(&out);
        self.push_bounded(&mut out, &cksum.to_le_bytes())?;
        Ok(out)
    }
}

/// Summary extracted by validating a framed `ELYFST01` binary trace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FstSummary {
    /// Wire format version.
    pub version: u16,
    /// Number of declared signals.
    pub signal_count: usize,
    /// Number of value-change records.
    pub sample_count: usize,
    /// Final timestamp reached in picoseconds.
    pub last_time_ps: u64,
}

/// Strictly validates a clean-room `ELYFST01` binary trace against hard caps and FNV-1a checksum.
pub fn decode_fst_summary(bytes: &[u8], limits: TraceLimits) -> Result<FstSummary> {
    if bytes.len() > limits.max_bytes {
        return Err(SimError::TraceLimitExceeded {
            resource: "bytes",
            limit: limits.max_bytes,
        });
    }
    // 8 magic + 2 version + 4 sig_count + 4 sample_count + 8 checksum
    if bytes.len() < 26 {
        return Err(SimError::CorruptTrace("truncated header"));
    }
    if bytes[..8] != FST_MAGIC {
        return Err(SimError::CorruptTrace("bad magic"));
    }
    let payload_end = bytes.len() - 8;
    let stored_cksum = u64::from_le_bytes(
        bytes[payload_end..]
            .try_into()
            .map_err(|_| SimError::CorruptTrace("missing checksum"))?,
    );
    if fnv1a_64(&bytes[..payload_end]) != stored_cksum {
        return Err(SimError::CorruptTrace("checksum mismatch"));
    }
    let version = u16::from_le_bytes([bytes[8], bytes[9]]);
    if version != FST_VERSION {
        return Err(SimError::CorruptTrace("unsupported version"));
    }
    let signal_count = u32::from_le_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]) as usize;
    let sample_count = u32::from_le_bytes([bytes[14], bytes[15], bytes[16], bytes[17]]) as usize;
    if signal_count > limits.max_signals {
        return Err(SimError::TraceLimitExceeded {
            resource: "signals",
            limit: limits.max_signals,
        });
    }
    if sample_count > limits.max_samples {
        return Err(SimError::TraceLimitExceeded {
            resource: "samples",
            limit: limits.max_samples,
        });
    }

    let mut pos = 18usize;
    for _ in 0..signal_count {
        let len = *bytes
            .get(pos)
            .ok_or(SimError::CorruptTrace("truncated signal name length"))?
            as usize;
        pos += 1;
        let end = pos
            .checked_add(len)
            .ok_or(SimError::CorruptTrace("signal name overflow"))?;
        let name_bytes = bytes
            .get(pos..end)
            .ok_or(SimError::CorruptTrace("truncated signal name"))?;
        let name = core::str::from_utf8(name_bytes)
            .map_err(|_| SimError::CorruptTrace("non-utf8 signal name"))?;
        if !is_safe_trace_id(name) {
            return Err(SimError::InvalidIdentifier);
        }
        pos = end;
        let init_tag = *bytes
            .get(pos)
            .ok_or(SimError::CorruptTrace("truncated initial value"))?;
        Logic4::from_tag(init_tag).ok_or(SimError::CorruptTrace("invalid initial Logic4 tag"))?;
        pos += 1;
    }

    let mut time_ps = 0u64;
    for _ in 0..sample_count {
        let (dt, consumed) = decode_uleb128(&bytes[pos..payload_end])?;
        pos += consumed;
        time_ps = time_ps
            .checked_add(dt)
            .ok_or(SimError::CorruptTrace("timestamp overflow"))?;
        let (sig_idx, consumed) = decode_uleb128(&bytes[pos..payload_end])?;
        pos += consumed;
        if sig_idx as usize >= signal_count {
            return Err(SimError::CorruptTrace("sample signal index out of range"));
        }
        let tag = *bytes
            .get(pos)
            .ok_or(SimError::CorruptTrace("truncated sample value"))?;
        if pos >= payload_end {
            return Err(SimError::CorruptTrace("sample ran into checksum"));
        }
        Logic4::from_tag(tag).ok_or(SimError::CorruptTrace("invalid sample Logic4 tag"))?;
        pos += 1;
    }
    if pos != payload_end {
        return Err(SimError::CorruptTrace("trailing bytes before checksum"));
    }
    Ok(FstSummary {
        version,
        signal_count,
        sample_count,
        last_time_ps: time_ps,
    })
}

fn encode_uleb128(mut v: u64, out: &mut [u8; 10]) -> usize {
    let mut i = 0;
    loop {
        let mut byte = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        out[i] = byte;
        i += 1;
        if v == 0 {
            return i;
        }
    }
}

fn decode_uleb128(src: &[u8]) -> Result<(u64, usize)> {
    let mut result = 0u64;
    let mut shift = 0u32;
    for (i, &b) in src.iter().enumerate() {
        if i >= 10 || (i == 9 && (b & 0xfe) != 0) {
            return Err(SimError::CorruptTrace("varint overflow"));
        }
        result |= ((b & 0x7f) as u64) << shift;
        if (b & 0x80) == 0 {
            return Ok((result, i + 1));
        }
        shift += 7;
    }
    Err(SimError::CorruptTrace("unterminated varint"))
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3u64);
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vcd_and_fst_roundtrip_and_caps() {
        let mut tw = TraceWriter::new(TraceLimits {
            max_signals: 4,
            max_samples: 8,
            max_bytes: 512,
        });
        assert!(
            tw.register_signal(SignalId(0), "bad$name\n", Logic4::Zero)
                .is_err()
        );
        tw.register_signal(SignalId(0), "clk", Logic4::Zero)
            .unwrap();
        tw.register_signal(SignalId(1), "q", Logic4::X).unwrap();
        tw.record(10, SignalId(0), Logic4::One).unwrap();
        tw.record(20, SignalId(1), Logic4::One).unwrap();

        let vcd = tw.encode(TraceFormat::Vcd).expect("vcd encode");
        let vcd_str = core::str::from_utf8(&vcd).unwrap();
        assert!(vcd_str.contains("$var wire 1 s0 clk $end"));
        assert!(vcd_str.contains("#10\n1s0\n"));
        assert!(vcd_str.contains("#20\n1s1\n"));

        let fst = tw.encode(TraceFormat::Fst).expect("fst encode");
        let sum = decode_fst_summary(&fst, TraceLimits::default()).expect("fst decode");
        assert_eq!(sum.version, FST_VERSION);
        assert_eq!(sum.signal_count, 2);
        assert_eq!(sum.sample_count, 2);
        assert_eq!(sum.last_time_ps, 20);

        let mut bad = fst.clone();
        bad[0] ^= 0xff;
        assert_eq!(
            decode_fst_summary(&bad, TraceLimits::default()),
            Err(SimError::CorruptTrace("bad magic"))
        );
        let mut bad_ck = fst.clone();
        bad_ck[18] ^= 1;
        assert_eq!(
            decode_fst_summary(&bad_ck, TraceLimits::default()),
            Err(SimError::CorruptTrace("checksum mismatch"))
        );
        assert!(tw.encode(TraceFormat::Vcd).is_ok());
        let tiny = TraceWriter::new(TraceLimits {
            max_signals: 2,
            max_samples: 2,
            max_bytes: 8,
        });
        assert!(matches!(
            tiny.encode(TraceFormat::Vcd),
            Err(SimError::TraceLimitExceeded {
                resource: "bytes",
                ..
            })
        ));
    }
}
