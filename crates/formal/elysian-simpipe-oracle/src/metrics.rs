//! Zero-dependency strict JSON metrics parser and non-regressing baseline
//! comparator for the clean-room `simpipe` oracle contract.

use crate::error::OracleError;
use crate::preset::{PRESET_COUNT, SCHEMA_VERSION, SimpipePreset, WorkloadArch};

/// Maximum accepted byte length of a single metrics JSON payload (16 KiB).
pub const MAX_METRICS_JSON_BYTES: usize = 16_384;
/// Maximum accepted byte length of a baseline budget JSON file (32 KiB).
pub const MAX_BASELINE_JSON_BYTES: usize = 32_768;
/// Maximum number of entries in a baseline budget file (`4 presets * 3 arches = 12`, capped at `16`).
pub const MAX_BASELINE_ENTRIES: usize = PRESET_COUNT * 4;
/// Maximum permitted rounding difference between reported `ipc_milli` and
/// integer-truncated `floor(instructions * 1000 / cycles)`.
pub const MAX_IPC_MILLI_DRIFT: u64 = 1;

/// Parsed metrics emitted by a confined external `simpipe` oracle run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SimpipeMetrics {
    /// Metrics JSON schema version (must equal `SCHEMA_VERSION`).
    pub schema_version: u32,
    /// Preset label used for the run.
    pub preset: SimpipePreset,
    /// Workload architecture used for the run.
    pub arch: WorkloadArch,
    /// Total simulated cycles (`> 0`).
    pub cycles: u64,
    /// Total retired instructions (`> 0`).
    pub instructions: u64,
    /// Instructions per cycle scaled by `1000` (`floor(instructions * 1000 / cycles)`).
    pub ipc_milli: u64,
    /// L1 data cache miss count.
    pub l1d_misses: u64,
    /// L1 instruction cache miss count.
    pub l1i_misses: u64,
    /// Branch misprediction count.
    pub branch_mispredicts: u64,
    /// Multi-core coherence invalidation count.
    pub coherence_invalidations: u64,
    /// Observed `RISCV_HWPROBE_KEY_IMA_EXT_0` bitmask (`0` on non-RISC-V).
    pub hwprobe_ima_ext_0: u64,
    /// Observed RVV 1.0 `VLEN` in bits (`0` on non-RVV).
    pub rvv_vlen_bits: u32,
    /// Observed RVV 1.0 `ELEN` in bits (`0` on non-RVV).
    pub rvv_elen_bits: u32,
    /// Observed RVV 1.0 element width `SEW` in bits (`0` on non-RVV).
    pub rvv_sew_bits: u32,
    /// Observed RVV 1.0 raw 3-bit `LMUL` encoding (`0` on non-RVV).
    pub rvv_lmul_code: u8,
    /// Observed RVV 1.0 `AVL` input to `vsetvl` (`0` on non-RVV).
    pub rvv_avl: u64,
    /// Observed RVV 1.0 `VL` output from `vsetvl` (`0` on non-RVV).
    pub rvv_vl: u64,
}

/// Non-regressing ceiling/floor budget for a `(preset, arch)` pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BaselineBudget {
    /// Preset label.
    pub preset: SimpipePreset,
    /// Workload architecture.
    pub arch: WorkloadArch,
    /// Maximum allowed simulated cycles.
    pub max_cycles: u64,
    /// Minimum required IPC scaled by `1000`.
    pub min_ipc_milli: u64,
    /// Maximum allowed L1D misses.
    pub max_l1d_misses: u64,
    /// Maximum allowed L1I misses.
    pub max_l1i_misses: u64,
    /// Maximum allowed branch mispredicts.
    pub max_branch_mispredicts: u64,
    /// Maximum allowed coherence invalidations.
    pub max_coherence_invalidations: u64,
}

/// Parsed baseline budget file holding up to `MAX_BASELINE_ENTRIES` records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaselineFile {
    /// Schema version (must equal `SCHEMA_VERSION`).
    pub schema_version: u32,
    /// Fixed array of parsed entries; only `0..len` are valid.
    pub entries: [Option<BaselineBudget>; MAX_BASELINE_ENTRIES],
    /// Number of populated entries.
    pub len: usize,
}

impl BaselineFile {
    /// Looks up the budget for a `(preset, arch)` pair.
    pub fn find(&self, preset: SimpipePreset, arch: WorkloadArch) -> Option<BaselineBudget> {
        let mut i = 0usize;
        while i < self.len {
            if let Some(entry) = self.entries[i]
                && entry.preset == preset
                && entry.arch == arch
            {
                return Some(entry);
            }
            i += 1;
        }
        None
    }
}

/// Summary produced when comparing `SimpipeMetrics` against a `BaselineBudget`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegressionReport {
    /// `true` iff every metric stayed within its non-regressing budget.
    pub passed: bool,
    /// Cycles exceeded `max_cycles`.
    pub cycles_regressed: bool,
    /// `ipc_milli` fell below `min_ipc_milli`.
    pub ipc_regressed: bool,
    /// L1D misses exceeded `max_l1d_misses`.
    pub l1d_regressed: bool,
    /// L1I misses exceeded `max_l1i_misses`.
    pub l1i_regressed: bool,
    /// Branch mispredicts exceeded `max_branch_mispredicts`.
    pub branch_regressed: bool,
    /// Coherence invalidations exceeded `max_coherence_invalidations`.
    pub coherence_regressed: bool,
}

/// Computes `floor(instructions * 1000 / cycles)` without `u64` overflow.
pub const fn compute_ipc_milli(instructions: u64, cycles: u64) -> Result<u64, OracleError> {
    if cycles == 0 {
        return Err(OracleError::InvalidMetricValue);
    }
    let scaled = (instructions as u128) * 1000u128;
    let ipc = scaled / (cycles as u128);
    if ipc > (u64::MAX as u128) {
        return Err(OracleError::IntegerOverflow);
    }
    Ok(ipc as u64)
}

/// Validates semantic consistency of a `SimpipeMetrics` struct.
pub const fn validate_metrics(metrics: &SimpipeMetrics) -> Result<(), OracleError> {
    if metrics.schema_version != SCHEMA_VERSION {
        return Err(OracleError::InvalidMetricValue);
    }
    if metrics.cycles == 0 || metrics.instructions == 0 {
        return Err(OracleError::InvalidMetricValue);
    }
    let expected = match compute_ipc_milli(metrics.instructions, metrics.cycles) {
        Ok(v) => v,
        Err(e) => return Err(e),
    };
    let diff = metrics.ipc_milli.abs_diff(expected);
    if diff > MAX_IPC_MILLI_DRIFT {
        return Err(OracleError::InvalidMetricValue);
    }
    Ok(())
}

/// Compares validated metrics against a non-regressing `BaselineBudget`.
///
/// Returns `Ok(report)` when all checks pass, or `Err(OracleError::RegressionDetected)`
/// if any metric violates its budget.
pub fn compare_against_baseline(
    metrics: &SimpipeMetrics,
    budget: &BaselineBudget,
) -> Result<RegressionReport, OracleError> {
    validate_metrics(metrics)?;
    if metrics.preset != budget.preset || metrics.arch != budget.arch {
        return Err(OracleError::InvalidMetricValue);
    }
    let report = RegressionReport {
        passed: false,
        cycles_regressed: metrics.cycles > budget.max_cycles,
        ipc_regressed: metrics.ipc_milli < budget.min_ipc_milli,
        l1d_regressed: metrics.l1d_misses > budget.max_l1d_misses,
        l1i_regressed: metrics.l1i_misses > budget.max_l1i_misses,
        branch_regressed: metrics.branch_mispredicts > budget.max_branch_mispredicts,
        coherence_regressed: metrics.coherence_invalidations > budget.max_coherence_invalidations,
    };
    let regressed = report.cycles_regressed
        || report.ipc_regressed
        || report.l1d_regressed
        || report.l1i_regressed
        || report.branch_regressed
        || report.coherence_regressed;
    if regressed {
        return Err(OracleError::RegressionDetected);
    }
    Ok(RegressionReport {
        passed: true,
        ..report
    })
}

/// Minimal fail-closed flat-JSON cursor (zero heap, no escapes, no nesting).
struct JsonCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonCursor<'a> {
    fn new(bytes: &'a [u8], max_len: usize) -> Result<Self, OracleError> {
        if bytes.is_empty() || bytes.len() > max_len {
            return Err(OracleError::InvalidJson);
        }
        for &b in bytes {
            if b == 0 || (b < 0x20 && !matches!(b, b'\n' | b'\r' | b'\t')) {
                return Err(OracleError::InvalidJson);
            }
        }
        Ok(Self { bytes, pos: 0 })
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\n' | b'\r' | b'\t' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), OracleError> {
        self.skip_ws();
        if self.bytes.get(self.pos).copied() != Some(expected) {
            return Err(OracleError::InvalidJson);
        }
        self.pos += 1;
        Ok(())
    }

    fn expect_eof(&mut self) -> Result<(), OracleError> {
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err(OracleError::InvalidJson);
        }
        Ok(())
    }

    fn read_str(&mut self) -> Result<&'a str, OracleError> {
        self.expect_byte(b'"')?;
        let start = self.pos;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                let s = core::str::from_utf8(&self.bytes[start..self.pos])
                    .map_err(|_| OracleError::InvalidJson)?;
                self.pos += 1;
                return Ok(s);
            }
            // Reject control characters and escapes to keep key/value matching exact.
            if b < 0x20 || b == b'\\' {
                return Err(OracleError::InvalidJson);
            }
            self.pos += 1;
        }
        Err(OracleError::InvalidJson)
    }

    fn read_u64(&mut self) -> Result<u64, OracleError> {
        self.skip_ws();
        let start = self.pos;
        let mut val: u64 = 0;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if !b.is_ascii_digit() {
                break;
            }
            // Disallow leading zeros such as `01`.
            if self.pos == start && b == b'0' {
                self.pos += 1;
                if self
                    .bytes
                    .get(self.pos)
                    .is_some_and(|next| next.is_ascii_digit())
                {
                    return Err(OracleError::InvalidJson);
                }
                return Ok(0);
            }
            let digit = (b - b'0') as u64;
            val = val
                .checked_mul(10)
                .and_then(|v| v.checked_add(digit))
                .ok_or(OracleError::IntegerOverflow)?;
            self.pos += 1;
        }
        if self.pos == start {
            return Err(OracleError::InvalidJson);
        }
        Ok(val)
    }
}

fn set_bit(seen: &mut u32, bit: u32) -> Result<(), OracleError> {
    let mask = 1u32 << bit;
    if (*seen & mask) != 0 {
        return Err(OracleError::DuplicateKey);
    }
    *seen |= mask;
    Ok(())
}

/// Parses and validates a single flat JSON `SimpipeMetrics` object.
pub fn parse_metrics_json(input: &[u8]) -> Result<SimpipeMetrics, OracleError> {
    let mut cur = JsonCursor::new(input, MAX_METRICS_JSON_BYTES)?;
    cur.expect_byte(b'{')?;

    let mut seen: u32 = 0;
    const ALL_REQUIRED: u32 = (1u32 << 17) - 1;

    let mut schema_version = 0u32;
    let mut preset = SimpipePreset::Teaching5Stage;
    let mut arch = WorkloadArch::Riscv64gc;
    let mut cycles = 0u64;
    let mut instructions = 0u64;
    let mut ipc_milli = 0u64;
    let mut l1d_misses = 0u64;
    let mut l1i_misses = 0u64;
    let mut branch_mispredicts = 0u64;
    let mut coherence_invalidations = 0u64;
    let mut hwprobe_ima_ext_0 = 0u64;
    let mut rvv_vlen_bits = 0u32;
    let mut rvv_elen_bits = 0u32;
    let mut rvv_sew_bits = 0u32;
    let mut rvv_lmul_code = 0u8;
    let mut rvv_avl = 0u64;
    let mut rvv_vl = 0u64;

    if cur.peek() == Some(b'}') {
        return Err(OracleError::MissingField);
    }

    loop {
        let key = cur.read_str()?;
        cur.expect_byte(b':')?;
        match key {
            "schema_version" => {
                set_bit(&mut seen, 0)?;
                schema_version =
                    u32::try_from(cur.read_u64()?).map_err(|_| OracleError::InvalidMetricValue)?;
            }
            "preset" => {
                set_bit(&mut seen, 1)?;
                preset = SimpipePreset::parse(cur.read_str()?)?;
            }
            "arch" => {
                set_bit(&mut seen, 2)?;
                arch = WorkloadArch::parse(cur.read_str()?)?;
            }
            "cycles" => {
                set_bit(&mut seen, 3)?;
                cycles = cur.read_u64()?;
            }
            "instructions" => {
                set_bit(&mut seen, 4)?;
                instructions = cur.read_u64()?;
            }
            "ipc_milli" => {
                set_bit(&mut seen, 5)?;
                ipc_milli = cur.read_u64()?;
            }
            "l1d_misses" => {
                set_bit(&mut seen, 6)?;
                l1d_misses = cur.read_u64()?;
            }
            "l1i_misses" => {
                set_bit(&mut seen, 7)?;
                l1i_misses = cur.read_u64()?;
            }
            "branch_mispredicts" => {
                set_bit(&mut seen, 8)?;
                branch_mispredicts = cur.read_u64()?;
            }
            "coherence_invalidations" => {
                set_bit(&mut seen, 9)?;
                coherence_invalidations = cur.read_u64()?;
            }
            "hwprobe_ima_ext_0" => {
                set_bit(&mut seen, 10)?;
                hwprobe_ima_ext_0 = cur.read_u64()?;
            }
            "rvv_vlen_bits" => {
                set_bit(&mut seen, 11)?;
                rvv_vlen_bits =
                    u32::try_from(cur.read_u64()?).map_err(|_| OracleError::InvalidMetricValue)?;
            }
            "rvv_elen_bits" => {
                set_bit(&mut seen, 12)?;
                rvv_elen_bits =
                    u32::try_from(cur.read_u64()?).map_err(|_| OracleError::InvalidMetricValue)?;
            }
            "rvv_sew_bits" => {
                set_bit(&mut seen, 13)?;
                rvv_sew_bits =
                    u32::try_from(cur.read_u64()?).map_err(|_| OracleError::InvalidMetricValue)?;
            }
            "rvv_lmul_code" => {
                set_bit(&mut seen, 14)?;
                rvv_lmul_code =
                    u8::try_from(cur.read_u64()?).map_err(|_| OracleError::InvalidMetricValue)?;
            }
            "rvv_avl" => {
                set_bit(&mut seen, 15)?;
                rvv_avl = cur.read_u64()?;
            }
            "rvv_vl" => {
                set_bit(&mut seen, 16)?;
                rvv_vl = cur.read_u64()?;
            }
            _ => return Err(OracleError::UnknownField),
        }

        match cur.peek() {
            Some(b',') => {
                cur.expect_byte(b',')?;
            }
            Some(b'}') => {
                cur.expect_byte(b'}')?;
                break;
            }
            _ => return Err(OracleError::InvalidJson),
        }
    }
    cur.expect_eof()?;

    if seen != ALL_REQUIRED {
        return Err(OracleError::MissingField);
    }

    let metrics = SimpipeMetrics {
        schema_version,
        preset,
        arch,
        cycles,
        instructions,
        ipc_milli,
        l1d_misses,
        l1i_misses,
        branch_mispredicts,
        coherence_invalidations,
        hwprobe_ima_ext_0,
        rvv_vlen_bits,
        rvv_elen_bits,
        rvv_sew_bits,
        rvv_lmul_code,
        rvv_avl,
        rvv_vl,
    };
    validate_metrics(&metrics)?;
    Ok(metrics)
}

fn parse_baseline_entry(cur: &mut JsonCursor<'_>) -> Result<BaselineBudget, OracleError> {
    cur.expect_byte(b'{')?;
    let mut seen: u32 = 0;
    const ALL_REQUIRED: u32 = (1u32 << 8) - 1;

    let mut preset = SimpipePreset::Teaching5Stage;
    let mut arch = WorkloadArch::Riscv64gc;
    let mut max_cycles = 0u64;
    let mut min_ipc_milli = 0u64;
    let mut max_l1d_misses = 0u64;
    let mut max_l1i_misses = 0u64;
    let mut max_branch_mispredicts = 0u64;
    let mut max_coherence_invalidations = 0u64;

    loop {
        let key = cur.read_str()?;
        cur.expect_byte(b':')?;
        match key {
            "preset" => {
                set_bit(&mut seen, 0)?;
                preset = SimpipePreset::parse(cur.read_str()?)?;
            }
            "arch" => {
                set_bit(&mut seen, 1)?;
                arch = WorkloadArch::parse(cur.read_str()?)?;
            }
            "max_cycles" => {
                set_bit(&mut seen, 2)?;
                max_cycles = cur.read_u64()?;
            }
            "min_ipc_milli" => {
                set_bit(&mut seen, 3)?;
                min_ipc_milli = cur.read_u64()?;
            }
            "max_l1d_misses" => {
                set_bit(&mut seen, 4)?;
                max_l1d_misses = cur.read_u64()?;
            }
            "max_l1i_misses" => {
                set_bit(&mut seen, 5)?;
                max_l1i_misses = cur.read_u64()?;
            }
            "max_branch_mispredicts" => {
                set_bit(&mut seen, 6)?;
                max_branch_mispredicts = cur.read_u64()?;
            }
            "max_coherence_invalidations" => {
                set_bit(&mut seen, 7)?;
                max_coherence_invalidations = cur.read_u64()?;
            }
            _ => return Err(OracleError::UnknownField),
        }

        match cur.peek() {
            Some(b',') => cur.expect_byte(b',')?,
            Some(b'}') => {
                cur.expect_byte(b'}')?;
                break;
            }
            _ => return Err(OracleError::InvalidJson),
        }
    }

    if seen != ALL_REQUIRED || max_cycles == 0 {
        return Err(OracleError::MissingField);
    }

    Ok(BaselineBudget {
        preset,
        arch,
        max_cycles,
        min_ipc_milli,
        max_l1d_misses,
        max_l1i_misses,
        max_branch_mispredicts,
        max_coherence_invalidations,
    })
}

/// Parses and validates `tests/simpipe-oracle-baseline.json`.
pub fn parse_baseline_json(input: &[u8]) -> Result<BaselineFile, OracleError> {
    let mut cur = JsonCursor::new(input, MAX_BASELINE_JSON_BYTES)?;
    cur.expect_byte(b'{')?;

    let mut seen_root: u32 = 0;
    let mut schema_version = 0u32;
    let mut entries: [Option<BaselineBudget>; MAX_BASELINE_ENTRIES] = [None; MAX_BASELINE_ENTRIES];
    let mut len = 0usize;

    loop {
        let key = cur.read_str()?;
        cur.expect_byte(b':')?;
        match key {
            "schema_version" => {
                set_bit(&mut seen_root, 0)?;
                schema_version =
                    u32::try_from(cur.read_u64()?).map_err(|_| OracleError::InvalidMetricValue)?;
            }
            "budgets" => {
                set_bit(&mut seen_root, 1)?;
                cur.expect_byte(b'[')?;
                if cur.peek() != Some(b']') {
                    loop {
                        if len >= MAX_BASELINE_ENTRIES {
                            return Err(OracleError::InvalidJson);
                        }
                        let entry = parse_baseline_entry(&mut cur)?;
                        // Reject duplicate (preset, arch) pairs.
                        let mut i = 0usize;
                        while i < len {
                            if let Some(prev) = entries[i]
                                && prev.preset == entry.preset
                                && prev.arch == entry.arch
                            {
                                return Err(OracleError::DuplicateKey);
                            }
                            i += 1;
                        }
                        entries[len] = Some(entry);
                        len += 1;
                        match cur.peek() {
                            Some(b',') => cur.expect_byte(b',')?,
                            Some(b']') => {
                                cur.expect_byte(b']')?;
                                break;
                            }
                            _ => return Err(OracleError::InvalidJson),
                        }
                    }
                } else {
                    cur.expect_byte(b']')?;
                }
            }
            _ => return Err(OracleError::UnknownField),
        }

        match cur.peek() {
            Some(b',') => cur.expect_byte(b',')?,
            Some(b'}') => {
                cur.expect_byte(b'}')?;
                break;
            }
            _ => return Err(OracleError::InvalidJson),
        }
    }
    cur.expect_eof()?;

    if seen_root != 0b11 || schema_version != SCHEMA_VERSION || len == 0 {
        return Err(OracleError::InvalidMetricValue);
    }

    Ok(BaselineFile {
        schema_version,
        entries,
        len,
    })
}
