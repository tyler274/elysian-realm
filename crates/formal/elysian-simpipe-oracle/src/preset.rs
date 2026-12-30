//! Abstract preset identifiers, workload architectures, and deterministic
//! manifest rendering for the black-box `simpipe` oracle contract.
//!
//! No source code, headers, binaries, or microarchitectural parameter tables
//! are copied or derived from `leondavi/simpipe` (`GPL-3.0-or-later`). Preset
//! strings are opaque labels forwarded to an optional user-supplied external
//! binary strictly over a confined subprocess boundary.

use crate::confinement::{
    DEFAULT_OUTPUT_BYTES, DEFAULT_TIMEOUT_SECS, MAX_OUTPUT_BYTES, MAX_TIMEOUT_SECS,
    MIN_OUTPUT_BYTES, MIN_TIMEOUT_SECS, is_safe_workload_id,
};
use crate::error::OracleError;

/// Number of abstract preset labels supported by the oracle contract.
pub const PRESET_COUNT: usize = 4;
/// Supported metrics JSON schema version.
pub const SCHEMA_VERSION: u32 = 1;
/// Maximum rendered manifest size in bytes.
pub const MAX_MANIFEST_BYTES: usize = 4096;
/// Maximum number of argv entries emitted for an external oracle invocation.
pub const MAX_ARGS: usize = 16;
/// Maximum byte length of a single argv entry.
pub const MAX_ARG_LEN: usize = 128;
/// Maximum byte length of a workload identifier.
pub const MAX_WORKLOAD_NAME_LEN: usize = 64;

/// Abstract target preset label forwarded to an external `simpipe` binary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SimpipePreset {
    /// Single-core in-order teaching pipeline label (`teaching-5stage`).
    Teaching5Stage = 0,
    /// Dual-core edge profile label (`edge-dual`).
    EdgeDual = 1,
    /// Octa-core mobile profile label (`mobile-octa`).
    MobileOcta = 2,
    /// Sixteen-core mesh server profile label (`server-16c-mesh`).
    Server16cMesh = 3,
}

impl SimpipePreset {
    /// All four canonical preset labels in stable order.
    pub const ALL: [Self; PRESET_COUNT] = [
        Self::Teaching5Stage,
        Self::EdgeDual,
        Self::MobileOcta,
        Self::Server16cMesh,
    ];

    /// Parses a preset identifier string, failing closed on unknown values.
    pub fn parse(raw: &str) -> Result<Self, OracleError> {
        match raw {
            "teaching-5stage" => Ok(Self::Teaching5Stage),
            "edge-dual" => Ok(Self::EdgeDual),
            "mobile-octa" => Ok(Self::MobileOcta),
            "server-16c-mesh" => Ok(Self::Server16cMesh),
            _ => Err(OracleError::InvalidPreset),
        }
    }

    /// Returns the canonical ASCII preset label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Teaching5Stage => "teaching-5stage",
            Self::EdgeDual => "edge-dual",
            Self::MobileOcta => "mobile-octa",
            Self::Server16cMesh => "server-16c-mesh",
        }
    }

    /// Returns the stable numeric tag (`0..PRESET_COUNT`).
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Decodes a numeric tag (`0..PRESET_COUNT`), failing closed otherwise.
    pub const fn from_u8(tag: u8) -> Result<Self, OracleError> {
        match tag {
            0 => Ok(Self::Teaching5Stage),
            1 => Ok(Self::EdgeDual),
            2 => Ok(Self::MobileOcta),
            3 => Ok(Self::Server16cMesh),
            _ => Err(OracleError::InvalidPreset),
        }
    }
}

/// Supported static workload architectures for the oracle contract.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum WorkloadArch {
    /// 64-bit RISC-V `GC` (`IMAFDC`).
    Riscv64gc = 0,
    /// 64-bit RISC-V `GCV` (`IMAFDC + RVV 1.0`).
    Riscv64gcv = 1,
    /// 64-bit `x86-64`.
    X86_64 = 2,
}

impl WorkloadArch {
    /// All three canonical workload architectures in stable order.
    pub const ALL: [Self; 3] = [Self::Riscv64gc, Self::Riscv64gcv, Self::X86_64];

    /// Parses an architecture identifier string, failing closed on unknown values.
    pub fn parse(raw: &str) -> Result<Self, OracleError> {
        match raw {
            "riscv64gc" => Ok(Self::Riscv64gc),
            "riscv64gcv" => Ok(Self::Riscv64gcv),
            "x86-64" => Ok(Self::X86_64),
            _ => Err(OracleError::InvalidWorkloadArch),
        }
    }

    /// Returns the canonical ASCII architecture label.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Riscv64gc => "riscv64gc",
            Self::Riscv64gcv => "riscv64gcv",
            Self::X86_64 => "x86-64",
        }
    }

    /// Returns the stable numeric tag (`0..=2`).
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Decodes a numeric tag (`0..=2`), failing closed otherwise.
    pub const fn from_u8(tag: u8) -> Result<Self, OracleError> {
        match tag {
            0 => Ok(Self::Riscv64gc),
            1 => Ok(Self::Riscv64gcv),
            2 => Ok(Self::X86_64),
            _ => Err(OracleError::InvalidWorkloadArch),
        }
    }
}

/// Deterministic run manifest describing a single black-box oracle invocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OracleManifest<'a> {
    /// Abstract preset label forwarded to the external binary.
    pub preset: SimpipePreset,
    /// Target workload architecture.
    pub arch: WorkloadArch,
    /// Safe ASCII identifier for the static workload.
    pub workload_id: &'a str,
    /// Hard upper bound on simulated cycles requested for the run.
    pub max_cycles: u64,
    /// Wall-clock timeout in seconds.
    pub timeout_secs: u64,
    /// Hard cap on stdout/stderr capture in bytes.
    pub max_output_bytes: usize,
    /// Whether the workload input must be mounted read-only.
    pub read_only_workload: bool,
    /// Emit structured JSON metrics on stdout.
    pub emit_json: bool,
}

impl<'a> OracleManifest<'a> {
    /// Constructs a manifest using default bounded timeout and output limits.
    pub const fn new(
        preset: SimpipePreset,
        arch: WorkloadArch,
        workload_id: &'a str,
        max_cycles: u64,
    ) -> Self {
        Self {
            preset,
            arch,
            workload_id,
            max_cycles,
            timeout_secs: DEFAULT_TIMEOUT_SECS,
            max_output_bytes: DEFAULT_OUTPUT_BYTES,
            read_only_workload: true,
            emit_json: true,
        }
    }

    /// Validates all manifest fields before rendering or spawning.
    pub fn validate(&self) -> Result<(), OracleError> {
        if !is_safe_workload_id(self.workload_id) {
            return Err(OracleError::InvalidWorkloadId);
        }
        if self.max_cycles == 0 {
            return Err(OracleError::InvalidCycleBudget);
        }
        if self.timeout_secs < MIN_TIMEOUT_SECS || self.timeout_secs > MAX_TIMEOUT_SECS {
            return Err(OracleError::TimeoutOutOfRange);
        }
        if self.max_output_bytes < MIN_OUTPUT_BYTES || self.max_output_bytes > MAX_OUTPUT_BYTES {
            return Err(OracleError::OutputLimitOutOfRange);
        }
        if !self.read_only_workload {
            return Err(OracleError::WorkloadNotReadOnly);
        }
        Ok(())
    }

    /// Renders this manifest as canonical deterministic JSON into `out`,
    /// returning the number of bytes written.
    pub fn render_manifest_json(&self, out: &mut [u8]) -> Result<usize, OracleError> {
        self.validate()?;
        if out.len() > MAX_MANIFEST_BYTES {
            let capped = &mut out[..MAX_MANIFEST_BYTES];
            return render_manifest_inner(self, capped);
        }
        render_manifest_inner(self, out)
    }

    /// Formats the strict argv token list for a confined black-box invocation
    /// into a fixed caller buffer, returning `(token_count)`.
    ///
    /// Every emitted token is validated against `is_safe_arg` prior to return.
    pub fn render_argv<'b>(
        &self,
        workload_path: &'a str,
        out_tokens: &mut [&'b str; MAX_ARGS],
        scratch: &'b mut [u8; 256],
    ) -> Result<usize, OracleError>
    where
        'a: 'b,
    {
        self.validate()?;
        if !crate::confinement::is_safe_arg(workload_path) {
            return Err(OracleError::UnsafeArgChar);
        }
        let max_cycles_len = format_u64(self.max_cycles, &mut scratch[..32])?;
        let (cycles_buf, rest) = scratch.split_at(max_cycles_len);
        let cycles_str = core::str::from_utf8(cycles_buf).map_err(|_| OracleError::InvalidArg)?;
        let _ = rest;

        let mut n = 0usize;
        let tokens: [&'b str; 9] = [
            "--preset",
            self.preset.as_str(),
            "--arch",
            self.arch.as_str(),
            "--workload",
            workload_path,
            "--max-cycles",
            cycles_str,
            if self.emit_json { "--json" } else { "--quiet" },
        ];
        for tok in tokens {
            if !crate::confinement::is_safe_arg(tok) {
                return Err(OracleError::UnsafeArgChar);
            }
            out_tokens[n] = tok;
            n += 1;
        }
        Ok(n)
    }
}

fn render_manifest_inner(
    manifest: &OracleManifest<'_>,
    out: &mut [u8],
) -> Result<usize, OracleError> {
    let mut pos = 0usize;
    let mut w = |bytes: &[u8]| -> Result<(), OracleError> {
        if bytes.len() > out.len().saturating_sub(pos) {
            return Err(OracleError::BufferTooSmall);
        }
        out[pos..pos + bytes.len()].copy_from_slice(bytes);
        pos += bytes.len();
        Ok(())
    };

    w(b"{\"schema_version\":")?;
    w_u64(&mut w, u64::from(SCHEMA_VERSION))?;
    w(b",\"preset\":\"")?;
    w(manifest.preset.as_str().as_bytes())?;
    w(b"\",\"arch\":\"")?;
    w(manifest.arch.as_str().as_bytes())?;
    w(b"\",\"workload_id\":\"")?;
    w(manifest.workload_id.as_bytes())?;
    w(b"\",\"max_cycles\":")?;
    w_u64(&mut w, manifest.max_cycles)?;
    w(b",\"timeout_secs\":")?;
    w_u64(&mut w, manifest.timeout_secs)?;
    w(b",\"max_output_bytes\":")?;
    w_u64(&mut w, manifest.max_output_bytes as u64)?;
    w(b",\"read_only_workload\":")?;
    w(if manifest.read_only_workload {
        b"true"
    } else {
        b"false"
    })?;
    w(b",\"emit_json\":")?;
    w(if manifest.emit_json {
        b"true"
    } else {
        b"false"
    })?;
    w(b"}")?;
    Ok(pos)
}

fn w_u64(
    write: &mut impl FnMut(&[u8]) -> Result<(), OracleError>,
    value: u64,
) -> Result<(), OracleError> {
    let mut buf = [0u8; 20];
    let len = format_u64(value, &mut buf)?;
    write(&buf[..len])
}

pub(crate) fn format_u64(mut value: u64, out: &mut [u8]) -> Result<usize, OracleError> {
    if out.is_empty() {
        return Err(OracleError::BufferTooSmall);
    }
    if value == 0 {
        out[0] = b'0';
        return Ok(1);
    }
    let mut rev = [0u8; 20];
    let mut len = 0usize;
    while value > 0 {
        rev[len] = b'0' + (value % 10) as u8;
        value /= 10;
        len += 1;
    }
    if len > out.len() {
        return Err(OracleError::BufferTooSmall);
    }
    for i in 0..len {
        out[i] = rev[len - 1 - i];
    }
    Ok(len)
}
