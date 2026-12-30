//! Clean-room `riscv_hwprobe` key/bitmask contract and bounded pair evaluator.

use crate::error::ModelError;

/// Maximum number of `riscv_hwprobe` pairs accepted per call.
pub const MAX_HWPROBE_PAIRS: usize = 64;

/// Flag selecting per-CPU intersection query (`RISCV_HWPROBE_WHICH_CPUS`).
pub const HWPROBE_FLAG_WHICH_CPUS: u64 = 1;

/// Key: `mvendorid` CSR value.
pub const HWPROBE_KEY_MVENDORID: i64 = 0;
/// Key: `marchid` CSR value.
pub const HWPROBE_KEY_MARCHID: i64 = 1;
/// Key: `mimpid` CSR value.
pub const HWPROBE_KEY_MIMPID: i64 = 2;
/// Key: base behavior bitmask.
pub const HWPROBE_KEY_BASE_BEHAVIOR: i64 = 3;
/// Key: IMA and bitmanip/vector/crypto extension bitmask 0.
pub const HWPROBE_KEY_IMA_EXT_0: i64 = 4;
/// Key: CPU performance characteristics bitmask 0.
pub const HWPROBE_KEY_CPUPERF_0: i64 = 5;
/// Key: `Zicboz` cache-block size in bytes.
pub const HWPROBE_KEY_ZICBOZ_BLOCK_SIZE: i64 = 6;

/// Base behavior bit: standard RV64IMA behavior.
pub const HWPROBE_BASE_BEHAVIOR_IMA: u64 = 1 << 0;

/// Extension bit: `F` and `D` floating-point extensions.
pub const HWPROBE_IMA_FD: u64 = 1 << 0;
/// Extension bit: `C` compressed instructions.
pub const HWPROBE_IMA_C: u64 = 1 << 1;
/// Extension bit: `V` vector extension (RVV 1.0).
pub const HWPROBE_IMA_V: u64 = 1 << 2;
/// Extension bit: `Zba` address generation.
pub const HWPROBE_EXT_ZBA: u64 = 1 << 3;
/// Extension bit: `Zbb` basic bit manipulation.
pub const HWPROBE_EXT_ZBB: u64 = 1 << 4;
/// Extension bit: `Zbs` single-bit instructions.
pub const HWPROBE_EXT_ZBS: u64 = 1 << 5;
/// Extension bit: `Zicboz` block zeroing.
pub const HWPROBE_EXT_ZICBOZ: u64 = 1 << 6;
/// Extension bit: `Zbc` carry-less multiplication.
pub const HWPROBE_EXT_ZBC: u64 = 1 << 7;
/// Extension bit: `Zbkb` scalar crypto bit manipulation.
pub const HWPROBE_EXT_ZBKB: u64 = 1 << 8;

/// `riscv_hwprobe` `(key, value)` pair.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HwprobePair {
    /// Requested key (replaced with `-1` when unknown).
    pub key: i64,
    /// Populated value (`0` when unknown).
    pub value: u64,
}

/// Hardware feature profile answered by the `riscv_hwprobe` model.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HwprobeProfile {
    /// Vendor ID.
    pub mvendorid: u64,
    /// Architecture ID.
    pub marchid: u64,
    /// Implementation ID.
    pub mimpid: u64,
    /// Base behavior bitmask.
    pub base_behavior: u64,
    /// IMA and extension bitmask 0.
    pub ima_ext_0: u64,
    /// Performance characteristics bitmask 0.
    pub cpuperf_0: u64,
    /// `Zicboz` cache block size in bytes (`0` if unsupported).
    pub zicboz_block_size: u64,
}

impl HwprobeProfile {
    /// Baseline Elysia RV64GCV profile (`IMA + FD + C + V + Zba + Zbb + Zbs`).
    pub const fn baseline_rv64gcv() -> Self {
        Self {
            mvendorid: 0,
            marchid: 0,
            mimpid: 0,
            base_behavior: HWPROBE_BASE_BEHAVIOR_IMA,
            ima_ext_0: HWPROBE_IMA_FD
                | HWPROBE_IMA_C
                | HWPROBE_IMA_V
                | HWPROBE_EXT_ZBA
                | HWPROBE_EXT_ZBB
                | HWPROBE_EXT_ZBS,
            cpuperf_0: 0,
            zicboz_block_size: 64,
        }
    }
}

/// Evaluates a single `riscv_hwprobe` pair against `profile`.
///
/// Unknown keys fail closed by rewriting `pair.key = -1` and `pair.value = 0`.
pub const fn evaluate_hwprobe_pair(profile: HwprobeProfile, key: i64) -> HwprobePair {
    match key {
        HWPROBE_KEY_MVENDORID => HwprobePair {
            key,
            value: profile.mvendorid,
        },
        HWPROBE_KEY_MARCHID => HwprobePair {
            key,
            value: profile.marchid,
        },
        HWPROBE_KEY_MIMPID => HwprobePair {
            key,
            value: profile.mimpid,
        },
        HWPROBE_KEY_BASE_BEHAVIOR => HwprobePair {
            key,
            value: profile.base_behavior,
        },
        HWPROBE_KEY_IMA_EXT_0 => HwprobePair {
            key,
            value: profile.ima_ext_0,
        },
        HWPROBE_KEY_CPUPERF_0 => HwprobePair {
            key,
            value: profile.cpuperf_0,
        },
        HWPROBE_KEY_ZICBOZ_BLOCK_SIZE => HwprobePair {
            key,
            value: profile.zicboz_block_size,
        },
        _ => HwprobePair { key: -1, value: 0 },
    }
}

/// Evaluates a bounded slice of `riscv_hwprobe` pairs in place.
pub fn evaluate_hwprobe_slice(
    profile: HwprobeProfile,
    pairs: &mut [HwprobePair],
    flags: u64,
) -> Result<(), ModelError> {
    if pairs.len() > MAX_HWPROBE_PAIRS || (flags & !HWPROBE_FLAG_WHICH_CPUS) != 0 {
        return Err(ModelError::InvalidHwprobeRequest);
    }
    for pair in pairs.iter_mut() {
        *pair = evaluate_hwprobe_pair(profile, pair.key);
    }
    Ok(())
}
