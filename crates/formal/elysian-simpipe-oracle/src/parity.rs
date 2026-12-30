//! Differential `riscv_hwprobe` and RVV 1.0 parity checks against the
//! clean-room formal model `elysian-riscv64-model`.

use elysian_riscv64_model::{
    HWPROBE_IMA_V, HWPROBE_KEY_IMA_EXT_0, HwprobeProfile, Lmul, Sew, Vtype, compute_vlmax,
    encode_vtype, evaluate_hwprobe_pair, validate_vlen_elen, vsetvl,
};

use crate::error::OracleError;
use crate::metrics::SimpipeMetrics;
use crate::preset::WorkloadArch;

/// Returns the expected `RISCV_HWPROBE_KEY_IMA_EXT_0` value for `arch`
/// according to `elysian-riscv64-model`.
pub const fn expected_hwprobe_ima_ext_0(arch: WorkloadArch) -> u64 {
    match arch {
        WorkloadArch::Riscv64gcv => {
            let profile = HwprobeProfile::baseline_rv64gcv();
            evaluate_hwprobe_pair(profile, HWPROBE_KEY_IMA_EXT_0).value
        }
        WorkloadArch::Riscv64gc => {
            let mut profile = HwprobeProfile::baseline_rv64gcv();
            profile.ima_ext_0 &= !HWPROBE_IMA_V;
            evaluate_hwprobe_pair(profile, HWPROBE_KEY_IMA_EXT_0).value
        }
        WorkloadArch::X86_64 => 0,
    }
}

/// Checks observed `hwprobe_ima_ext_0` against `elysian-riscv64-model`.
pub const fn verify_hwprobe_parity(
    arch: WorkloadArch,
    observed_ima_ext_0: u64,
) -> Result<(), OracleError> {
    if observed_ima_ext_0 != expected_hwprobe_ima_ext_0(arch) {
        return Err(OracleError::ParityMismatch);
    }
    Ok(())
}

/// Converts an RVV element width in bits (`8`, `16`, `32`, `64`) to `Sew`.
const fn sew_from_width_bits(bits: u32) -> Result<Sew, OracleError> {
    match bits {
        8 => Ok(Sew::E8),
        16 => Ok(Sew::E16),
        32 => Ok(Sew::E32),
        64 => Ok(Sew::E64),
        _ => Err(OracleError::ParityMismatch),
    }
}

/// Verifies RVV 1.0 `VLEN`, `ELEN`, `SEW`, `LMUL`, and `vsetvl` output against
/// `elysian-riscv64-model`.
///
/// For non-RVV architectures (`Riscv64gc`, `X86_64`), all RVV fields must be zero.
pub const fn verify_rvv_parity(metrics: &SimpipeMetrics) -> Result<(), OracleError> {
    match metrics.arch {
        WorkloadArch::Riscv64gc | WorkloadArch::X86_64 => {
            if metrics.rvv_vlen_bits != 0
                || metrics.rvv_elen_bits != 0
                || metrics.rvv_sew_bits != 0
                || metrics.rvv_lmul_code != 0
                || metrics.rvv_avl != 0
                || metrics.rvv_vl != 0
            {
                return Err(OracleError::ParityMismatch);
            }
            Ok(())
        }
        WorkloadArch::Riscv64gcv => {
            let Ok(cfg) = validate_vlen_elen(metrics.rvv_vlen_bits, metrics.rvv_elen_bits) else {
                return Err(OracleError::ParityMismatch);
            };
            let Ok(sew) = sew_from_width_bits(metrics.rvv_sew_bits) else {
                return Err(OracleError::ParityMismatch);
            };
            let Ok(lmul) = Lmul::from_bits(metrics.rvv_lmul_code) else {
                return Err(OracleError::ParityMismatch);
            };
            if compute_vlmax(cfg, sew, lmul).is_err() {
                return Err(OracleError::ParityMismatch);
            }
            let vt = Vtype {
                vill: false,
                vma: false,
                vta: false,
                sew,
                lmul,
            };
            let (expected_vl, resulting_vt) = vsetvl(cfg, metrics.rvv_avl, encode_vtype(vt));
            if resulting_vt.vill || metrics.rvv_vl != expected_vl {
                return Err(OracleError::ParityMismatch);
            }
            Ok(())
        }
    }
}

/// Runs both `riscv_hwprobe` and RVV 1.0 differential parity checks.
pub const fn verify_full_parity(metrics: &SimpipeMetrics) -> Result<(), OracleError> {
    if let Err(e) = verify_hwprobe_parity(metrics.arch, metrics.hwprobe_ima_ext_0) {
        return Err(e);
    }
    verify_rvv_parity(metrics)
}
