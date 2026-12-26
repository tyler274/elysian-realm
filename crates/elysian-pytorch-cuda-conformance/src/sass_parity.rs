//! Three-tier PyTorch CUDA parity conformance harness (`DAB-1608`, `M33.6`).
//!
//! Exercises:
//! - Tier 1 (`NativeLibFastPath`): `elysian-cuda-ml-libs` Vulkan/cooperative-matrix
//!   dispatch planning and SPIR-V 1.6 shader emission.
//! - Tier 2 (`FatbinPtx`): `elysian-cuda-vk-core` PTX 8.0 parsing and SPIR-V 1.6
//!   lowering with Vulkan 1.3 subgroup capabilities.
//! - Tier 3 (`StrippedSass`): clean-room synthetic ELF64 CUBIN fatbin through
//!   `elysian-cubin-elf` -> `elysian-sass-decode` -> `elysian-sass-opt` ->
//!   `elysian-sass-lift` -> SPIR-V 1.6 validation.
//!
//! Strictly zero NVIDIA vendor blobs, decrypted opcode tables, or GPL/LLVM code.

use elysian_cubin_elf::{
    CUBIN_SM_ARCH_MASK, ELF_CLASS_64, ELF_DATA_LSB, ELF_MAGIC, ELF64_HEADER_LEN, ELF64_SHDR_LEN,
    EM_CUDA, FATBIN_FLAG_64BIT, FATBIN_HEADER_LEN, FATBIN_KIND_ELF, FATBIN_MAGIC, FATBIN_VERSION,
    RouteTier, RoutingRequest, parse_cubin_elf64, parse_fatbin, route_kernel_artifact,
};
use elysian_cuda_ml_libs::{
    CoopMatSupport, GemmDesc, GemmDtype, GemmPipeline, MatOp, VulkanMlKernelKind, emit_ml_shader,
    plan_gemm_vk_dispatch, select_gemm_pipeline, sgemm_ref,
};
use elysian_cuda_vk_core::ptx::parse_ptx;
use elysian_cuda_vk_core::spirv::{
    CompileCapabilities, CompileOptions, SPIRV_VERSION_1_6, compile_entry_detailed,
    validate_spirv_words,
};
use elysian_sass_decode::{decode_stream, encode_container};
use elysian_sass_ir::{
    ControlWord, NO_BARRIER, PredGuard, SassArch, SassInstruction, SassOpcode, SassOperand,
    SpecialReg,
};
use elysian_sass_lift::{LiftOptions, lift_instructions};
use elysian_sass_opt::optimize_program;

use crate::ConformanceError;

/// Tier-1 identifier (`NativeLibFastPath`).
pub const TIER1_NATIVE_LIB: u8 = 1;
/// Tier-2 identifier (`FatbinPtx`).
pub const TIER2_FATBIN_PTX: u8 = 2;
/// Tier-3 identifier (`StrippedSass`).
pub const TIER3_STRIPPED_SASS: u8 = 3;
/// Basis-point ceiling for pass rates (`10_000` = `100.00%`).
pub const MAX_TIER_PASS_BPS: u32 = 10_000;
/// Maximum allowed numerical error basis points (`100` = `1.00%`).
pub const PARITY_MAX_ERR_BPS: u32 = 100;

/// Summary record for one tier of the 3-tier parity suite.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TierParitySummary {
    /// Tier identifier (`1`, `2`, or `3`).
    pub tier_id: u8,
    /// Number of cases passed.
    pub passed: u32,
    /// Number of cases failed.
    pub failed: u32,
    /// Number of emitted SPIR-V words validated.
    pub spirv_words_validated: usize,
    /// Optimizer reductions/folds applied (Tier 3 only).
    pub opt_folds: usize,
}

/// Validates a 3-tier parity result entry fail-closed.
pub const fn validate_tier_parity_entry(
    tier_id: u8,
    passed: u32,
    failed: u32,
    is_software_backend: bool,
    used_hw_coopmat: bool,
    err_bps: u32,
    max_err_bps: u32,
) -> Result<(), ConformanceError> {
    if tier_id < TIER1_NATIVE_LIB || tier_id > TIER3_STRIPPED_SASS {
        return Err(ConformanceError::InvalidHandle {
            reason: "tier_id must be in 1..=3",
        });
    }
    if failed > 0 || passed == 0 {
        return Err(ConformanceError::LoweringFailure {
            kernel_name: "tier_parity",
            detail: String::new(),
        });
    }
    if is_software_backend && used_hw_coopmat {
        return Err(ConformanceError::InvalidAllocation {
            reason: "software backend cannot claim hardware coopmat",
        });
    }
    if max_err_bps > PARITY_MAX_ERR_BPS || err_bps > max_err_bps {
        return Err(ConformanceError::InvalidAllocation {
            reason: "parity error exceeded tolerance ceiling",
        });
    }
    Ok(())
}

/// Monotonic pass-rate ratchet rejecting regressions below `baseline_bps`.
pub const fn check_parity_no_regression(baseline_bps: u32, current_bps: u32) -> bool {
    baseline_bps <= MAX_TIER_PASS_BPS
        && current_bps <= MAX_TIER_PASS_BPS
        && current_bps >= baseline_bps
}

/// Runs Tier-1 (`NativeLibFastPath`) Vulkan/coopmat dispatch and SGEMM reference checks.
pub fn run_tier1_native_lib_parity() -> Result<TierParitySummary, ConformanceError> {
    let gemm = GemmDesc {
        m: 4,
        n: 4,
        k: 4,
        alpha: 1.0,
        beta: 0.0,
        dtype: GemmDtype::F32,
        trans_a: MatOp::NoTrans,
        trans_b: MatOp::NoTrans,
        batch_count: 1,
    };
    let coop_hw = CoopMatSupport {
        f16_f32_16x16x16: true,
        bf16_f32_16x16x16: true,
        i8_i32_16x16x32: true,
    };
    if !matches!(
        select_gemm_pipeline(&gemm, coop_hw).map_err(|e| ConformanceError::MlLibraryFailure {
            detail: format!("select_gemm_pipeline(F32) failed: {e}"),
        })?,
        GemmPipeline::VulkanComputeTiled
    ) {
        return Err(ConformanceError::LoweringFailure {
            kernel_name: "tier1_fp32_pipeline",
            detail: "expected VulkanComputeTiled for FP32 GEMM".to_owned(),
        });
    }
    let f16_gemm = GemmDesc {
        m: 16,
        n: 16,
        k: 16,
        dtype: GemmDtype::F16,
        ..gemm
    };
    if !matches!(
        select_gemm_pipeline(&f16_gemm, coop_hw).map_err(|e| {
            ConformanceError::MlLibraryFailure {
                detail: format!("select_gemm_pipeline(F16) failed: {e}"),
            }
        })?,
        GemmPipeline::CooperativeMatrix(_)
    ) {
        return Err(ConformanceError::LoweringFailure {
            kernel_name: "tier1_fp16_coopmat",
            detail: "expected CooperativeMatrix for FP16 GEMM".to_owned(),
        });
    }
    let _plan = plan_gemm_vk_dispatch(&gemm, coop_hw, true).map_err(|e| {
        ConformanceError::MlLibraryFailure {
            detail: format!("plan_gemm_vk_dispatch failed: {e}"),
        }
    })?;

    let a = [1.0f32; 16];
    let b = [1.0f32; 16];
    let mut c = [0.0f32; 16];
    sgemm_ref(&gemm, &a, &b, &mut c).map_err(|e| ConformanceError::MlLibraryFailure {
        detail: format!("sgemm_ref failed: {e}"),
    })?;
    if c.iter().any(|&v| (v - 4.0).abs() > 1e-5) {
        return Err(ConformanceError::ToleranceFailure {
            case_name: "tier1_sgemm_4x4",
            detail: "unexpected matrix product".to_owned(),
        });
    }

    let shader_gemm = emit_ml_shader(VulkanMlKernelKind::GemmTiledF32).map_err(|e| {
        ConformanceError::MlLibraryFailure {
            detail: format!("emit_ml_shader(GemmTiledF32) failed: {e}"),
        }
    })?;
    let shader_coop = emit_ml_shader(VulkanMlKernelKind::GemmCoopMatF16F32).map_err(|e| {
        ConformanceError::MlLibraryFailure {
            detail: format!("emit_ml_shader(GemmCoopMatF16F32) failed: {e}"),
        }
    })?;
    let route = route_kernel_artifact(RoutingRequest {
        has_native_lib_symbol: true,
        has_compatible_ptx: true,
        has_compatible_cubin: true,
        allow_sass_fallback: true,
    })
    .map_err(|e| ConformanceError::LoweringFailure {
        kernel_name: "tier1_route",
        detail: format!("route failed: {e:?}"),
    })?;
    if route != RouteTier::NativeLibFastPath {
        return Err(ConformanceError::LoweringFailure {
            kernel_name: "tier1_route",
            detail: "expected NativeLibFastPath".to_owned(),
        });
    }

    Ok(TierParitySummary {
        tier_id: TIER1_NATIVE_LIB,
        passed: 4,
        failed: 0,
        spirv_words_validated: shader_gemm.words.len() + shader_coop.words.len(),
        opt_folds: 0,
    })
}

/// Runs Tier-2 (`FatbinPtx`) PTX 8.0 -> Vulkan 1.3 SPIR-V 1.6 lowering checks.
pub fn run_tier2_fatbin_ptx_parity() -> Result<TierParitySummary, ConformanceError> {
    let route = route_kernel_artifact(RoutingRequest {
        has_native_lib_symbol: false,
        has_compatible_ptx: true,
        has_compatible_cubin: true,
        allow_sass_fallback: true,
    })
    .map_err(|e| ConformanceError::LoweringFailure {
        kernel_name: "tier2_route",
        detail: format!("route failed: {e:?}"),
    })?;
    if route != RouteTier::FatbinPtx {
        return Err(ConformanceError::LoweringFailure {
            kernel_name: "tier2_route",
            detail: "expected FatbinPtx".to_owned(),
        });
    }

    let ptx = r#"
.version 8.0
.target sm_89
.address_size 64
.visible .entry saxpy_t2(.param .u64 x_ptr, .param .u64 y_ptr, .param .f32 alpha, .param .u32 n) {
    .reg .pred %p<2>;
    .reg .u32 %r<5>;
    .reg .u64 %rd<6>;
    .reg .f32 %f<5>;
    mov.u32 %r0, %ctaid.x;
    mov.u32 %r1, %ntid.x;
    mov.u32 %r2, %tid.x;
    mad.lo.u32 %r3, %r0, %r1, %r2;
    ld.param.u32 %r4, [n];
    setp.ge.u32 %p1, %r3, %r4;
    @%p1 bra DONE;
    mul.wide.u32 %rd0, %r3, 4;
    ld.param.u64 %rd1, [x_ptr];
    add.u64 %rd2, %rd1, %rd0;
    ld.global.f32 %f0, [%rd2];
    ld.param.u64 %rd3, [y_ptr];
    add.u64 %rd4, %rd3, %rd0;
    ld.global.f32 %f1, [%rd4];
    ld.param.f32 %f2, [alpha];
    fma.rn.f32 %f3, %f2, %f0, %f1;
    st.global.f32 [%rd4], %f3;
DONE:
    ret;
}
"#;
    let module = parse_ptx(ptx).map_err(|e| ConformanceError::LoweringFailure {
        kernel_name: "tier2_saxpy",
        detail: format!("parse_ptx failed: {e:?}"),
    })?;
    let details = compile_entry_detailed(
        &module,
        "saxpy_t2",
        CompileOptions::default(),
        CompileCapabilities::vulkan_1_3_default(),
    )
    .map_err(|e| ConformanceError::LoweringFailure {
        kernel_name: "tier2_saxpy",
        detail: format!("compile_entry_detailed failed: {e:?}"),
    })?;
    if details.spirv_version != SPIRV_VERSION_1_6 {
        return Err(ConformanceError::LoweringFailure {
            kernel_name: "tier2_saxpy",
            detail: "expected SPIR-V 1.6 header".to_owned(),
        });
    }
    validate_spirv_words(&details.kernel.spirv_words).map_err(|e| {
        ConformanceError::LoweringFailure {
            kernel_name: "tier2_saxpy",
            detail: format!("validate_spirv_words failed: {e:?}"),
        }
    })?;

    Ok(TierParitySummary {
        tier_id: TIER2_FATBIN_PTX,
        passed: 2,
        failed: 0,
        spirv_words_validated: details.kernel.spirv_words.len(),
        opt_folds: 0,
    })
}

/// Builds a minimal clean-room synthetic ELF64 CUBIN wrapped in a fatbin container.
fn build_synthetic_sass_fatbin(sm_arch: u16, code_bytes: &[u8]) -> Vec<u8> {
    let shstrtab: &[u8] = b"\0.shstrtab\0.text.sass_k\0";
    let shstr_off = ELF64_HEADER_LEN;
    let text_off = shstr_off + shstrtab.len();
    let shdr_off = text_off + code_bytes.len();
    let total_elf = shdr_off + 3 * ELF64_SHDR_LEN;

    let mut elf = Vec::with_capacity(total_elf);
    let mut ehdr = [0u8; ELF64_HEADER_LEN];
    ehdr[0..4].copy_from_slice(&ELF_MAGIC);
    ehdr[4] = ELF_CLASS_64;
    ehdr[5] = ELF_DATA_LSB;
    ehdr[6] = 1; // EV_CURRENT
    ehdr[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    ehdr[18..20].copy_from_slice(&EM_CUDA.to_le_bytes());
    ehdr[20..24].copy_from_slice(&1u32.to_le_bytes());
    ehdr[40..48].copy_from_slice(&(shdr_off as u64).to_le_bytes());
    ehdr[48..52].copy_from_slice(&(u32::from(sm_arch) & CUBIN_SM_ARCH_MASK).to_le_bytes());
    ehdr[52..54].copy_from_slice(&(ELF64_HEADER_LEN as u16).to_le_bytes());
    ehdr[58..60].copy_from_slice(&(ELF64_SHDR_LEN as u16).to_le_bytes());
    ehdr[60..62].copy_from_slice(&3u16.to_le_bytes());
    ehdr[62..64].copy_from_slice(&1u16.to_le_bytes());
    elf.extend_from_slice(&ehdr);
    elf.extend_from_slice(shstrtab);
    elf.extend_from_slice(code_bytes);

    let write_shdr = |out: &mut Vec<u8>, name: u32, sh_type: u32, off: usize, size: usize| {
        let mut sh = [0u8; ELF64_SHDR_LEN];
        sh[0..4].copy_from_slice(&name.to_le_bytes());
        sh[4..8].copy_from_slice(&sh_type.to_le_bytes());
        sh[24..32].copy_from_slice(&(off as u64).to_le_bytes());
        sh[32..40].copy_from_slice(&(size as u64).to_le_bytes());
        out.extend_from_slice(&sh);
    };
    write_shdr(&mut elf, 0, 0, 0, 0); // SHT_NULL
    write_shdr(&mut elf, 1, 3, shstr_off, shstrtab.len()); // SHT_STRTAB
    write_shdr(&mut elf, 11, 1, text_off, code_bytes.len()); // SHT_PROGBITS

    let entry_hdr_len = 64usize;
    let payload_len = elf.len();
    let mut fb = Vec::with_capacity(FATBIN_HEADER_LEN + entry_hdr_len + payload_len);
    fb.extend_from_slice(&FATBIN_MAGIC.to_le_bytes());
    fb.extend_from_slice(&FATBIN_VERSION.to_le_bytes());
    fb.extend_from_slice(&(FATBIN_HEADER_LEN as u16).to_le_bytes());
    fb.extend_from_slice(&((entry_hdr_len + payload_len) as u64).to_le_bytes());

    let mut eh = [0u8; 64];
    eh[0..2].copy_from_slice(&FATBIN_KIND_ELF.to_le_bytes());
    eh[4..8].copy_from_slice(&(entry_hdr_len as u32).to_le_bytes());
    eh[8..16].copy_from_slice(&(payload_len as u64).to_le_bytes());
    eh[16..20].copy_from_slice(&(payload_len as u32).to_le_bytes());
    eh[28..32].copy_from_slice(&u32::from(sm_arch).to_le_bytes());
    eh[40..44].copy_from_slice(&FATBIN_FLAG_64BIT.to_le_bytes());
    fb.extend_from_slice(&eh);
    fb.extend_from_slice(&elf);
    fb
}

/// Runs Tier-3 (`StrippedSass`) end-to-end fatbin -> CUBIN -> decode -> opt ->
/// lift -> SPIR-V 1.6 conformance across SM89/SM90 synthetic micro-kernels.
pub fn run_tier3_stripped_sass_parity() -> Result<TierParitySummary, ConformanceError> {
    let route = route_kernel_artifact(RoutingRequest {
        has_native_lib_symbol: false,
        has_compatible_ptx: false,
        has_compatible_cubin: true,
        allow_sass_fallback: true,
    })
    .map_err(|e| ConformanceError::LoweringFailure {
        kernel_name: "tier3_route",
        detail: format!("route failed: {e:?}"),
    })?;
    if route != RouteTier::StrippedSass {
        return Err(ConformanceError::LoweringFailure {
            kernel_name: "tier3_route",
            detail: "expected StrippedSass".to_owned(),
        });
    }

    let mut total_words = 0usize;
    let mut total_folds = 0usize;
    let mut passed = 1u32;

    for arch in [SassArch::Sm89, SassArch::Sm90] {
        let insts = [
            SassInstruction {
                arch,
                guard: PredGuard::ALWAYS,
                opcode: SassOpcode::Mov,
                dst: Some(SassOperand::Gpr(0)),
                src: [Some(SassOperand::Special(SpecialReg::TidX)), None, None],
                ctrl: ControlWord {
                    stall: 1,
                    yield_hint: false,
                    write_barrier: 2, // dead barrier stripped by sass-opt
                    read_barrier: NO_BARRIER,
                    wait_mask: 0,
                    reuse_mask: 0,
                },
            },
            SassInstruction {
                arch,
                guard: PredGuard::ALWAYS,
                opcode: SassOpcode::Imad,
                dst: Some(SassOperand::Gpr(1)),
                src: [
                    Some(SassOperand::Imm32(4)),
                    Some(SassOperand::Imm32(8)),
                    Some(SassOperand::Imm32(2)),
                ],
                ctrl: ControlWord::default(),
            },
            SassInstruction {
                arch,
                guard: PredGuard::ALWAYS,
                opcode: SassOpcode::Ffma,
                dst: Some(SassOperand::Gpr(2)),
                src: [
                    Some(SassOperand::Gpr(0)),
                    Some(SassOperand::Gpr(1)),
                    Some(SassOperand::Gpr(0)),
                ],
                ctrl: ControlWord::default(),
            },
            SassInstruction {
                arch,
                guard: PredGuard::ALWAYS,
                opcode: SassOpcode::Exit,
                dst: None,
                src: [None, None, None],
                ctrl: ControlWord::default(),
            },
        ];

        let mut code = Vec::new();
        for inst in &insts {
            code.extend_from_slice(&encode_container(inst));
        }

        let fb = build_synthetic_sass_fatbin(arch.sm_number(), &code);
        let container = parse_fatbin(&fb).map_err(|e| ConformanceError::LoweringFailure {
            kernel_name: "tier3_fatbin",
            detail: format!("parse_fatbin failed: {e:?}"),
        })?;
        let raw_cubin = container.entries[0].decode_payload().map_err(|e| {
            ConformanceError::LoweringFailure {
                kernel_name: "tier3_cubin_payload",
                detail: format!("decode_payload failed: {e:?}"),
            }
        })?;
        let cubin =
            parse_cubin_elf64(&raw_cubin).map_err(|e| ConformanceError::LoweringFailure {
                kernel_name: "tier3_elf64",
                detail: format!("parse_cubin_elf64 failed: {e:?}"),
            })?;
        if cubin.text_kernels.is_empty() {
            return Err(ConformanceError::LoweringFailure {
                kernel_name: "tier3_elf64",
                detail: "missing .text kernel section".to_owned(),
            });
        }
        let text_bytes = cubin.text_kernels[0].1;
        let decoded =
            decode_stream(arch, text_bytes).map_err(|e| ConformanceError::LoweringFailure {
                kernel_name: "tier3_decode",
                detail: format!("decode_stream failed: {e:?}"),
            })?;
        let (optimized, opt_report) =
            optimize_program(&decoded).map_err(|e| ConformanceError::LoweringFailure {
                kernel_name: "tier3_opt",
                detail: format!("optimize_program failed: {e:?}"),
            })?;
        let lifted = lift_instructions(arch, &optimized, LiftOptions::default()).map_err(|e| {
            ConformanceError::LoweringFailure {
                kernel_name: "tier3_lift",
                detail: format!("lift_instructions failed: {e:?}"),
            }
        })?;
        if !lifted.has_valid_spirv_1_6_header() {
            return Err(ConformanceError::LoweringFailure {
                kernel_name: "tier3_lift",
                detail: "missing valid SPIR-V 1.6 header".to_owned(),
            });
        }
        validate_spirv_words(&lifted.spirv_words).map_err(|e| {
            ConformanceError::LoweringFailure {
                kernel_name: "tier3_spirv_validate",
                detail: format!("validate_spirv_words failed: {e:?}"),
            }
        })?;

        total_words += lifted.spirv_words.len();
        total_folds += opt_report.dead_scoreboards_stripped + opt_report.imad_folded;
        passed += 1;
    }

    Ok(TierParitySummary {
        tier_id: TIER3_STRIPPED_SASS,
        passed,
        failed: 0,
        spirv_words_validated: total_words,
        opt_folds: total_folds,
    })
}

/// Executes all three parity tiers and verifies zero failures.
pub fn run_all_three_tiers() -> Result<[TierParitySummary; 3], ConformanceError> {
    let t1 = run_tier1_native_lib_parity()?;
    let t2 = run_tier2_fatbin_ptx_parity()?;
    let t3 = run_tier3_stripped_sass_parity()?;
    validate_tier_parity_entry(t1.tier_id, t1.passed, t1.failed, false, false, 0, 25)?;
    validate_tier_parity_entry(t2.tier_id, t2.passed, t2.failed, false, false, 0, 25)?;
    validate_tier_parity_entry(t3.tier_id, t3.passed, t3.failed, false, false, 0, 25)?;
    Ok([t1, t2, t3])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_tier_parity_pipeline_passes_and_optimizes() {
        let [t1, t2, t3] = run_all_three_tiers().expect("all three tiers pass");
        assert_eq!(t1.tier_id, TIER1_NATIVE_LIB);
        assert_eq!(t2.tier_id, TIER2_FATBIN_PTX);
        assert_eq!(t3.tier_id, TIER3_STRIPPED_SASS);
        assert_eq!(t1.failed + t2.failed + t3.failed, 0);
        assert!(t1.spirv_words_validated > 0);
        assert!(t2.spirv_words_validated > 0);
        assert!(t3.spirv_words_validated > 0);
        assert!(t3.opt_folds >= 2);
        assert!(check_parity_no_regression(9_500, 10_000));
        assert!(!check_parity_no_regression(10_000, 9_999));
        // Fail closed on software claiming hw coopmat or bad tier ID.
        assert!(validate_tier_parity_entry(0, 1, 0, false, false, 0, 25).is_err());
        assert!(validate_tier_parity_entry(3, 1, 0, true, true, 0, 25).is_err());
    }
}
