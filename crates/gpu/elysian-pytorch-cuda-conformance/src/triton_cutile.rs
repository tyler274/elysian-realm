//! Triton and cuTile PTX lowering compatibility checks built directly on
//! `elysian-cuda-vk-core::{ptx, spirv}` and `elysian-cuda-ml-libs::nvrtc`.

use elysian_cuda_ml_libs::nvrtc::{NvrtcCompileOptions, compile_ptx_bridge};
use elysian_cuda_vk_core::ptx::{parse_ptx, validate_ptx_compatibility};
use elysian_cuda_vk_core::spirv::{
    CompileCapabilities, CompileOptions, compile_entry_detailed, validate_spirv_words,
};

use crate::ConformanceError;

/// Classification of PTX lowering pattern verified by [`TritonCutileCheck`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoweringTarget {
    /// Triton-style tiled elementwise / reduction block kernel.
    TritonBlockKernel,
    /// cuTile-style barrier + shared-memory cooperative tile kernel.
    CuTileTileKernel,
    /// Negative test ensuring unsupported/invalid PTX fails closed.
    NegativeRejection,
}

impl LoweringTarget {
    /// Stable lowercase JSON identifier for this target class.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TritonBlockKernel => "triton_block_kernel",
            Self::CuTileTileKernel => "cutile_tile_kernel",
            Self::NegativeRejection => "negative_rejection",
        }
    }
}

/// Telemetry record emitted for one Triton/cuTile PTX lowering check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TritonCutileCheck {
    /// Unique kernel pattern identifier.
    pub name: &'static str,
    /// Lowering pattern class.
    pub target: LoweringTarget,
    /// True iff the expected lowering or fail-closed rejection succeeded.
    pub passed: bool,
    /// Parsed PTX ISA version when accepted (`(0, 0)` on negative rejections).
    pub ptx_version: (u32, u32),
    /// Emitted SPIR-V word count (`0` on negative rejections).
    pub spirv_word_count: usize,
    /// True if cooperative-matrix (`mma.sync`) hook was detected.
    pub uses_coop_matrix: bool,
    /// True if subgroup shuffle ops were emitted.
    pub uses_subgroup_shuffle: bool,
    /// True if atomic ops were emitted.
    pub uses_atomics: bool,
    /// True if all workgroup barriers sat in uniform control flow.
    pub uniform_barriers: bool,
    /// Short deterministic status description.
    pub detail: &'static str,
}

const TRITON_VEC_ADD_PTX: &str = r#"
.version 8.0
.target sm_80
.address_size 64
.visible .entry triton_vec_add(
    .param .u64 ptr_a,
    .param .u64 ptr_b,
    .param .u64 ptr_out,
    .param .u32 n_elems
)
{
    .reg .pred %p<2>;
    .reg .u32 %r<4>;
    .reg .u64 %rd<7>;
    .reg .f32 %f<4>;

    mov.u32 %r1, %ctaid.x;
    mov.u32 %r2, %ntid.x;
    mov.u32 %r3, %tid.x;
    mad.lo.u32 %r1, %r1, %r2, %r3;
    ld.param.u32 %r2, [n_elems];
    setp.ge.u32 %p1, %r1, %r2;
    @%p1 bra DONE;

    ld.param.u64 %rd1, [ptr_a];
    ld.param.u64 %rd2, [ptr_b];
    ld.param.u64 %rd3, [ptr_out];
    mul.wide.u32 %rd4, %r1, 4;
    add.u64 %rd5, %rd1, %rd4;
    add.u64 %rd6, %rd2, %rd4;
    ld.global.f32 %f1, [%rd5];
    ld.global.f32 %f2, [%rd6];
    add.f32 %f3, %f1, %f2;
    add.u64 %rd5, %rd3, %rd4;
    st.global.f32 [%rd5], %f3;
DONE:
    ret;
}
"#;

const CUTILE_SHARED_BARRIER_PTX: &str = r#"
.version 8.0
.target sm_89
.address_size 64
.visible .entry cutile_shared_tile(
    .param .u64 ptr_in,
    .param .u64 ptr_out
)
{
    .shared .align 4 .b8 smem[256];
    .reg .u32 %r<3>;
    .reg .u64 %rd<5>;
    .reg .f32 %f<2>;

    mov.u32 %r1, %tid.x;
    ld.param.u64 %rd1, [ptr_in];
    ld.param.u64 %rd2, [ptr_out];
    mul.wide.u32 %rd3, %r1, 4;
    add.u64 %rd4, %rd1, %rd3;
    ld.global.f32 %f1, [%rd4];
    st.shared.f32 [smem + 0], %f1;
    bar.sync 0;
    ld.shared.f32 %f1, [smem + 0];
    add.u64 %rd4, %rd2, %rd3;
    st.global.f32 [%rd4], %f1;
    ret;
}
"#;

const INVALID_SM_PTX: &str = r#"
.version 8.0
.target sm_999
.address_size 64
.visible .entry bad_target(.param .u64 ptr)
{
    ret;
}
"#;

const COOPMAT_DENIED_PTX: &str = r#"
.version 8.0
.target sm_89
.address_size 64
.visible .entry mma_kernel(.param .u64 ptr)
{
    // mma.sync probe for NVRTC allow_coop_matrix=false gating
    ret;
}
"#;

fn run_positive_lowering(
    name: &'static str,
    target: LoweringTarget,
    entry_name: &str,
    ptx_source: &str,
    detail: &'static str,
) -> Result<TritonCutileCheck, ConformanceError> {
    let artifact =
        compile_ptx_bridge(ptx_source, &NvrtcCompileOptions::default()).map_err(|e| {
            ConformanceError::LoweringFailure {
                kernel_name: name,
                detail: e.to_string(),
            }
        })?;
    let module = parse_ptx(ptx_source).map_err(|e| ConformanceError::LoweringFailure {
        kernel_name: name,
        detail: format!("parse_ptx failed: {e:?}"),
    })?;
    validate_ptx_compatibility(&module).map_err(|e| ConformanceError::LoweringFailure {
        kernel_name: name,
        detail: format!("validate_ptx_compatibility failed: {e:?}"),
    })?;
    let caps = CompileCapabilities {
        subgroup_shuffle: true,
        cooperative_matrix_khr: true,
        ..CompileCapabilities::default()
    };
    let compiled = compile_entry_detailed(&module, entry_name, CompileOptions::default(), caps)
        .map_err(|e| ConformanceError::LoweringFailure {
            kernel_name: name,
            detail: format!("compile_entry_detailed failed: {e:?}"),
        })?;
    validate_spirv_words(&compiled.kernel.spirv_words).map_err(|e| {
        ConformanceError::LoweringFailure {
            kernel_name: name,
            detail: format!("validate_spirv_words failed: {e:?}"),
        }
    })?;

    Ok(TritonCutileCheck {
        name,
        target,
        passed: !compiled.kernel.spirv_words.is_empty(),
        ptx_version: artifact.ptx_version,
        spirv_word_count: compiled.kernel.spirv_words.len(),
        uses_coop_matrix: artifact.uses_coop_matrix || compiled.coop_matrix_lowering.is_some(),
        uses_subgroup_shuffle: compiled.uses_subgroup_shuffle
            || compiled.uses_subgroup_shuffle_relative,
        uses_atomics: compiled.uses_atomics,
        uniform_barriers: compiled.uniform_barriers,
        detail,
    })
}

/// Runs the Triton and cuTile PTX-to-SPIR-V 1.5 lowering compatibility suite.
pub fn run_triton_cutile_suite() -> Result<Vec<TritonCutileCheck>, ConformanceError> {
    let mut checks = Vec::with_capacity(4);

    checks.push(run_positive_lowering(
        "triton_vec_add_spirv15",
        LoweringTarget::TritonBlockKernel,
        "triton_vec_add",
        TRITON_VEC_ADD_PTX,
        "Triton elementwise block kernel lowers to valid SPIR-V 1.5",
    )?);

    checks.push(run_positive_lowering(
        "cutile_shared_barrier_spirv15",
        LoweringTarget::CuTileTileKernel,
        "cutile_shared_tile",
        CUTILE_SHARED_BARRIER_PTX,
        "cuTile shared-memory barrier kernel lowers to valid SPIR-V 1.5",
    )?);

    // Negative check 1: unsupported SM architecture rejected fail-closed.
    let bad_sm_rejected =
        compile_ptx_bridge(INVALID_SM_PTX, &NvrtcCompileOptions::default()).is_err();
    checks.push(TritonCutileCheck {
        name: "ptx_reject_unsupported_sm",
        target: LoweringTarget::NegativeRejection,
        passed: bad_sm_rejected,
        ptx_version: (0, 0),
        spirv_word_count: 0,
        uses_coop_matrix: false,
        uses_subgroup_shuffle: false,
        uses_atomics: false,
        uniform_barriers: true,
        detail: "sm_999 rejected fail-closed by NVRTC bridge",
    });

    // Negative check 2: mma.sync rejected when allow_coop_matrix is false.
    let deny_opts = NvrtcCompileOptions {
        allow_coop_matrix: false,
        ..NvrtcCompileOptions::default()
    };
    let coop_rejected = compile_ptx_bridge(COOPMAT_DENIED_PTX, &deny_opts).is_err();
    checks.push(TritonCutileCheck {
        name: "ptx_reject_coopmat_when_disabled",
        target: LoweringTarget::NegativeRejection,
        passed: coop_rejected,
        ptx_version: (0, 0),
        spirv_word_count: 0,
        uses_coop_matrix: true,
        uses_subgroup_shuffle: false,
        uses_atomics: false,
        uniform_barriers: true,
        detail: "mma.sync rejected when allow_coop_matrix=false",
    });

    Ok(checks)
}
