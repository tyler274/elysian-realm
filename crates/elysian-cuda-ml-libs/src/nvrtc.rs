//! Clean-room `libnvrtc` runtime PTX-to-SPIR-V compilation bridge contract
//! backed by `elysian-cuda-vk-core::ptx::parse_ptx`.

use elysian_cuda_vk_core::ptx::{parse_ptx, validate_ptx_compatibility};

use crate::MlLibError;

/// Maximum accepted NVRTC/PTX input source size in bytes (`1 MiB`).
pub const MAX_NVRTC_SOURCE_BYTES: usize = 1048576;

/// Compilation options supplied to [`compile_ptx_bridge`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NvrtcCompileOptions {
    /// Target SPIR-V minor version (for Vulkan 1.3 use `(1, 6)`).
    pub spirv_version: (u8, u8),
    /// Permit emitting `SPV_KHR_cooperative_matrix` instructions.
    pub allow_coop_matrix: bool,
    /// Enable strict compatibility checks on the parsed PTX module.
    pub strict_compat: bool,
}

impl Default for NvrtcCompileOptions {
    fn default() -> Self {
        Self {
            spirv_version: (1, 6),
            allow_coop_matrix: true,
            strict_compat: true,
        }
    }
}

/// Output artifact describing a validated PTX compilation bridge unit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NvrtcArtifact {
    /// PTX ISA `(major, minor)` version parsed from source.
    pub ptx_version: (u32, u32),
    /// Target architecture declared by `.target` (for example `sm_89`).
    pub target_arch: String,
    /// Discovered `.entry` kernel symbol names.
    pub entry_points: Vec<String>,
    /// Target SPIR-V `(major, minor)` version.
    pub spirv_version: (u8, u8),
    /// True when the PTX source contained cooperative-matrix instructions (`mma`).
    pub uses_coop_matrix: bool,
    /// Diagnostic log text.
    pub compile_log: String,
}

/// Validates compilation options without parsing source text.
pub const fn validate_nvrtc_options(
    source_len: usize,
    options: &NvrtcCompileOptions,
) -> Result<(), MlLibError> {
    if source_len == 0 {
        return Err(MlLibError::NvrtcError {
            reason: "empty PTX source",
        });
    }
    if source_len > MAX_NVRTC_SOURCE_BYTES {
        return Err(MlLibError::NvrtcError {
            reason: "PTX source exceeds MAX_NVRTC_SOURCE_BYTES",
        });
    }
    if options.spirv_version.0 != 1 || options.spirv_version.1 < 3 || options.spirv_version.1 > 6 {
        return Err(MlLibError::NvrtcError {
            reason: "unsupported target SPIR-V version (expected 1.3..=1.6)",
        });
    }
    Ok(())
}

/// Parses and validates a PTX source unit through the clean-room bridge contract.
pub fn compile_ptx_bridge(
    ptx_source: &str,
    options: &NvrtcCompileOptions,
) -> Result<NvrtcArtifact, MlLibError> {
    validate_nvrtc_options(ptx_source.len(), options)?;
    let module = parse_ptx(ptx_source).map_err(|_| MlLibError::NvrtcError {
        reason: "PTX parse failed",
    })?;
    if module.version.0 == 0 || module.target.is_empty() || module.entries.is_empty() {
        return Err(MlLibError::NvrtcError {
            reason: "PTX source missing .version, .target, or .entry declarations",
        });
    }
    if options.strict_compat {
        validate_ptx_compatibility(&module).map_err(|_| MlLibError::NvrtcError {
            reason: "PTX module failed compatibility validation",
        })?;
    }
    let uses_coop_matrix = ptx_source.contains("mma.sync");
    if uses_coop_matrix && !options.allow_coop_matrix {
        return Err(MlLibError::Unsupported {
            reason: "PTX uses mma.sync but allow_coop_matrix is false",
        });
    }
    let entry_points = module.entries.iter().map(|e| e.name.clone()).collect();
    Ok(NvrtcArtifact {
        ptx_version: module.version,
        target_arch: module.target,
        entry_points,
        spirv_version: options.spirv_version,
        uses_coop_matrix,
        compile_log: "ok".to_string(),
    })
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    const SAMPLE_PTX: &str = r#"
.version 8.0
.target sm_80
.address_size 64
.visible .entry vec_add(.param .u64 a, .param .u64 b)
{
    ret;
}
"#;

    #[test]
    fn bridge_parses_valid_ptx_and_rejects_bad_inputs() {
        let art = compile_ptx_bridge(SAMPLE_PTX, &NvrtcCompileOptions::default()).unwrap();
        assert_eq!(art.ptx_version, (8, 0));
        assert_eq!(art.target_arch, "sm_80");
        assert_eq!(art.entry_points, vec!["vec_add".to_string()]);
        assert!(!art.uses_coop_matrix);

        assert!(compile_ptx_bridge("", &NvrtcCompileOptions::default()).is_err());
        assert!(compile_ptx_bridge("not valid ptx", &NvrtcCompileOptions::default()).is_err());
        let bad_ver = NvrtcCompileOptions {
            spirv_version: (1, 1),
            ..NvrtcCompileOptions::default()
        };
        assert!(compile_ptx_bridge(SAMPLE_PTX, &bad_ver).is_err());
    }
}
