//! Suite and workload manifests for `NVIDIA/cuda-samples`, ONNX Runtime,
//! PyTorch, and first-party Elysian workloads.

use crate::EcosystemError;
use crate::backends::BackendFeature;

/// Number of canonical `NVIDIA/cuda-samples` categories.
pub const CUDA_SAMPLE_CATEGORY_COUNT: usize = 8;

/// Number of external ML framework suite manifests modeled.
pub const EXTERNAL_FRAMEWORK_COUNT: usize = 2;

/// Number of first-party Elysian workload manifests modeled.
pub const FIRST_PARTY_WORKLOAD_COUNT: usize = 4;

/// The 8 canonical category directories in `NVIDIA/cuda-samples`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CudaSampleCategory {
    /// `0_Introduction` basic kernel launch and memory samples.
    Introduction,
    /// `1_Utilities` device query and bandwidth utilities.
    Utilities,
    /// `2_Concepts_and_Techniques` reductions, scans, sorting, and atomics.
    ConceptsAndTechniques,
    /// `3_CUDA_Features` streams, graphs, cooperative groups, and dynamic parallelism.
    CudaFeatures,
    /// `4_CUDA_Libraries` cuBLAS, cuFFT, cuRAND, cuSPARSE, and cuSOLVER samples.
    CudaLibraries,
    /// `5_Domain_Specific` image, video, signal, and finance kernels.
    DomainSpecific,
    /// `6_Performance` throughput and roofline microbenchmarks.
    Performance,
    /// `7_libNVVM` NVVM IR compilation samples.
    LibNvvm,
}

impl CudaSampleCategory {
    /// Canonical ordered list of all 8 categories.
    pub const ALL: [Self; CUDA_SAMPLE_CATEGORY_COUNT] = [
        Self::Introduction,
        Self::Utilities,
        Self::ConceptsAndTechniques,
        Self::CudaFeatures,
        Self::CudaLibraries,
        Self::DomainSpecific,
        Self::Performance,
        Self::LibNvvm,
    ];

    /// Dense array index in `0..CUDA_SAMPLE_CATEGORY_COUNT`.
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::Introduction => 0,
            Self::Utilities => 1,
            Self::ConceptsAndTechniques => 2,
            Self::CudaFeatures => 3,
            Self::CudaLibraries => 4,
            Self::DomainSpecific => 5,
            Self::Performance => 6,
            Self::LibNvvm => 7,
        }
    }

    /// Upstream directory name in `NVIDIA/cuda-samples`.
    #[must_use]
    pub const fn dir_name(self) -> &'static str {
        match self {
            Self::Introduction => "0_Introduction",
            Self::Utilities => "1_Utilities",
            Self::ConceptsAndTechniques => "2_Concepts_and_Techniques",
            Self::CudaFeatures => "3_CUDA_Features",
            Self::CudaLibraries => "4_CUDA_Libraries",
            Self::DomainSpecific => "5_Domain_Specific",
            Self::Performance => "6_Performance",
            Self::LibNvvm => "7_libNVVM",
        }
    }

    /// CTest label assigned to this category.
    #[must_use]
    pub const fn ctest_label(self) -> &'static str {
        match self {
            Self::Introduction => "cuda_samples_intro",
            Self::Utilities => "cuda_samples_utilities",
            Self::ConceptsAndTechniques => "cuda_samples_concepts",
            Self::CudaFeatures => "cuda_samples_features",
            Self::CudaLibraries => "cuda_samples_libraries",
            Self::DomainSpecific => "cuda_samples_domain",
            Self::Performance => "cuda_samples_perf",
            Self::LibNvvm => "cuda_samples_nvvm",
        }
    }

    /// Minimum backend feature bits required to run this category.
    #[must_use]
    pub const fn required_features(self) -> u32 {
        match self {
            Self::Introduction | Self::Utilities => BackendFeature::COMPUTE_SHADER,
            Self::ConceptsAndTechniques | Self::DomainSpecific | Self::Performance => {
                BackendFeature::COMPUTE_SHADER | BackendFeature::SUBGROUP_OPS
            }
            Self::CudaFeatures => {
                BackendFeature::COMPUTE_SHADER
                    | BackendFeature::SUBGROUP_OPS
                    | BackendFeature::TIMELINE_SEMAPHORE
                    | BackendFeature::BUFFER_DEVICE_ADDRESS
            }
            Self::CudaLibraries => {
                BackendFeature::COMPUTE_SHADER
                    | BackendFeature::FP16
                    | BackendFeature::SUBGROUP_OPS
                    | BackendFeature::BUFFER_DEVICE_ADDRESS
            }
            Self::LibNvvm => BackendFeature::COMPUTE_SHADER | BackendFeature::BUFFER_DEVICE_ADDRESS,
        }
    }
}

/// CMake/CTest execution contract for one `NVIDIA/cuda-samples` category.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct CtestSpec {
    /// Sample category covered by this contract.
    pub category: CudaSampleCategory,
    /// Arguments passed to `cmake -S <samples> -B <build>`.
    pub cmake_configure_args: &'static [&'static str],
    /// Regex passed to `ctest -R`.
    pub ctest_regex: &'static str,
    /// Per-test timeout in seconds.
    pub timeout_secs: u32,
    /// Default absolute numerical tolerance.
    pub default_atol: f32,
    /// Default relative numerical tolerance.
    pub default_rtol: f32,
    /// Minimum number of tests expected to be discovered by CTest.
    pub expected_min_tests: u32,
}

impl CtestSpec {
    /// Validates that the runner contract is non-empty and numerically well-formed.
    pub const fn validate(&self) -> Result<(), EcosystemError> {
        if self.ctest_regex.is_empty() {
            return Err(EcosystemError::InvalidManifest {
                reason: "empty ctest_regex",
            });
        }
        if self.timeout_secs == 0 {
            return Err(EcosystemError::InvalidManifest {
                reason: "zero timeout_secs",
            });
        }
        if self.expected_min_tests == 0 {
            return Err(EcosystemError::InvalidManifest {
                reason: "zero expected_min_tests",
            });
        }
        if !self.default_atol.is_finite()
            || !self.default_rtol.is_finite()
            || self.default_atol < 0.0
            || self.default_rtol < 0.0
        {
            return Err(EcosystemError::InvalidTolerance {
                reason: "manifest tolerance must be finite and non-negative",
            });
        }
        Ok(())
    }
}

const COMMON_CMAKE_ARGS: &[&str] = &[
    "-DCMAKE_BUILD_TYPE=Release",
    "-DBUILD_TESTING=ON",
    "-DCUDA_ARCHITECTURES=80",
];

/// Returns the default CMake/CTest contract for all 8 `NVIDIA/cuda-samples` categories.
#[must_use]
pub const fn default_cuda_samples_matrix() -> [CtestSpec; CUDA_SAMPLE_CATEGORY_COUNT] {
    [
        CtestSpec {
            category: CudaSampleCategory::Introduction,
            cmake_configure_args: COMMON_CMAKE_ARGS,
            ctest_regex: "^0_Introduction/",
            timeout_secs: 60,
            default_atol: 1e-5,
            default_rtol: 1e-5,
            expected_min_tests: 4,
        },
        CtestSpec {
            category: CudaSampleCategory::Utilities,
            cmake_configure_args: COMMON_CMAKE_ARGS,
            ctest_regex: "^1_Utilities/",
            timeout_secs: 60,
            default_atol: 1e-5,
            default_rtol: 1e-5,
            expected_min_tests: 2,
        },
        CtestSpec {
            category: CudaSampleCategory::ConceptsAndTechniques,
            cmake_configure_args: COMMON_CMAKE_ARGS,
            ctest_regex: "^2_Concepts_and_Techniques/",
            timeout_secs: 120,
            default_atol: 1e-4,
            default_rtol: 1e-4,
            expected_min_tests: 4,
        },
        CtestSpec {
            category: CudaSampleCategory::CudaFeatures,
            cmake_configure_args: COMMON_CMAKE_ARGS,
            ctest_regex: "^3_CUDA_Features/",
            timeout_secs: 120,
            default_atol: 1e-4,
            default_rtol: 1e-4,
            expected_min_tests: 3,
        },
        CtestSpec {
            category: CudaSampleCategory::CudaLibraries,
            cmake_configure_args: COMMON_CMAKE_ARGS,
            ctest_regex: "^4_CUDA_Libraries/",
            timeout_secs: 180,
            default_atol: 1e-3,
            default_rtol: 1e-3,
            expected_min_tests: 4,
        },
        CtestSpec {
            category: CudaSampleCategory::DomainSpecific,
            cmake_configure_args: COMMON_CMAKE_ARGS,
            ctest_regex: "^5_Domain_Specific/",
            timeout_secs: 180,
            default_atol: 1e-3,
            default_rtol: 1e-3,
            expected_min_tests: 3,
        },
        CtestSpec {
            category: CudaSampleCategory::Performance,
            cmake_configure_args: COMMON_CMAKE_ARGS,
            ctest_regex: "^6_Performance/",
            timeout_secs: 180,
            default_atol: 1e-3,
            default_rtol: 1e-3,
            expected_min_tests: 2,
        },
        CtestSpec {
            category: CudaSampleCategory::LibNvvm,
            cmake_configure_args: COMMON_CMAKE_ARGS,
            ctest_regex: "^7_libNVVM/",
            timeout_secs: 120,
            default_atol: 1e-5,
            default_rtol: 1e-5,
            expected_min_tests: 1,
        },
    ]
}

/// External ML framework suite identifiers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FrameworkKind {
    /// ONNX Runtime `CUDAExecutionProvider` test suite.
    OnnxRuntime,
    /// PyTorch `test_cuda.py+` test suite.
    PyTorch,
}

/// Manifest describing an external ML framework conformance suite.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct FrameworkSuiteManifest {
    /// Framework identifier.
    pub kind: FrameworkKind,
    /// Canonical suite identifier string.
    pub suite_name: &'static str,
    /// Execution provider or top-level module target.
    pub provider_or_module: &'static str,
    /// Test selector expression.
    pub selector: &'static str,
    /// Required backend feature bitmask.
    pub required_features: u32,
    /// Default absolute numerical tolerance.
    pub default_atol: f32,
    /// Default relative numerical tolerance.
    pub default_rtol: f32,
    /// Smoke test target names executed first.
    pub smoke_targets: &'static [&'static str],
}

impl FrameworkSuiteManifest {
    /// Validates that the framework manifest is complete and has valid tolerances.
    pub const fn validate(&self) -> Result<(), EcosystemError> {
        if self.suite_name.is_empty()
            || self.provider_or_module.is_empty()
            || self.selector.is_empty()
            || self.smoke_targets.is_empty()
        {
            return Err(EcosystemError::InvalidManifest {
                reason: "framework manifest contains empty required field",
            });
        }
        if !self.default_atol.is_finite()
            || !self.default_rtol.is_finite()
            || self.default_atol < 0.0
            || self.default_rtol < 0.0
        {
            return Err(EcosystemError::InvalidTolerance {
                reason: "framework tolerance must be finite and non-negative",
            });
        }
        Ok(())
    }
}

const ONNX_SMOKE_TARGETS: &[&str] = &[
    "MatMul_f32",
    "Add_f32",
    "LayerNormalization_f32",
    "Softmax_f32",
];

const PYTORCH_SMOKE_TARGETS: &[&str] = &[
    "test_cuda.py::TestCuda::test_add",
    "test_cuda.py::TestCuda::test_matmul",
    "test_cuda.py::TestCuda::test_streams",
    "test_cuda.py::TestCuda::test_events",
];

/// Returns the default manifests for ONNX Runtime and PyTorch suites.
#[must_use]
pub const fn default_framework_manifests() -> [FrameworkSuiteManifest; EXTERNAL_FRAMEWORK_COUNT] {
    [
        FrameworkSuiteManifest {
            kind: FrameworkKind::OnnxRuntime,
            suite_name: "onnxruntime-cuda-ep",
            provider_or_module: "CUDAExecutionProvider",
            selector: "--gtest_filter=*CUDA*",
            required_features: BackendFeature::COMPUTE_SHADER
                | BackendFeature::FP16
                | BackendFeature::SUBGROUP_OPS
                | BackendFeature::BUFFER_DEVICE_ADDRESS
                | BackendFeature::TIMELINE_SEMAPHORE,
            default_atol: 1e-3,
            default_rtol: 1e-3,
            smoke_targets: ONNX_SMOKE_TARGETS,
        },
        FrameworkSuiteManifest {
            kind: FrameworkKind::PyTorch,
            suite_name: "pytorch-test-cuda",
            provider_or_module: "test_cuda.py+",
            selector: "pytest test/test_cuda.py test/test_cuda_expandable_segments.py",
            required_features: BackendFeature::COMPUTE_SHADER
                | BackendFeature::FP16
                | BackendFeature::FP64
                | BackendFeature::SUBGROUP_OPS
                | BackendFeature::BUFFER_DEVICE_ADDRESS
                | BackendFeature::TIMELINE_SEMAPHORE,
            default_atol: 1e-3,
            default_rtol: 1e-3,
            smoke_targets: PYTORCH_SMOKE_TARGETS,
        },
    ]
}

/// First-party Elysian workloads validated against the CUDA compatibility layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FirstPartyWorkload {
    /// Neural voice synthesis and audio pipeline.
    VoiceboxRs,
    /// Document/book indexing, OCR, and embedding pipeline.
    CalibreRs,
    /// Media creation and rendering studio.
    ElysianStudio,
    /// Local/remote LLM inference routing runtime.
    ElysianLlmRouter,
}

/// Conformance manifest for one first-party Elysian workload.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct WorkloadManifest {
    /// Workload identifier.
    pub workload: FirstPartyWorkload,
    /// Canonical crate/service name.
    pub name: &'static str,
    /// Primary GPU kernel families exercised by this workload.
    pub kernel_families: &'static [&'static str],
    /// Minimum backend feature bits required.
    pub required_features: u32,
    /// Default absolute numerical tolerance.
    pub default_atol: f32,
    /// Default relative numerical tolerance.
    pub default_rtol: f32,
}

impl WorkloadManifest {
    /// Validates that the workload manifest is non-empty and has valid tolerances.
    pub const fn validate(&self) -> Result<(), EcosystemError> {
        if self.name.is_empty() || self.kernel_families.is_empty() {
            return Err(EcosystemError::InvalidManifest {
                reason: "workload manifest contains empty required field",
            });
        }
        if !self.default_atol.is_finite()
            || !self.default_rtol.is_finite()
            || self.default_atol < 0.0
            || self.default_rtol < 0.0
        {
            return Err(EcosystemError::InvalidTolerance {
                reason: "workload tolerance must be finite and non-negative",
            });
        }
        Ok(())
    }
}

const VOICEBOX_KERNELS: &[&str] = &["conv1d", "mel_spectrogram", "attention_fp16"];
const CALIBRE_KERNELS: &[&str] = &["embedding_gemm", "cosine_topk", "layout_conv2d"];
const STUDIO_KERNELS: &[&str] = &["color_lut_3d", "compositor_blend", "denoise_fft"];
const LLM_ROUTER_KERNELS: &[&str] = &["paged_kv_attention", "rmsnorm", "rope_apply", "matmul_q8"];

/// Returns the default conformance manifests for all 4 first-party workloads.
#[must_use]
pub const fn default_workload_manifests() -> [WorkloadManifest; FIRST_PARTY_WORKLOAD_COUNT] {
    [
        WorkloadManifest {
            workload: FirstPartyWorkload::VoiceboxRs,
            name: "voicebox-rs",
            kernel_families: VOICEBOX_KERNELS,
            required_features: BackendFeature::COMPUTE_SHADER
                | BackendFeature::FP16
                | BackendFeature::SUBGROUP_OPS,
            default_atol: 1e-2,
            default_rtol: 1e-2,
        },
        WorkloadManifest {
            workload: FirstPartyWorkload::CalibreRs,
            name: "calibre-rs",
            kernel_families: CALIBRE_KERNELS,
            required_features: BackendFeature::COMPUTE_SHADER
                | BackendFeature::FP16
                | BackendFeature::BUFFER_DEVICE_ADDRESS,
            default_atol: 1e-3,
            default_rtol: 1e-3,
        },
        WorkloadManifest {
            workload: FirstPartyWorkload::ElysianStudio,
            name: "elysian-studio",
            kernel_families: STUDIO_KERNELS,
            required_features: BackendFeature::COMPUTE_SHADER
                | BackendFeature::SUBGROUP_OPS
                | BackendFeature::TIMELINE_SEMAPHORE,
            default_atol: 1e-3,
            default_rtol: 1e-3,
        },
        WorkloadManifest {
            workload: FirstPartyWorkload::ElysianLlmRouter,
            name: "elysian-llm-router",
            kernel_families: LLM_ROUTER_KERNELS,
            required_features: BackendFeature::COMPUTE_SHADER
                | BackendFeature::FP16
                | BackendFeature::INT8_DOT
                | BackendFeature::SUBGROUP_OPS
                | BackendFeature::BUFFER_DEVICE_ADDRESS
                | BackendFeature::TIMELINE_SEMAPHORE,
            default_atol: 1e-2,
            default_rtol: 1e-2,
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cuda_samples_matrix_valid_and_ordered() {
        let matrix = default_cuda_samples_matrix();
        for (idx, spec) in matrix.iter().enumerate() {
            assert_eq!(spec.category.index(), idx);
            assert!(spec.validate().is_ok());
            assert!(spec.ctest_regex.starts_with('^'));
            assert!(spec.ctest_regex.contains(spec.category.dir_name()));
        }
    }

    #[test]
    fn framework_and_workload_manifests_valid() {
        for manifest in default_framework_manifests() {
            assert!(manifest.validate().is_ok());
        }
        let workloads = default_workload_manifests();
        let names: Vec<&str> = workloads.iter().map(|w| w.name).collect();
        assert_eq!(
            names,
            vec![
                "voicebox-rs",
                "calibre-rs",
                "elysian-studio",
                "elysian-llm-router"
            ]
        );
        for manifest in workloads {
            assert!(manifest.validate().is_ok());
        }
    }
}
