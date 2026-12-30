//! Versioned ABI/SONAME/dispatch contract table for the 8 CUDA math/ML
//! libraries and a lock-free packed `AtomicU64` dispatch ledger.

#[cfg(not(all(test, loom)))]
use core::sync::atomic::{AtomicU64, Ordering};
#[cfg(all(test, loom))]
use loom::sync::atomic::{AtomicU64, Ordering};

/// Total number of CUDA math/ML libraries modeled.
pub const ML_LIBRARY_COUNT: usize = 8;

/// Default reported CUDA math/ML API version (`13.5` encoded as `13050`).
pub const DEFAULT_CUDA_ML_API_VERSION: u32 = 13050;

/// Bit width of each counter lane inside the packed `AtomicU64` ledger word.
pub const LEDGER_COUNTER_BITS: u64 = 20;

/// Maximum value representable in a single 20-bit counter lane (`(1 << 20) - 1`).
pub const LEDGER_COUNTER_MAX: u64 = 1048575;

/// Bit position of the absorbing finalize latch inside the packed ledger word.
pub const LEDGER_FINALIZED_SHIFT: u64 = 63;

const LANE_MASK: u64 = LEDGER_COUNTER_MAX;
const FINALIZED_BIT: u64 = 1u64 << LEDGER_FINALIZED_SHIFT;

/// Identifier for one of the 8 CUDA math/ML libraries.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MlLibraryKind {
    /// `libcublas` dense linear algebra.
    Cublas,
    /// `libcublasLt` lightweight descriptor-driven GEMM.
    CublasLt,
    /// `libcudnn` deep neural network primitives.
    Cudnn,
    /// `libcufft` fast Fourier transforms.
    Cufft,
    /// `libcurand` random number generation.
    Curand,
    /// `libcusparse` sparse linear algebra.
    Cusparse,
    /// `libcusolver` dense factorizations and SVD.
    Cusolver,
    /// `libnvrtc` runtime CUDA/PTX compilation bridge.
    Nvrtc,
}

impl MlLibraryKind {
    /// Canonical ordered list of all 8 libraries.
    pub const ALL: [Self; ML_LIBRARY_COUNT] = [
        Self::Cublas,
        Self::CublasLt,
        Self::Cudnn,
        Self::Cufft,
        Self::Curand,
        Self::Cusparse,
        Self::Cusolver,
        Self::Nvrtc,
    ];

    /// Dense array index in `0..ML_LIBRARY_COUNT`.
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::Cublas => 0,
            Self::CublasLt => 1,
            Self::Cudnn => 2,
            Self::Cufft => 3,
            Self::Curand => 4,
            Self::Cusparse => 5,
            Self::Cusolver => 6,
            Self::Nvrtc => 7,
        }
    }
}

/// Versioned ABI and SONAME contract for a single clean-room library shim.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MlLibraryContract {
    /// Library identifier.
    pub kind: MlLibraryKind,
    /// Short library name without version suffix.
    pub name: &'static str,
    /// CUDA 12.x compatible SONAME.
    pub soname_cuda12: &'static str,
    /// CUDA 13.x compatible SONAME.
    pub soname_cuda13: &'static str,
    /// Reported semantic API version encoded as `MMmmpp`.
    pub api_version: u32,
    /// True when the library benefits from `VK_KHR_cooperative_matrix`.
    pub uses_coop_matrix: bool,
    /// Representative exported ABI entry points.
    pub entry_points: &'static [&'static str],
}

const CUBLAS_EXPORTS: &[&str] = &[
    "cublasCreate_v2",
    "cublasDestroy_v2",
    "cublasGetVersion_v2",
    "cublasSgemm_v2",
    "cublasHgemm",
    "cublasGemmEx",
    "cublasGemmStridedBatchedEx",
];
const CUBLASLT_EXPORTS: &[&str] = &[
    "cublasLtCreate",
    "cublasLtDestroy",
    "cublasLtMatmul",
    "cublasLtMatmulDescCreate",
    "cublasLtMatrixLayoutCreate",
];
const CUDNN_EXPORTS: &[&str] = &[
    "cudnnCreate",
    "cudnnDestroy",
    "cudnnConvolutionForward",
    "cudnnSoftmaxForward",
    "cudnnPoolingForward",
    "cudnnActivationForward",
    "cudnnNormalizationForwardInference",
];
const CUFFT_EXPORTS: &[&str] = &[
    "cufftPlan1d",
    "cufftPlan2d",
    "cufftPlan3d",
    "cufftExecC2C",
    "cufftExecR2C",
    "cufftExecC2R",
    "cufftDestroy",
];
const CURAND_EXPORTS: &[&str] = &[
    "curandCreateGenerator",
    "curandDestroyGenerator",
    "curandSetPseudoRandomGeneratorSeed",
    "curandGenerate",
    "curandGenerateUniform",
    "curandGenerateNormal",
];
const CUSPARSE_EXPORTS: &[&str] = &[
    "cusparseCreate",
    "cusparseDestroy",
    "cusparseCreateCsr",
    "cusparseSpMV",
    "cusparseSpMV_bufferSize",
];
const CUSOLVER_EXPORTS: &[&str] = &[
    "cusolverDnCreate",
    "cusolverDnDestroy",
    "cusolverDnSgetrf",
    "cusolverDnSpotrf",
    "cusolverDnSgeqrf",
    "cusolverDnSgesvd",
];
const NVRTC_EXPORTS: &[&str] = &[
    "nvrtcVersion",
    "nvrtcCreateProgram",
    "nvrtcCompileProgram",
    "nvrtcGetPTX",
    "nvrtcGetProgramLog",
    "nvrtcDestroyProgram",
];

/// Returns the ABI contract for one library kind.
#[must_use]
pub const fn library_contract(kind: MlLibraryKind) -> MlLibraryContract {
    match kind {
        MlLibraryKind::Cublas => MlLibraryContract {
            kind,
            name: "libcublas",
            soname_cuda12: "libcublas.so.12",
            soname_cuda13: "libcublas.so.13",
            api_version: DEFAULT_CUDA_ML_API_VERSION,
            uses_coop_matrix: true,
            entry_points: CUBLAS_EXPORTS,
        },
        MlLibraryKind::CublasLt => MlLibraryContract {
            kind,
            name: "libcublasLt",
            soname_cuda12: "libcublasLt.so.12",
            soname_cuda13: "libcublasLt.so.13",
            api_version: DEFAULT_CUDA_ML_API_VERSION,
            uses_coop_matrix: true,
            entry_points: CUBLASLT_EXPORTS,
        },
        MlLibraryKind::Cudnn => MlLibraryContract {
            kind,
            name: "libcudnn",
            soname_cuda12: "libcudnn.so.9",
            soname_cuda13: "libcudnn.so.9",
            api_version: DEFAULT_CUDA_ML_API_VERSION,
            uses_coop_matrix: true,
            entry_points: CUDNN_EXPORTS,
        },
        MlLibraryKind::Cufft => MlLibraryContract {
            kind,
            name: "libcufft",
            soname_cuda12: "libcufft.so.11",
            soname_cuda13: "libcufft.so.12",
            api_version: DEFAULT_CUDA_ML_API_VERSION,
            uses_coop_matrix: false,
            entry_points: CUFFT_EXPORTS,
        },
        MlLibraryKind::Curand => MlLibraryContract {
            kind,
            name: "libcurand",
            soname_cuda12: "libcurand.so.10",
            soname_cuda13: "libcurand.so.10",
            api_version: DEFAULT_CUDA_ML_API_VERSION,
            uses_coop_matrix: false,
            entry_points: CURAND_EXPORTS,
        },
        MlLibraryKind::Cusparse => MlLibraryContract {
            kind,
            name: "libcusparse",
            soname_cuda12: "libcusparse.so.12",
            soname_cuda13: "libcusparse.so.12",
            api_version: DEFAULT_CUDA_ML_API_VERSION,
            uses_coop_matrix: false,
            entry_points: CUSPARSE_EXPORTS,
        },
        MlLibraryKind::Cusolver => MlLibraryContract {
            kind,
            name: "libcusolver",
            soname_cuda12: "libcusolver.so.11",
            soname_cuda13: "libcusolver.so.12",
            api_version: DEFAULT_CUDA_ML_API_VERSION,
            uses_coop_matrix: true,
            entry_points: CUSOLVER_EXPORTS,
        },
        MlLibraryKind::Nvrtc => MlLibraryContract {
            kind,
            name: "libnvrtc",
            soname_cuda12: "libnvrtc.so.12",
            soname_cuda13: "libnvrtc.so.13",
            api_version: DEFAULT_CUDA_ML_API_VERSION,
            uses_coop_matrix: false,
            entry_points: NVRTC_EXPORTS,
        },
    }
}

/// Returns the complete ordered catalog of all 8 library contracts.
#[must_use]
pub const fn default_library_catalog() -> [MlLibraryContract; ML_LIBRARY_COUNT] {
    [
        library_contract(MlLibraryKind::Cublas),
        library_contract(MlLibraryKind::CublasLt),
        library_contract(MlLibraryKind::Cudnn),
        library_contract(MlLibraryKind::Cufft),
        library_contract(MlLibraryKind::Curand),
        library_contract(MlLibraryKind::Cusparse),
        library_contract(MlLibraryKind::Cusolver),
        library_contract(MlLibraryKind::Nvrtc),
    ]
}

/// Snapshot of a [`MlDispatchLedger`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MlLedgerSnapshot {
    /// Count of cooperative-matrix dispatches.
    pub coop_mat_dispatches: u64,
    /// Count of fallback compute/CPU dispatches.
    pub fallback_dispatches: u64,
    /// Count of failed dispatches.
    pub errors: u64,
    /// True once `finalize()` has latched the ledger.
    pub finalized: bool,
}

impl MlLedgerSnapshot {
    /// Total accepted events across all three lanes.
    #[must_use]
    pub const fn total(&self) -> u64 {
        self.coop_mat_dispatches + self.fallback_dispatches + self.errors
    }
}

/// Packs three 20-bit counters and the finalized flag into a single `u64` word.
#[must_use]
pub const fn pack_ml_ledger(coop: u64, fallback: u64, errors: u64, finalized: bool) -> u64 {
    let word = (coop & LANE_MASK)
        | ((fallback & LANE_MASK) << LEDGER_COUNTER_BITS)
        | ((errors & LANE_MASK) << (LEDGER_COUNTER_BITS * 2));
    if finalized {
        word | FINALIZED_BIT
    } else {
        word
    }
}

/// Unpacks a raw `u64` ledger state word into a [`MlLedgerSnapshot`].
#[must_use]
pub const fn unpack_ml_ledger(raw: u64) -> MlLedgerSnapshot {
    MlLedgerSnapshot {
        coop_mat_dispatches: raw & LANE_MASK,
        fallback_dispatches: (raw >> LEDGER_COUNTER_BITS) & LANE_MASK,
        errors: (raw >> (LEDGER_COUNTER_BITS * 2)) & LANE_MASK,
        finalized: (raw & FINALIZED_BIT) != 0,
    }
}

/// Pure single-step increment on lane `0` (coop-mat), `1` (fallback), or `2` (error).
#[must_use]
pub const fn ml_ledger_step(raw: u64, lane: u8) -> Option<u64> {
    if (raw & FINALIZED_BIT) != 0 || lane > 2 {
        return None;
    }
    let shift = (lane as u64) * LEDGER_COUNTER_BITS;
    let cur = (raw >> shift) & LANE_MASK;
    if cur >= LEDGER_COUNTER_MAX {
        return None;
    }
    Some(raw + (1u64 << shift))
}

/// Lock-free single-word dispatch ledger with an absorbing finalize latch.
#[derive(Debug)]
pub struct MlDispatchLedger {
    state: AtomicU64,
}

impl Default for MlDispatchLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl MlDispatchLedger {
    /// Creates an empty, unfinalized dispatch ledger.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: AtomicU64::new(0),
        }
    }

    fn record_lane(&self, lane: u8) -> bool {
        let mut cur = self.state.load(Ordering::Acquire);
        loop {
            let Some(next) = ml_ledger_step(cur, lane) else {
                return false;
            };
            match self
                .state
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(obs) => cur = obs,
            }
        }
    }

    /// Records a `VK_KHR_cooperative_matrix` dispatch.
    pub fn record_coop_mat(&self) -> bool {
        self.record_lane(0)
    }

    /// Records a fallback compute/CPU dispatch.
    pub fn record_fallback(&self) -> bool {
        self.record_lane(1)
    }

    /// Records a failed dispatch.
    pub fn record_error(&self) -> bool {
        self.record_lane(2)
    }

    /// Latches the ledger into the finalized state and returns the frozen snapshot.
    pub fn finalize(&self) -> MlLedgerSnapshot {
        let prev = self.state.fetch_or(FINALIZED_BIT, Ordering::AcqRel);
        unpack_ml_ledger(prev | FINALIZED_BIT)
    }

    /// Returns a consistent snapshot of all counters and the finalize flag.
    #[must_use]
    pub fn snapshot(&self) -> MlLedgerSnapshot {
        unpack_ml_ledger(self.state.load(Ordering::Acquire))
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn catalog_complete_and_unique() {
        let catalog = default_library_catalog();
        for (idx, contract) in catalog.iter().enumerate() {
            assert_eq!(contract.kind.index(), idx);
            assert!(!contract.name.is_empty());
            assert!(!contract.soname_cuda12.is_empty());
            assert!(!contract.soname_cuda13.is_empty());
            assert!(!contract.entry_points.is_empty());
        }
    }

    #[test]
    fn ledger_pack_step_and_finalize() {
        let raw = pack_ml_ledger(4, 2, 1, false);
        let snap = unpack_ml_ledger(raw);
        assert_eq!(snap.coop_mat_dispatches, 4);
        assert_eq!(snap.fallback_dispatches, 2);
        assert_eq!(snap.errors, 1);
        assert_eq!(snap.total(), 7);
        assert!(!snap.finalized);

        let next = ml_ledger_step(raw, 1).unwrap();
        assert_eq!(unpack_ml_ledger(next).fallback_dispatches, 3);
        assert!(ml_ledger_step(raw, 3).is_none());

        let ledger = MlDispatchLedger::new();
        assert!(ledger.record_coop_mat());
        assert!(ledger.record_fallback());
        assert!(ledger.record_error());
        let frozen = ledger.finalize();
        assert!(frozen.finalized);
        assert_eq!(frozen.total(), 3);
        assert!(!ledger.record_coop_mat());
        assert_eq!(ledger.snapshot(), frozen);
    }
}
