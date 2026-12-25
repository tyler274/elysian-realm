//! ONNX Runtime `CUDAExecutionProvider` operator conformance catalog.

/// Total number of ONNX Runtime operator suites covered.
pub const ORT_OPERATOR_COUNT: usize = 10;

/// Minimum ONNX opset version required across the catalog.
pub const ORT_MIN_OPSET: u32 = 13;

/// Operator suites validated by the `CUDAExecutionProvider` conformance harness.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum OnnxOpKind {
    /// Dense `MatMul` (`SGEMM` / `HGEMM` / `BF16` / `INT8`).
    MatMul,
    /// `Gemm` with scalar `alpha`, `beta`, and transpose flags.
    Gemm,
    /// 2D NCHW `Conv` with padding, stride, and bias.
    Conv,
    /// Scaled dot-product `Attention` with optional causal mask.
    Attention,
    /// `LayerNormalization` and `RMSNormalization`.
    LayerNorm,
    /// Numerically stable `Softmax`.
    Softmax,
    /// Elementwise activations (`ReLU`, `GELU`, `SiLU`, `Sigmoid`, `Tanh`).
    Elementwise,
    /// Tensor reductions (`Sum`, `Mean`, `Max`).
    Reduce,
    /// 1D real/complex `DFT`/`FFT` roundtrip and Parseval energy conservation.
    Fft,
    /// Deterministic `Philox` / `XORWOW` random generation.
    Rng,
}

impl OnnxOpKind {
    /// Canonical ordered list of all 10 operator suites.
    pub const ALL: [Self; ORT_OPERATOR_COUNT] = [
        Self::MatMul,
        Self::Gemm,
        Self::Conv,
        Self::Attention,
        Self::LayerNorm,
        Self::Softmax,
        Self::Elementwise,
        Self::Reduce,
        Self::Fft,
        Self::Rng,
    ];

    /// Dense array index in `0..ORT_OPERATOR_COUNT`.
    #[must_use]
    pub const fn index(self) -> usize {
        match self {
            Self::MatMul => 0,
            Self::Gemm => 1,
            Self::Conv => 2,
            Self::Attention => 3,
            Self::LayerNorm => 4,
            Self::Softmax => 5,
            Self::Elementwise => 6,
            Self::Reduce => 7,
            Self::Fft => 8,
            Self::Rng => 9,
        }
    }

    /// Stable suite identifier emitted in ratchet JSON reports.
    #[must_use]
    pub const fn suite_id(self) -> &'static str {
        match self {
            Self::MatMul => "cuda-ep/matmul",
            Self::Gemm => "cuda-ep/gemm",
            Self::Conv => "cuda-ep/conv",
            Self::Attention => "cuda-ep/attention",
            Self::LayerNorm => "cuda-ep/layernorm",
            Self::Softmax => "cuda-ep/softmax",
            Self::Elementwise => "cuda-ep/elementwise",
            Self::Reduce => "cuda-ep/reduce",
            Self::Fft => "cuda-ep/fft",
            Self::Rng => "cuda-ep/rng",
        }
    }
}

/// Static specification for one ONNX Runtime operator conformance suite.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct OpSuiteSpec {
    /// Operator kind.
    pub kind: OnnxOpKind,
    /// Canonical ONNX operator type string.
    pub onnx_op_type: &'static str,
    /// Minimum ONNX opset version.
    pub opset_min: u32,
    /// Default absolute numerical tolerance.
    pub default_atol: f64,
    /// Default relative numerical tolerance.
    pub default_rtol: f64,
    /// True when hardware cooperative-matrix acceleration applies.
    pub uses_coop_matrix: bool,
}

impl OpSuiteSpec {
    /// Returns true if the specification is well-formed.
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        !self.onnx_op_type.is_empty()
            && self.opset_min >= ORT_MIN_OPSET
            && self.default_atol.is_finite()
            && self.default_rtol.is_finite()
            && self.default_atol >= 0.0
            && self.default_rtol >= 0.0
    }
}

/// Returns the static specification for one [`OnnxOpKind`].
#[must_use]
pub const fn onnx_op_spec(kind: OnnxOpKind) -> OpSuiteSpec {
    match kind {
        OnnxOpKind::MatMul => OpSuiteSpec {
            kind,
            onnx_op_type: "MatMul",
            opset_min: 13,
            default_atol: 1e-5,
            default_rtol: 1e-5,
            uses_coop_matrix: true,
        },
        OnnxOpKind::Gemm => OpSuiteSpec {
            kind,
            onnx_op_type: "Gemm",
            opset_min: 13,
            default_atol: 1e-5,
            default_rtol: 1e-5,
            uses_coop_matrix: true,
        },
        OnnxOpKind::Conv => OpSuiteSpec {
            kind,
            onnx_op_type: "Conv",
            opset_min: 13,
            default_atol: 1e-5,
            default_rtol: 1e-5,
            uses_coop_matrix: true,
        },
        OnnxOpKind::Attention => OpSuiteSpec {
            kind,
            onnx_op_type: "Attention",
            opset_min: 14,
            default_atol: 1e-4,
            default_rtol: 1e-4,
            uses_coop_matrix: true,
        },
        OnnxOpKind::LayerNorm => OpSuiteSpec {
            kind,
            onnx_op_type: "LayerNormalization",
            opset_min: 17,
            default_atol: 1e-5,
            default_rtol: 1e-5,
            uses_coop_matrix: false,
        },
        OnnxOpKind::Softmax => OpSuiteSpec {
            kind,
            onnx_op_type: "Softmax",
            opset_min: 13,
            default_atol: 1e-5,
            default_rtol: 1e-5,
            uses_coop_matrix: false,
        },
        OnnxOpKind::Elementwise => OpSuiteSpec {
            kind,
            onnx_op_type: "Relu+Gelu+Silu",
            opset_min: 13,
            default_atol: 1e-5,
            default_rtol: 1e-5,
            uses_coop_matrix: false,
        },
        OnnxOpKind::Reduce => OpSuiteSpec {
            kind,
            onnx_op_type: "ReduceSum+ReduceMean+ReduceMax",
            opset_min: 13,
            default_atol: 1e-5,
            default_rtol: 1e-5,
            uses_coop_matrix: false,
        },
        OnnxOpKind::Fft => OpSuiteSpec {
            kind,
            onnx_op_type: "DFT",
            opset_min: 17,
            default_atol: 1e-9,
            default_rtol: 1e-9,
            uses_coop_matrix: false,
        },
        OnnxOpKind::Rng => OpSuiteSpec {
            kind,
            onnx_op_type: "RandomUniform",
            opset_min: 13,
            default_atol: 0.0,
            default_rtol: 0.0,
            uses_coop_matrix: false,
        },
    }
}

/// Returns the complete ordered catalog of all 10 operator suite specs.
#[must_use]
pub const fn default_onnx_op_catalog() -> [OpSuiteSpec; ORT_OPERATOR_COUNT] {
    [
        onnx_op_spec(OnnxOpKind::MatMul),
        onnx_op_spec(OnnxOpKind::Gemm),
        onnx_op_spec(OnnxOpKind::Conv),
        onnx_op_spec(OnnxOpKind::Attention),
        onnx_op_spec(OnnxOpKind::LayerNorm),
        onnx_op_spec(OnnxOpKind::Softmax),
        onnx_op_spec(OnnxOpKind::Elementwise),
        onnx_op_spec(OnnxOpKind::Reduce),
        onnx_op_spec(OnnxOpKind::Fft),
        onnx_op_spec(OnnxOpKind::Rng),
    ]
}
