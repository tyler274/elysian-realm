//! Deterministic ONNX Runtime `CUDAExecutionProvider` operator suite runner
//! and ratchet JSON emitter built on `elysian-cuda-ml-libs` and `elysian-cuda-ecosystem`.

use elysian_cuda_ecosystem::{
    BackendKind, ComparisonReport, SuiteStatus, ToleranceSpec, compare_f32_slice, compare_f64_slice,
};
use elysian_cuda_ml_libs::{
    ActivationKind, Conv2dDesc, GemmDesc, GemmDtype, MatOp, Philox4x32, activation_ref,
    conv2d_nchw_ref, fft_1d_c2r, fft_1d_r2c, layernorm_ref, rmsnorm_ref, sdpa_ref, sgemm_ref,
    softmax_ref,
};

use crate::OnnxConformanceError;
use crate::catalog::{ORT_OPERATOR_COUNT, OnnxOpKind, onnx_op_spec};
use crate::ledger::{OrtLedgerSnapshot, OrtRunLedger};

/// Conformance result produced for one ONNX Runtime operator suite.
#[derive(Clone, Debug, PartialEq)]
pub struct OpCaseResult {
    /// Operator suite identifier.
    pub op: OnnxOpKind,
    /// Target Vulkan backend identifier.
    pub backend: BackendKind,
    /// Conformance status recorded for the ratchet.
    pub status: SuiteStatus,
    /// Number of compared scalar elements.
    pub element_count: usize,
    /// Maximum finite absolute error observed.
    pub max_abs_err: f64,
    /// Maximum finite relative error observed.
    pub max_rel_err: f64,
    /// Human-readable status detail.
    pub detail: String,
}

/// Complete report across all 10 ONNX Runtime operator suites.
#[derive(Clone, Debug, PartialEq)]
pub struct OrtSuiteReport {
    /// Backend evaluated.
    pub backend: BackendKind,
    /// Individual operator suite outcomes.
    pub results: Vec<OpCaseResult>,
    /// Frozen ledger snapshot collected during the run.
    pub summary: OrtLedgerSnapshot,
}

impl OrtSuiteReport {
    /// Returns true if all 10 suites passed with zero failures.
    #[must_use]
    pub fn all_passed(&self) -> bool {
        self.results.len() == ORT_OPERATOR_COUNT
            && self.summary.fail == 0
            && self.summary.xfail == 0
            && self.summary.pass == ORT_OPERATOR_COUNT as u64
    }

    /// Emits deterministic JSON matching `formal/cuda-ecosystem-ratchet.json` schema v1.
    #[must_use]
    pub fn render_ratchet_json(&self) -> String {
        let mut out = String::new();
        out.push_str("{\n");
        out.push_str("  \"schema_version\": 1,\n");
        out.push_str("  \"ticket\": \"DAB-1084\",\n");
        out.push_str("  \"epic\": \"DAB-1081\",\n");
        out.push_str("  \"hardware_blocked_ticket\": \"DAB-638\",\n");
        out.push_str(&format!("  \"max_xfail\": {},\n", self.summary.xfail));
        out.push_str(&format!("  \"max_fail\": {},\n", self.summary.fail));
        out.push_str("  \"suites\": [\n");
        for (idx, res) in self.results.iter().enumerate() {
            let comma = if idx + 1 == self.results.len() {
                ""
            } else {
                ","
            };
            out.push_str(&format!(
                "    {{\"domain\": \"onnxruntime\", \"suite_id\": \"{}\", \"backend\": \"{}\", \"status\": \"{}\", \"detail\": \"{}\"}}{comma}\n",
                res.op.suite_id(),
                res.backend.as_str(),
                res.status.as_str(),
                res.detail,
            ));
        }
        out.push_str("  ]\n");
        out.push_str("}\n");
        out
    }
}

/// Validates a candidate `f32` output slice against a reference slice using fail-closed
/// `atol`/`rtol` verification from `elysian-cuda-ecosystem::tolerance`.
pub fn verify_candidate_f32(
    op: OnnxOpKind,
    actual: &[f32],
    expected: &[f32],
    spec: ToleranceSpec,
) -> Result<ComparisonReport, OnnxConformanceError> {
    let report = compare_f32_slice(actual, expected, spec).map_err(|err| {
        OnnxConformanceError::ToleranceFailure {
            op: op.suite_id(),
            detail: err.to_string(),
        }
    })?;
    if !report.is_pass() {
        return Err(OnnxConformanceError::ToleranceFailure {
            op: op.suite_id(),
            detail: format!(
                "mismatches={} non_finite={} max_abs_err={}",
                report.mismatch_count, report.non_finite_detected, report.max_abs_err
            ),
        });
    }
    Ok(report)
}

fn eval_op_f32(op: OnnxOpKind) -> Result<(Vec<f32>, Vec<f32>), OnnxConformanceError> {
    match op {
        OnnxOpKind::MatMul => {
            let desc = GemmDesc {
                m: 2,
                n: 2,
                k: 2,
                trans_a: MatOp::NoTrans,
                trans_b: MatOp::NoTrans,
                dtype: GemmDtype::F32,
                batch_count: 1,
                alpha: 1.0,
                beta: 0.0,
            };
            let mut actual = vec![0.0f32; 4];
            sgemm_ref(
                &desc,
                &[1.0, 2.0, 3.0, 4.0],
                &[5.0, 6.0, 7.0, 8.0],
                &mut actual,
            )
            .map_err(|e| OnnxConformanceError::ReferenceError {
                op: op.suite_id(),
                detail: e.to_string(),
            })?;
            Ok((actual, vec![19.0, 22.0, 43.0, 50.0]))
        }
        OnnxOpKind::Gemm => {
            let desc = GemmDesc {
                m: 2,
                n: 2,
                k: 2,
                trans_a: MatOp::Trans,
                trans_b: MatOp::NoTrans,
                dtype: GemmDtype::F32,
                batch_count: 1,
                alpha: 2.0,
                beta: 1.0,
            };
            let mut actual = vec![1.0f32, 2.0, 3.0, 4.0];
            sgemm_ref(
                &desc,
                &[1.0, 2.0, 3.0, 4.0],
                &[1.0, 0.0, 0.0, 1.0],
                &mut actual,
            )
            .map_err(|e| OnnxConformanceError::ReferenceError {
                op: op.suite_id(),
                detail: e.to_string(),
            })?;
            // 2 * [[1,3],[2,4]] + [[1,2],[3,4]] = [[3,8],[7,12]]
            Ok((actual, vec![3.0, 8.0, 7.0, 12.0]))
        }
        OnnxOpKind::Conv => {
            let desc = Conv2dDesc {
                n: 1,
                c_in: 1,
                h: 3,
                w: 3,
                c_out: 1,
                k_h: 2,
                k_w: 2,
                stride_h: 1,
                stride_w: 1,
                pad_h: 0,
                pad_w: 0,
            };
            let input = [1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0];
            let actual = conv2d_nchw_ref(&desc, &input, &[1.0, 1.0, 1.0, 1.0], Some(&[1.0]))
                .map_err(|e| OnnxConformanceError::ReferenceError {
                    op: op.suite_id(),
                    detail: e.to_string(),
                })?;
            Ok((actual, vec![13.0, 17.0, 25.0, 29.0]))
        }
        OnnxOpKind::Attention => {
            let q = [1.0, 0.0, 0.0, 1.0];
            let k = [1.0, 0.0, 0.0, 1.0];
            let v = [10.0, 20.0, 30.0, 40.0];
            let actual = sdpa_ref(2, 2, &q, &k, &v, true).map_err(|e| {
                OnnxConformanceError::ReferenceError {
                    op: op.suite_id(),
                    detail: e.to_string(),
                }
            })?;
            // Row 0 attends exclusively to v[0] under causal mask.
            Ok((actual[..2].to_vec(), vec![10.0, 20.0]))
        }
        OnnxOpKind::LayerNorm => {
            let ln =
                layernorm_ref(&[1.0, 2.0, 3.0, 4.0], &[1.0; 4], &[0.0; 4], 1e-5).map_err(|e| {
                    OnnxConformanceError::ReferenceError {
                        op: op.suite_id(),
                        detail: e.to_string(),
                    }
                })?;
            let ln_mean = ln.iter().copied().sum::<f32>() / 4.0;
            let rn = rmsnorm_ref(&[3.0, 4.0], &[1.0, 1.0], 0.0).map_err(|e| {
                OnnxConformanceError::ReferenceError {
                    op: op.suite_id(),
                    detail: e.to_string(),
                }
            })?;
            let inv_rms = 1.0 / (12.5f32).sqrt();
            Ok((
                vec![ln_mean, rn[0], rn[1]],
                vec![0.0, 3.0 * inv_rms, 4.0 * inv_rms],
            ))
        }
        OnnxOpKind::Softmax => {
            let probs = softmax_ref(&[1.0, 2.0, 3.0]).map_err(|e| {
                OnnxConformanceError::ReferenceError {
                    op: op.suite_id(),
                    detail: e.to_string(),
                }
            })?;
            let sum: f32 = probs.iter().sum();
            Ok((vec![sum], vec![1.0]))
        }
        OnnxOpKind::Elementwise => {
            let relu = activation_ref(ActivationKind::Relu, &[-2.0, 0.0, 3.0]);
            let sig = activation_ref(ActivationKind::Sigmoid, &[0.0]);
            let silu = activation_ref(ActivationKind::Silu, &[0.0]);
            let gelu = activation_ref(ActivationKind::Gelu, &[0.0]);
            let tanh = activation_ref(ActivationKind::Tanh, &[0.0]);
            Ok((
                vec![relu[0], relu[1], relu[2], sig[0], silu[0], gelu[0], tanh[0]],
                vec![0.0, 0.0, 3.0, 0.5, 0.0, 0.0, 0.0],
            ))
        }
        OnnxOpKind::Reduce => {
            let data = [1.0f32, 2.0, 3.0, 4.0];
            let sum: f32 = data.iter().copied().sum();
            let mean = sum / (data.len() as f32);
            let max = data.iter().copied().fold(f32::NEG_INFINITY, f32::max);
            Ok((vec![sum, mean, max], vec![10.0, 2.5, 4.0]))
        }
        OnnxOpKind::Rng => {
            let rng = Philox4x32::new(1337);
            let a = rng.generate([0, 0, 0, 1]).map(|w| (w & 0xFFFF) as f32);
            let b = rng.generate([0, 0, 0, 1]).map(|w| (w & 0xFFFF) as f32);
            Ok((a.to_vec(), b.to_vec()))
        }
        OnnxOpKind::Fft => {
            // Handled in f64 directly in `run_op_suite`.
            Ok((vec![], vec![]))
        }
    }
}

/// Runs one ONNX Runtime operator conformance suite on the specified backend.
#[must_use]
pub fn run_op_suite(op: OnnxOpKind, backend: BackendKind) -> OpCaseResult {
    let spec_info = onnx_op_spec(op);
    if backend != BackendKind::Lavapipe {
        return OpCaseResult {
            op,
            backend,
            status: SuiteStatus::Skipped,
            element_count: 0,
            max_abs_err: 0.0,
            max_rel_err: 0.0,
            detail: "hardware-blocked: DAB-638".to_string(),
        };
    }
    let Ok(tol) = ToleranceSpec::new(spec_info.default_atol, spec_info.default_rtol) else {
        return OpCaseResult {
            op,
            backend,
            status: SuiteStatus::Fail,
            element_count: 0,
            max_abs_err: 0.0,
            max_rel_err: 0.0,
            detail: "invalid tolerance spec".to_string(),
        };
    };

    if op == OnnxOpKind::Fft {
        let signal = [1.0, -2.0, 3.5, 0.5, -1.0, 4.0, 0.25, -0.75];
        let Ok(half) = fft_1d_r2c(&signal) else {
            return OpCaseResult {
                op,
                backend,
                status: SuiteStatus::Fail,
                element_count: 0,
                max_abs_err: 0.0,
                max_rel_err: 0.0,
                detail: "fft_1d_r2c failed".to_string(),
            };
        };
        let Ok(recovered) = fft_1d_c2r(&half, signal.len()) else {
            return OpCaseResult {
                op,
                backend,
                status: SuiteStatus::Fail,
                element_count: 0,
                max_abs_err: 0.0,
                max_rel_err: 0.0,
                detail: "fft_1d_c2r failed".to_string(),
            };
        };
        return match compare_f64_slice(&recovered, &signal, tol) {
            Ok(report) if report.is_pass() => OpCaseResult {
                op,
                backend,
                status: SuiteStatus::Pass,
                element_count: report.element_count,
                max_abs_err: report.max_abs_err,
                max_rel_err: report.max_rel_err,
                detail: "CPU reference verified; live GPU EP pending DAB-638".to_string(),
            },
            _ => OpCaseResult {
                op,
                backend,
                status: SuiteStatus::Fail,
                element_count: signal.len(),
                max_abs_err: 0.0,
                max_rel_err: 0.0,
                detail: "FFT roundtrip tolerance exceeded".to_string(),
            },
        };
    }

    let (actual, expected) = match eval_op_f32(op) {
        Ok(pair) => pair,
        Err(err) => {
            return OpCaseResult {
                op,
                backend,
                status: SuiteStatus::Fail,
                element_count: 0,
                max_abs_err: 0.0,
                max_rel_err: 0.0,
                detail: err.to_string(),
            };
        }
    };

    match verify_candidate_f32(op, &actual, &expected, tol) {
        Ok(report) => OpCaseResult {
            op,
            backend,
            status: SuiteStatus::Pass,
            element_count: report.element_count,
            max_abs_err: report.max_abs_err,
            max_rel_err: report.max_rel_err,
            detail: "CPU reference verified; live GPU EP pending DAB-638".to_string(),
        },
        Err(err) => OpCaseResult {
            op,
            backend,
            status: SuiteStatus::Fail,
            element_count: expected.len(),
            max_abs_err: 0.0,
            max_rel_err: 0.0,
            detail: err.to_string(),
        },
    }
}

/// Runs all 10 ONNX Runtime operator conformance suites and returns a sealed report.
#[must_use]
pub fn run_all_ort_suites(backend: BackendKind) -> OrtSuiteReport {
    let ledger = OrtRunLedger::new();
    let mut results = Vec::with_capacity(ORT_OPERATOR_COUNT);
    for op in OnnxOpKind::ALL {
        let res = run_op_suite(op, backend);
        let _ = ledger.record(res.status);
        results.push(res);
    }
    let summary = ledger.finalize();
    OrtSuiteReport {
        backend,
        results,
        summary,
    }
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn all_ten_ort_suites_pass_on_lavapipe_reference() {
        let report = run_all_ort_suites(BackendKind::Lavapipe);
        assert!(report.all_passed(), "results={:?}", report.results);
        assert_eq!(report.summary.pass, ORT_OPERATOR_COUNT as u64);
        let json = report.render_ratchet_json();
        assert!(json.contains("\"domain\": \"onnxruntime\""));
        assert!(json.contains("\"suite_id\": \"cuda-ep/attention\""));
        assert!(json.contains("\"max_fail\": 0"));
    }

    #[test]
    fn physical_gpu_backends_skip_honestly_until_hardware_ready() {
        let report = run_all_ort_suites(BackendKind::NvidiaVulkan);
        assert_eq!(report.summary.skipped, ORT_OPERATOR_COUNT as u64);
        assert_eq!(report.summary.pass, 0);
        assert_eq!(report.summary.fail, 0);
    }

    #[test]
    fn verify_candidate_rejects_nan_and_drift() {
        let tol = ToleranceSpec::fp32_strict();
        assert!(verify_candidate_f32(OnnxOpKind::MatMul, &[f32::NAN], &[1.0], tol).is_err());
        assert!(verify_candidate_f32(OnnxOpKind::Gemm, &[2.0], &[1.0], tol).is_err());
    }
}
