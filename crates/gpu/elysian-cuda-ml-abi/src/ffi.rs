//! Narrow `unsafe` `extern "C"` boundary shims for the 8 clean-room CUDA
//! math/ML libraries (`libcublas`, `libcublasLt`, `libcudnn`, `libcufft`,
//! `libcurand`, `libcusparse`, `libcusolver`, `libnvrtc`).
//!
//! Every exported function validates pointers and sizes fail-closed via
//! [`crate::boundary::validate_ptr_range`] and wraps execution in
//! `std::panic::catch_unwind` so no panic can unwind across the C ABI.

use core::mem::{align_of, size_of};
use core::slice;
use std::panic::{AssertUnwindSafe, catch_unwind};

use elysian_cuda_ml_libs::{
    ActivationKind, Complex64, CoopMatSupport, CsrMatrix, DEFAULT_CUDA_ML_API_VERSION, GemmDesc,
    GemmDtype, GemmPipeline, MatOp, NvrtcCompileOptions, Philox4x32, activation_ref,
    cholesky_factor_solve_ref, compile_ptx_bridge, csr_spmv_ref, fft_1d_c64, hgemm_ref,
    i8_gemm_ref, lu_factor_solve_ref, rmsnorm_ref, select_gemm_pipeline, sgemm_ref, softmax_ref,
};

#[cfg(not(all(test, loom)))]
use crate::boundary::AbiCallLedger;
use crate::boundary::{
    AbiLedgerSnapshot, ElysianAbiStatus, library_soname_cstr, map_ml_error, validate_ptr_range,
};

#[cfg(not(all(test, loom)))]
static GLOBAL_LEDGER: AbiCallLedger = AbiCallLedger::new();

#[inline]
fn record_global(status: ElysianAbiStatus) {
    #[cfg(not(all(test, loom)))]
    {
        let _ = GLOBAL_LEDGER.record_status(status);
    }
    #[cfg(all(test, loom))]
    {
        let _ = status;
    }
}

fn guard_abi(f: impl FnOnce() -> ElysianAbiStatus) -> i32 {
    let status = match catch_unwind(AssertUnwindSafe(f)) {
        Ok(st) => st,
        Err(_) => ElysianAbiStatus::PanicCaught,
    };
    record_global(status);
    status as i32
}

/// SAFETY: caller guarantees `ptr` (when valid per `validate_ptr_range`) points
/// to at least `len` initialized elements of `T` for the duration of `'a`.
unsafe fn slice_from_raw_checked<'a, T>(
    ptr: *const T,
    len: usize,
) -> Result<&'a [T], ElysianAbiStatus> {
    let _bytes = validate_ptr_range(ptr.addr(), len, size_of::<T>(), align_of::<T>())?;
    if len == 0 {
        return Ok(&[]);
    }
    // SAFETY: `ptr` is non-null, properly aligned, and byte_len fits without overflow.
    Ok(unsafe { slice::from_raw_parts(ptr, len) })
}

/// SAFETY: caller guarantees `ptr` (when valid per `validate_ptr_range`) points
/// to at least `len` uniquely owned writable elements of `T` for `'a`.
unsafe fn slice_from_raw_mut_checked<'a, T>(
    ptr: *mut T,
    len: usize,
) -> Result<&'a mut [T], ElysianAbiStatus> {
    let _bytes = validate_ptr_range(ptr.addr(), len, size_of::<T>(), align_of::<T>())?;
    if len == 0 {
        return Ok(&mut []);
    }
    // SAFETY: `ptr` is non-null, properly aligned, and byte_len fits without overflow.
    Ok(unsafe { slice::from_raw_parts_mut(ptr, len) })
}

fn write_out_version(out_version: *mut u32) -> ElysianAbiStatus {
    // SAFETY: caller provides a writable `u32` pointer; validated fail-closed below.
    let Ok(slot) = (unsafe { slice_from_raw_mut_checked(out_version, 1) }) else {
        return ElysianAbiStatus::NullPointer;
    };
    slot[0] = DEFAULT_CUDA_ML_API_VERSION;
    ElysianAbiStatus::Ok
}

// ============================================================================
// Metadata & ledger exports
// ============================================================================

/// Writes the static SONAME bytes (not NUL-terminated) length and pointer for `(lib_id, cuda_major)`.
///
/// # Safety
/// `out_ptr` and `out_len` must be valid writable pointers when non-null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn elysian_ml_abi_soname(
    lib_id: u32,
    cuda_major: u32,
    out_ptr: *mut *const u8,
    out_len: *mut usize,
) -> i32 {
    guard_abi(|| {
        let Some(soname) = library_soname_cstr(lib_id, cuda_major) else {
            return ElysianAbiStatus::Unsupported;
        };
        // SAFETY: validated non-null and aligned single-element writes.
        let Ok(ptr_slot) = (unsafe { slice_from_raw_mut_checked(out_ptr, 1) }) else {
            return ElysianAbiStatus::NullPointer;
        };
        // SAFETY: validated non-null and aligned single-element write.
        let Ok(len_slot) = (unsafe { slice_from_raw_mut_checked(out_len, 1) }) else {
            return ElysianAbiStatus::NullPointer;
        };
        ptr_slot[0] = soname.as_ptr();
        len_slot[0] = soname.len();
        ElysianAbiStatus::Ok
    })
}

/// Copies the current global ABI call ledger snapshot into `out_snapshot`.
///
/// # Safety
/// `out_snapshot` must point to a valid writable [`AbiLedgerSnapshot`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn elysian_ml_abi_dispatch_snapshot(
    out_snapshot: *mut AbiLedgerSnapshot,
) -> i32 {
    guard_abi(|| {
        // SAFETY: validated single-element write.
        let Ok(slot) = (unsafe { slice_from_raw_mut_checked(out_snapshot, 1) }) else {
            return ElysianAbiStatus::NullPointer;
        };
        #[cfg(not(all(test, loom)))]
        {
            slot[0] = GLOBAL_LEDGER.snapshot();
        }
        #[cfg(all(test, loom))]
        {
            slot[0] = AbiLedgerSnapshot::default();
        }
        ElysianAbiStatus::Ok
    })
}

// ============================================================================
// 1. libcublas
// ============================================================================

/// Returns the reported `libcublas` API version.
#[unsafe(no_mangle)]
pub extern "C" fn elysian_cublas_get_version(out_version: *mut u32) -> i32 {
    guard_abi(|| write_out_version(out_version))
}

/// Row-major SGEMM (`C = alpha * A * B + beta * C`).
///
/// # Safety
/// `a` (`m*k`), `b` (`k*n`), and `c` (`m*n`) must be valid for their declared spans.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn elysian_cublas_sgemm(
    m: u32,
    n: u32,
    k: u32,
    alpha: f32,
    a: *const f32,
    b: *const f32,
    beta: f32,
    c: *mut f32,
) -> i32 {
    guard_abi(|| {
        let Some(a_len) = (m as usize).checked_mul(k as usize) else {
            return ElysianAbiStatus::Overflow;
        };
        let Some(b_len) = (k as usize).checked_mul(n as usize) else {
            return ElysianAbiStatus::Overflow;
        };
        let Some(c_len) = (m as usize).checked_mul(n as usize) else {
            return ElysianAbiStatus::Overflow;
        };
        // SAFETY: validated non-null, aligned, and bounded spans.
        let a_sl = match unsafe { slice_from_raw_checked(a, a_len) } {
            Ok(s) => s,
            Err(e) => return e,
        };
        // SAFETY: `b` points to `b_len = k * n` readable `f32` elements (checked non-null/aligned).
        let b_sl = match unsafe { slice_from_raw_checked(b, b_len) } {
            Ok(s) => s,
            Err(e) => return e,
        };
        // SAFETY: `c` points to `c_len = m * n` uniquely writable `f32` elements.
        let c_sl = match unsafe { slice_from_raw_mut_checked(c, c_len) } {
            Ok(s) => s,
            Err(e) => return e,
        };
        let desc = GemmDesc {
            m,
            n,
            k,
            trans_a: MatOp::NoTrans,
            trans_b: MatOp::NoTrans,
            dtype: GemmDtype::F32,
            batch_count: 1,
            alpha,
            beta,
        };
        match sgemm_ref(&desc, a_sl, b_sl, c_sl) {
            Ok(()) => ElysianAbiStatus::Ok,
            Err(ref e) => map_ml_error(e),
        }
    })
}

/// Row-major HGEMM (`f16` inputs as `u16`, `f32` accumulation/output).
///
/// # Safety
/// `a` (`m*k`), `b` (`k*n`), and `c` (`m*n`) must be valid for their declared spans.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn elysian_cublas_hgemm(
    m: u32,
    n: u32,
    k: u32,
    alpha: f32,
    a: *const u16,
    b: *const u16,
    beta: f32,
    c: *mut f32,
) -> i32 {
    guard_abi(|| {
        let (Some(a_len), Some(b_len), Some(c_len)) = (
            (m as usize).checked_mul(k as usize),
            (k as usize).checked_mul(n as usize),
            (m as usize).checked_mul(n as usize),
        ) else {
            return ElysianAbiStatus::Overflow;
        };
        // SAFETY: validated non-null, aligned, and bounded spans.
        let a_sl = match unsafe { slice_from_raw_checked(a, a_len) } {
            Ok(s) => s,
            Err(e) => return e,
        };
        // SAFETY: `b` points to `b_len = k * n` readable `u16` (`f16`) elements.
        let b_sl = match unsafe { slice_from_raw_checked(b, b_len) } {
            Ok(s) => s,
            Err(e) => return e,
        };
        // SAFETY: `c` points to `c_len = m * n` uniquely writable `f32` accumulator elements.
        let c_sl = match unsafe { slice_from_raw_mut_checked(c, c_len) } {
            Ok(s) => s,
            Err(e) => return e,
        };
        let desc = GemmDesc {
            m,
            n,
            k,
            trans_a: MatOp::NoTrans,
            trans_b: MatOp::NoTrans,
            dtype: GemmDtype::F16,
            batch_count: 1,
            alpha,
            beta,
        };
        match hgemm_ref(&desc, a_sl, b_sl, c_sl) {
            Ok(()) => ElysianAbiStatus::Ok,
            Err(ref e) => map_ml_error(e),
        }
    })
}

/// Row-major INT8 GEMM (`i8` inputs, exact `i32` output).
///
/// # Safety
/// `a` (`m*k`), `b` (`k*n`), and `c` (`m*n`) must be valid for their declared spans.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn elysian_cublas_i8_gemm(
    m: u32,
    n: u32,
    k: u32,
    a: *const i8,
    b: *const i8,
    c: *mut i32,
) -> i32 {
    guard_abi(|| {
        let (Some(a_len), Some(b_len), Some(c_len)) = (
            (m as usize).checked_mul(k as usize),
            (k as usize).checked_mul(n as usize),
            (m as usize).checked_mul(n as usize),
        ) else {
            return ElysianAbiStatus::Overflow;
        };
        // SAFETY: validated spans.
        let a_sl = match unsafe { slice_from_raw_checked(a, a_len) } {
            Ok(s) => s,
            Err(e) => return e,
        };
        // SAFETY: `b` points to `b_len = k * n` readable `i8` elements.
        let b_sl = match unsafe { slice_from_raw_checked(b, b_len) } {
            Ok(s) => s,
            Err(e) => return e,
        };
        // SAFETY: `c` points to `c_len = m * n` uniquely writable `i32` elements.
        let c_sl = match unsafe { slice_from_raw_mut_checked(c, c_len) } {
            Ok(s) => s,
            Err(e) => return e,
        };
        match i8_gemm_ref(m as usize, n as usize, k as usize, a_sl, b_sl, c_sl) {
            Ok(()) => ElysianAbiStatus::Ok,
            Err(ref e) => map_ml_error(e),
        }
    })
}

// ============================================================================
// 2. libcublasLt
// ============================================================================

/// Returns the reported `libcublasLt` API version.
#[unsafe(no_mangle)]
pub extern "C" fn elysian_cublaslt_get_version(out_version: *mut u32) -> i32 {
    guard_abi(|| write_out_version(out_version))
}

/// Selects cooperative-matrix (`1`) or tiled Vulkan compute fallback (`0`).
///
/// # Safety
/// `out_uses_coop_matrix` must be a valid writable `u8` pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn elysian_cublaslt_select_pipeline(
    m: u32,
    n: u32,
    k: u32,
    dtype_code: u32,
    has_f16_coop: u8,
    out_uses_coop_matrix: *mut u8,
) -> i32 {
    guard_abi(|| {
        let dtype = match dtype_code {
            0 => GemmDtype::F32,
            1 => GemmDtype::F16,
            2 => GemmDtype::Bf16,
            3 => GemmDtype::I8,
            _ => return ElysianAbiStatus::InvalidArgument,
        };
        // SAFETY: validated single-byte write.
        let Ok(out) = (unsafe { slice_from_raw_mut_checked(out_uses_coop_matrix, 1) }) else {
            return ElysianAbiStatus::NullPointer;
        };
        let desc = GemmDesc {
            m,
            n,
            k,
            trans_a: MatOp::NoTrans,
            trans_b: MatOp::NoTrans,
            dtype,
            batch_count: 1,
            alpha: 1.0,
            beta: 0.0,
        };
        let support = CoopMatSupport {
            f16_f32_16x16x16: has_f16_coop != 0,
            ..CoopMatSupport::default()
        };
        match select_gemm_pipeline(&desc, support) {
            Ok(GemmPipeline::CooperativeMatrix(_)) => {
                out[0] = 1;
                ElysianAbiStatus::Ok
            }
            Ok(GemmPipeline::VulkanComputeTiled) => {
                out[0] = 0;
                ElysianAbiStatus::Ok
            }
            Err(ref e) => map_ml_error(e),
        }
    })
}

// ============================================================================
// 3. libcudnn
// ============================================================================

/// Returns the reported `libcudnn` API version.
#[unsafe(no_mangle)]
pub extern "C" fn elysian_cudnn_get_version(out_version: *mut u32) -> i32 {
    guard_abi(|| write_out_version(out_version))
}

/// Computes numerically stable softmax over `len` `f32` elements.
///
/// # Safety
/// `input` and `output` must be valid for `len` `f32` elements.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn elysian_cudnn_softmax_f32(
    input: *const f32,
    output: *mut f32,
    len: usize,
) -> i32 {
    guard_abi(|| {
        // SAFETY: validated spans.
        let inp = match unsafe { slice_from_raw_checked(input, len) } {
            Ok(s) => s,
            Err(e) => return e,
        };
        // SAFETY: `output` points to `len` uniquely writable `f32` elements for softmax results.
        let out = match unsafe { slice_from_raw_mut_checked(output, len) } {
            Ok(s) => s,
            Err(e) => return e,
        };
        match softmax_ref(inp) {
            Ok(res) => {
                out.copy_from_slice(&res);
                ElysianAbiStatus::Ok
            }
            Err(ref e) => map_ml_error(e),
        }
    })
}

/// Computes an elementwise activation (`0=ReLU, 1=GELU, 2=SiLU, 3=Sigmoid, 4=Tanh`).
///
/// # Safety
/// `input` and `output` must be valid for `len` `f32` elements.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn elysian_cudnn_activation_f32(
    kind_code: u32,
    input: *const f32,
    output: *mut f32,
    len: usize,
) -> i32 {
    guard_abi(|| {
        let kind = match kind_code {
            0 => ActivationKind::Relu,
            1 => ActivationKind::Gelu,
            2 => ActivationKind::Silu,
            3 => ActivationKind::Sigmoid,
            4 => ActivationKind::Tanh,
            _ => return ElysianAbiStatus::InvalidArgument,
        };
        // SAFETY: validated spans.
        let inp = match unsafe { slice_from_raw_checked(input, len) } {
            Ok(s) => s,
            Err(e) => return e,
        };
        // SAFETY: `output` points to `len` uniquely writable `f32` elements for activation results.
        let out = match unsafe { slice_from_raw_mut_checked(output, len) } {
            Ok(s) => s,
            Err(e) => return e,
        };
        let res = activation_ref(kind, inp);
        out.copy_from_slice(&res);
        ElysianAbiStatus::Ok
    })
}

/// Computes RMSNorm over `len` `f32` elements.
///
/// # Safety
/// `input`, `weight`, and `output` must be valid for `len` `f32` elements.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn elysian_cudnn_rmsnorm_f32(
    input: *const f32,
    weight: *const f32,
    output: *mut f32,
    len: usize,
    eps: f64,
) -> i32 {
    guard_abi(|| {
        // SAFETY: validated spans.
        let inp = match unsafe { slice_from_raw_checked(input, len) } {
            Ok(s) => s,
            Err(e) => return e,
        };
        // SAFETY: `weight` points to `len` readable `f32` scale weights.
        let w = match unsafe { slice_from_raw_checked(weight, len) } {
            Ok(s) => s,
            Err(e) => return e,
        };
        // SAFETY: `output` points to `len` uniquely writable `f32` elements for RMSNorm results.
        let out = match unsafe { slice_from_raw_mut_checked(output, len) } {
            Ok(s) => s,
            Err(e) => return e,
        };
        match rmsnorm_ref(inp, w, eps) {
            Ok(res) => {
                out.copy_from_slice(&res);
                ElysianAbiStatus::Ok
            }
            Err(ref e) => map_ml_error(e),
        }
    })
}

// ============================================================================
// 4. libcufft
// ============================================================================

/// Returns the reported `libcufft` API version.
#[unsafe(no_mangle)]
pub extern "C" fn elysian_cufft_get_version(out_version: *mut u32) -> i32 {
    guard_abi(|| write_out_version(out_version))
}

/// Executes a 1D complex-to-complex power-of-two FFT on interleaved `(re, im)` `f64` pairs.
///
/// # Safety
/// `input` and `output` must each hold `2 * n` valid `f64` elements.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn elysian_cufft_exec_c2c_1d(
    n: usize,
    inverse: u8,
    input: *const f64,
    output: *mut f64,
) -> i32 {
    guard_abi(|| {
        let Some(f64_len) = n.checked_mul(2) else {
            return ElysianAbiStatus::Overflow;
        };
        // SAFETY: validated spans.
        let inp = match unsafe { slice_from_raw_checked(input, f64_len) } {
            Ok(s) => s,
            Err(e) => return e,
        };
        // SAFETY: `output` points to `f64_len = 2 * n` uniquely writable interleaved `f64` slots.
        let out = match unsafe { slice_from_raw_mut_checked(output, f64_len) } {
            Ok(s) => s,
            Err(e) => return e,
        };
        let complex: Vec<Complex64> = inp
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| Complex64::new(c[0], c[1]))
            .collect();
        match fft_1d_c64(&complex, inverse != 0) {
            Ok(res) => {
                for (i, c) in res.into_iter().enumerate() {
                    out[i * 2] = c.re;
                    out[i * 2 + 1] = c.im;
                }
                ElysianAbiStatus::Ok
            }
            Err(ref e) => map_ml_error(e),
        }
    })
}

// ============================================================================
// 5. libcurand
// ============================================================================

/// Returns the reported `libcurand` API version.
#[unsafe(no_mangle)]
pub extern "C" fn elysian_curand_get_version(out_version: *mut u32) -> i32 {
    guard_abi(|| write_out_version(out_version))
}

/// Evaluates Philox-4x32-10 for `(seed, counter[4])` and writes 4 `u32` words.
///
/// # Safety
/// `counter` and `out_words` must point to 4 valid `u32` values.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn elysian_curand_generate_philox(
    seed: u64,
    counter: *const u32,
    out_words: *mut u32,
) -> i32 {
    guard_abi(|| {
        // SAFETY: validated 4-word spans.
        let ctr = match unsafe { slice_from_raw_checked(counter, 4) } {
            Ok(s) => s,
            Err(e) => return e,
        };
        // SAFETY: `out_words` points to 4 uniquely writable `u32` words for Philox output.
        let out = match unsafe { slice_from_raw_mut_checked(out_words, 4) } {
            Ok(s) => s,
            Err(e) => return e,
        };
        let rng = Philox4x32::new(seed);
        let words = rng.generate([ctr[0], ctr[1], ctr[2], ctr[3]]);
        out.copy_from_slice(&words);
        ElysianAbiStatus::Ok
    })
}

// ============================================================================
// 6. libcusparse
// ============================================================================

/// Returns the reported `libcusparse` API version.
#[unsafe(no_mangle)]
pub extern "C" fn elysian_cusparse_get_version(out_version: *mut u32) -> i32 {
    guard_abi(|| write_out_version(out_version))
}

/// Executes CSR SpMV (`y = alpha * A * x + beta * y`).
///
/// # Safety
/// All arrays must be valid for their declared lengths.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn elysian_cusparse_csr_spmv(
    rows: usize,
    cols: usize,
    nnz: usize,
    row_ptr: *const usize,
    col_idx: *const usize,
    values: *const f64,
    alpha: f64,
    x: *const f64,
    beta: f64,
    y: *mut f64,
) -> i32 {
    guard_abi(|| {
        let Some(rp_len) = rows.checked_add(1) else {
            return ElysianAbiStatus::Overflow;
        };
        // SAFETY: validated spans.
        let rp = match unsafe { slice_from_raw_checked(row_ptr, rp_len) } {
            Ok(s) => s,
            Err(e) => return e,
        };
        // SAFETY: `col_idx` points to `nnz` readable column indices.
        let ci = match unsafe { slice_from_raw_checked(col_idx, nnz) } {
            Ok(s) => s,
            Err(e) => return e,
        };
        // SAFETY: `values` points to `nnz` readable nonzero `f64` entries.
        let vals = match unsafe { slice_from_raw_checked(values, nnz) } {
            Ok(s) => s,
            Err(e) => return e,
        };
        // SAFETY: `x` points to `cols` readable `f64` vector entries.
        let x_sl = match unsafe { slice_from_raw_checked(x, cols) } {
            Ok(s) => s,
            Err(e) => return e,
        };
        // SAFETY: `y` points to `rows` uniquely writable `f64` output entries.
        let y_sl = match unsafe { slice_from_raw_mut_checked(y, rows) } {
            Ok(s) => s,
            Err(e) => return e,
        };
        let mat = CsrMatrix {
            rows,
            cols,
            row_ptr: rp.to_vec(),
            col_idx: ci.to_vec(),
            values: vals.to_vec(),
        };
        match csr_spmv_ref(&mat, alpha, x_sl, beta, y_sl) {
            Ok(()) => ElysianAbiStatus::Ok,
            Err(ref e) => map_ml_error(e),
        }
    })
}

// ============================================================================
// 7. libcusolver
// ============================================================================

/// Returns the reported `libcusolver` API version.
#[unsafe(no_mangle)]
pub extern "C" fn elysian_cusolver_get_version(out_version: *mut u32) -> i32 {
    guard_abi(|| write_out_version(out_version))
}

/// Solves dense `A * x = b` via LU factorization with partial pivoting.
///
/// # Safety
/// `a` (`n*n`), `b` (`n`), and `x_out` (`n`) must be valid for their spans.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn elysian_cusolver_lu_solve(
    n: usize,
    a: *const f64,
    b: *const f64,
    x_out: *mut f64,
) -> i32 {
    guard_abi(|| {
        let Some(a_len) = n.checked_mul(n) else {
            return ElysianAbiStatus::Overflow;
        };
        // SAFETY: validated spans.
        let a_sl = match unsafe { slice_from_raw_checked(a, a_len) } {
            Ok(s) => s,
            Err(e) => return e,
        };
        // SAFETY: `b` points to `n` readable RHS `f64` entries for LU solve.
        let b_sl = match unsafe { slice_from_raw_checked(b, n) } {
            Ok(s) => s,
            Err(e) => return e,
        };
        // SAFETY: `x_out` points to `n` uniquely writable `f64` solution entries for LU solve.
        let x_sl = match unsafe { slice_from_raw_mut_checked(x_out, n) } {
            Ok(s) => s,
            Err(e) => return e,
        };
        match lu_factor_solve_ref(n, a_sl, b_sl) {
            Ok(res) => {
                x_sl.copy_from_slice(&res);
                ElysianAbiStatus::Ok
            }
            Err(ref e) => map_ml_error(e),
        }
    })
}

/// Solves SPD `A * x = b` via Cholesky factorization.
///
/// # Safety
/// `a` (`n*n`), `b` (`n`), and `x_out` (`n`) must be valid for their spans.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn elysian_cusolver_cholesky_solve(
    n: usize,
    a: *const f64,
    b: *const f64,
    x_out: *mut f64,
) -> i32 {
    guard_abi(|| {
        let Some(a_len) = n.checked_mul(n) else {
            return ElysianAbiStatus::Overflow;
        };
        // SAFETY: validated spans.
        let a_sl = match unsafe { slice_from_raw_checked(a, a_len) } {
            Ok(s) => s,
            Err(e) => return e,
        };
        // SAFETY: `b` points to `n` readable RHS `f64` entries for Cholesky solve.
        let b_sl = match unsafe { slice_from_raw_checked(b, n) } {
            Ok(s) => s,
            Err(e) => return e,
        };
        // SAFETY: `x_out` points to `n` uniquely writable `f64` solution entries for Cholesky solve.
        let x_sl = match unsafe { slice_from_raw_mut_checked(x_out, n) } {
            Ok(s) => s,
            Err(e) => return e,
        };
        match cholesky_factor_solve_ref(n, a_sl, b_sl) {
            Ok(res) => {
                x_sl.copy_from_slice(&res);
                ElysianAbiStatus::Ok
            }
            Err(ref e) => map_ml_error(e),
        }
    })
}

// ============================================================================
// 8. libnvrtc
// ============================================================================

/// Returns the reported `libnvrtc` API version.
#[unsafe(no_mangle)]
pub extern "C" fn elysian_nvrtc_get_version(out_version: *mut u32) -> i32 {
    guard_abi(|| write_out_version(out_version))
}

/// Validates a UTF-8 PTX source buffer through the clean-room NVRTC bridge contract.
///
/// # Safety
/// `ptx_utf8` must hold `len` valid bytes and `out_entry_count` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn elysian_nvrtc_validate_ptx(
    ptx_utf8: *const u8,
    len: usize,
    out_entry_count: *mut u32,
) -> i32 {
    guard_abi(|| {
        // SAFETY: validated byte slice and output slot.
        let bytes = match unsafe { slice_from_raw_checked(ptx_utf8, len) } {
            Ok(s) => s,
            Err(e) => return e,
        };
        // SAFETY: `out_entry_count` points to one uniquely writable `u32` slot.
        let Ok(out) = (unsafe { slice_from_raw_mut_checked(out_entry_count, 1) }) else {
            return ElysianAbiStatus::NullPointer;
        };
        let Ok(text) = core::str::from_utf8(bytes) else {
            return ElysianAbiStatus::InvalidArgument;
        };
        match compile_ptx_bridge(text, &NvrtcCompileOptions::default()) {
            Ok(art) => {
                out[0] = art.entry_points.len() as u32;
                ElysianAbiStatus::Ok
            }
            Err(ref e) => map_ml_error(e),
        }
    })
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;
    use core::ptr;

    #[test]
    fn abi_exports_roundtrip_and_fail_closed() {
        let mut ver = 0u32;
        assert_eq!(elysian_cublas_get_version(&mut ver), 0);
        assert_eq!(ver, DEFAULT_CUDA_ML_API_VERSION);
        assert_eq!(
            elysian_cublas_get_version(ptr::null_mut()),
            ElysianAbiStatus::NullPointer as i32
        );

        let a = [1.0f32, 2.0, 3.0, 4.0];
        let b = [5.0f32, 6.0, 7.0, 8.0];
        let mut c = [0.0f32; 4];
        // SAFETY: stack arrays match 2x2 dimensions.
        let rc = unsafe {
            elysian_cublas_sgemm(2, 2, 2, 1.0, a.as_ptr(), b.as_ptr(), 0.0, c.as_mut_ptr())
        };
        assert_eq!(rc, 0);
        assert_eq!(c, [19.0, 22.0, 43.0, 50.0]);

        let mut words = [0u32; 4];
        let ctr = [0u32, 0, 0, 1];
        // SAFETY: stack arrays hold 4 words each.
        assert_eq!(
            unsafe { elysian_curand_generate_philox(42, ctr.as_ptr(), words.as_mut_ptr()) },
            0
        );
        assert_ne!(words, [0; 4]);

        let ptx = ".version 8.0\n.target sm_80\n.address_size 64\n.visible .entry k(.param .u64 a) { ret; }\n";
        let mut entries = 0u32;
        // SAFETY: valid UTF-8 byte buffer and writable slot.
        assert_eq!(
            unsafe { elysian_nvrtc_validate_ptx(ptx.as_ptr(), ptx.len(), &mut entries) },
            0
        );
        assert_eq!(entries, 1);

        let mut snap = AbiLedgerSnapshot::default();
        // SAFETY: valid writable snapshot slot.
        assert_eq!(unsafe { elysian_ml_abi_dispatch_snapshot(&mut snap) }, 0);
        assert!(snap.total() >= 4);
    }
}
