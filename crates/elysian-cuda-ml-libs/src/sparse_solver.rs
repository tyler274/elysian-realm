//! Clean-room `libcusparse` (CSR SpMV) and `libcusolver` (dense LU, Cholesky,
//! Householder QR, and one-sided Jacobi SVD) CPU reference implementations.

use crate::MlLibError;

/// Compressed Sparse Row (CSR) matrix representation.
#[derive(Clone, Debug, PartialEq)]
pub struct CsrMatrix {
    /// Number of rows.
    pub rows: usize,
    /// Number of columns.
    pub cols: usize,
    /// Row pointer array of length `rows + 1`.
    pub row_ptr: Vec<usize>,
    /// Column indices of length `nnz`.
    pub col_idx: Vec<usize>,
    /// Non-zero scalar values of length `nnz`.
    pub values: Vec<f64>,
}

/// Fail-closed validation of CSR shape, monotonicity, and column index bounds.
pub fn validate_csr(mat: &CsrMatrix) -> Result<(), MlLibError> {
    if mat.rows == 0 || mat.cols == 0 {
        return Err(MlLibError::InvalidCsr {
            reason: "CSR rows and cols must be non-zero",
        });
    }
    if mat.row_ptr.len() != mat.rows + 1 {
        return Err(MlLibError::InvalidCsr {
            reason: "row_ptr length must equal rows + 1",
        });
    }
    if mat.col_idx.len() != mat.values.len() {
        return Err(MlLibError::InvalidCsr {
            reason: "col_idx and values lengths must match",
        });
    }
    if mat.row_ptr[0] != 0 || mat.row_ptr[mat.rows] != mat.values.len() {
        return Err(MlLibError::InvalidCsr {
            reason: "row_ptr must start at 0 and end at nnz",
        });
    }
    for w in mat.row_ptr.windows(2) {
        if w[1] < w[0] {
            return Err(MlLibError::InvalidCsr {
                reason: "row_ptr must be monotonically non-decreasing",
            });
        }
    }
    for &c in &mat.col_idx {
        if c >= mat.cols {
            return Err(MlLibError::InvalidCsr {
                reason: "col_idx out of bounds",
            });
        }
    }
    Ok(())
}

/// CSR sparse matrix-vector multiply: `y = alpha * A * x + beta * y`.
pub fn csr_spmv_ref(
    mat: &CsrMatrix,
    alpha: f64,
    x: &[f64],
    beta: f64,
    y: &mut [f64],
) -> Result<(), MlLibError> {
    validate_csr(mat)?;
    if x.len() < mat.cols {
        return Err(MlLibError::BufferLengthMismatch {
            actual: x.len(),
            expected: mat.cols,
        });
    }
    if y.len() < mat.rows {
        return Err(MlLibError::BufferLengthMismatch {
            actual: y.len(),
            expected: mat.rows,
        });
    }
    for r in 0..mat.rows {
        let mut acc = 0.0f64;
        for idx in mat.row_ptr[r]..mat.row_ptr[r + 1] {
            acc += mat.values[idx] * x[mat.col_idx[idx]];
        }
        y[r] = alpha * acc + beta * y[r];
    }
    Ok(())
}

fn check_square(n: usize, len: usize) -> Result<(), MlLibError> {
    if n == 0 {
        return Err(MlLibError::InvalidDimension {
            reason: "matrix dimension n must be non-zero",
        });
    }
    let expected = n.checked_mul(n).ok_or(MlLibError::Overflow {
        reason: "square matrix element count overflow",
    })?;
    if len != expected {
        return Err(MlLibError::BufferLengthMismatch {
            actual: len,
            expected,
        });
    }
    Ok(())
}

/// Solves `A * x = b` via dense LU factorization with partial pivoting.
pub fn lu_factor_solve_ref(n: usize, a: &[f64], b: &[f64]) -> Result<Vec<f64>, MlLibError> {
    check_square(n, a.len())?;
    if b.len() != n {
        return Err(MlLibError::BufferLengthMismatch {
            actual: b.len(),
            expected: n,
        });
    }
    let mut lu = a.to_vec();
    let mut rhs = b.to_vec();

    for k in 0..n {
        let mut pivot_row = k;
        let mut best = lu[k * n + k].abs();
        for r in (k + 1)..n {
            let v = lu[r * n + k].abs();
            if v > best {
                best = v;
                pivot_row = r;
            }
        }
        if best < 1e-12 || !best.is_finite() {
            return Err(MlLibError::NumericalFailure {
                reason: "matrix is singular or near-singular in LU",
            });
        }
        if pivot_row != k {
            for c in 0..n {
                lu.swap(k * n + c, pivot_row * n + c);
            }
            rhs.swap(k, pivot_row);
        }
        let diag = lu[k * n + k];
        for r in (k + 1)..n {
            let factor = lu[r * n + k] / diag;
            lu[r * n + k] = factor;
            for c in (k + 1)..n {
                lu[r * n + c] -= factor * lu[k * n + c];
            }
        }
    }

    // Forward substitution: L * y = P * b
    let mut y = rhs;
    for r in 0..n {
        for c in 0..r {
            y[r] -= lu[r * n + c] * y[c];
        }
    }
    // Back substitution: U * x = y
    let mut x = y;
    for r in (0..n).rev() {
        for c in (r + 1)..n {
            x[r] -= lu[r * n + c] * x[c];
        }
        x[r] /= lu[r * n + r];
    }
    Ok(x)
}

/// Solves SPD `A * x = b` via lower-triangular Cholesky factorization `A = L * L^T`.
pub fn cholesky_factor_solve_ref(n: usize, a: &[f64], b: &[f64]) -> Result<Vec<f64>, MlLibError> {
    check_square(n, a.len())?;
    if b.len() != n {
        return Err(MlLibError::BufferLengthMismatch {
            actual: b.len(),
            expected: n,
        });
    }
    let mut l = vec![0.0f64; n * n];
    for i in 0..n {
        for j in 0..=i {
            let mut sum = a[i * n + j];
            for k in 0..j {
                sum -= l[i * n + k] * l[j * n + k];
            }
            if i == j {
                if sum <= 1e-15 || !sum.is_finite() {
                    return Err(MlLibError::NumericalFailure {
                        reason: "matrix is not symmetric positive definite",
                    });
                }
                l[i * n + j] = sum.sqrt();
            } else {
                l[i * n + j] = sum / l[j * n + j];
            }
        }
    }
    let mut y = b.to_vec();
    for i in 0..n {
        for j in 0..i {
            y[i] -= l[i * n + j] * y[j];
        }
        y[i] /= l[i * n + i];
    }
    let mut x = y;
    for i in (0..n).rev() {
        for j in (i + 1)..n {
            x[i] -= l[j * n + i] * x[j];
        }
        x[i] /= l[i * n + i];
    }
    Ok(x)
}

/// Computes full Householder QR decomposition `(Q, R)` for an `m x n` row-major matrix.
pub fn qr_householder_ref(
    m: usize,
    n: usize,
    a: &[f64],
) -> Result<(Vec<f64>, Vec<f64>), MlLibError> {
    if m == 0 || n == 0 {
        return Err(MlLibError::InvalidDimension {
            reason: "QR dimensions must be non-zero",
        });
    }
    if a.len() != m * n {
        return Err(MlLibError::BufferLengthMismatch {
            actual: a.len(),
            expected: m * n,
        });
    }
    let mut r = a.to_vec();
    let mut q = vec![0.0f64; m * m];
    for i in 0..m {
        q[i * m + i] = 1.0;
    }

    let steps = m.min(n);
    for k in 0..steps {
        let len = m - k;
        let mut norm_sq = 0.0f64;
        for i in k..m {
            norm_sq += r[i * n + k] * r[i * n + k];
        }
        let norm = norm_sq.sqrt();
        if norm < 1e-15 {
            continue;
        }
        let mut v = vec![0.0f64; len];
        for i in 0..len {
            v[i] = r[(k + i) * n + k];
        }
        if v[0] >= 0.0 {
            v[0] += norm;
        } else {
            v[0] -= norm;
        }
        let v_norm_sq: f64 = v.iter().map(|x| x * x).sum();
        if v_norm_sq < 1e-30 {
            continue;
        }
        let beta = 2.0 / v_norm_sq;

        // Apply H to R[:, k..n]
        for j in k..n {
            let mut dot = 0.0f64;
            for i in 0..len {
                dot += v[i] * r[(k + i) * n + j];
            }
            for i in 0..len {
                r[(k + i) * n + j] -= beta * dot * v[i];
            }
        }
        // Accumulate Q = Q * H
        for i in 0..m {
            let mut dot = 0.0f64;
            for j in 0..len {
                dot += q[i * m + (k + j)] * v[j];
            }
            for j in 0..len {
                q[i * m + (k + j)] -= beta * dot * v[j];
            }
        }
    }
    Ok((q, r))
}

/// Thin SVD factor tuple `(U, S, V)`.
pub type SvdFactors = (Vec<f64>, Vec<f64>, Vec<f64>);

/// Computes thin SVD `(U, S, V)` for an `m x n` (`m >= n`) matrix via one-sided Jacobi rotations.
pub fn svd_jacobi_ref(m: usize, n: usize, a: &[f64]) -> Result<SvdFactors, MlLibError> {
    if m == 0 || n == 0 || m < n {
        return Err(MlLibError::InvalidDimension {
            reason: "Jacobi SVD requires m >= n > 0",
        });
    }
    if a.len() != m * n {
        return Err(MlLibError::BufferLengthMismatch {
            actual: a.len(),
            expected: m * n,
        });
    }
    let mut u = a.to_vec();
    let mut v = vec![0.0f64; n * n];
    for i in 0..n {
        v[i * n + i] = 1.0;
    }

    for _sweep in 0..64 {
        let mut converged = true;
        for p in 0..n {
            for q in (p + 1)..n {
                let mut alpha = 0.0f64;
                let mut beta = 0.0f64;
                let mut gamma = 0.0f64;
                for i in 0..m {
                    let up = u[i * n + p];
                    let uq = u[i * n + q];
                    alpha += up * up;
                    beta += uq * uq;
                    gamma += up * uq;
                }
                if gamma.abs() <= 1e-12 * (alpha * beta).sqrt() {
                    continue;
                }
                converged = false;
                let zeta = (beta - alpha) / (2.0 * gamma);
                let t = if zeta >= 0.0 {
                    1.0 / (zeta + (1.0 + zeta * zeta).sqrt())
                } else {
                    -1.0 / (-zeta + (1.0 + zeta * zeta).sqrt())
                };
                let c = 1.0 / (1.0 + t * t).sqrt();
                let s = c * t;
                for i in 0..m {
                    let up = u[i * n + p];
                    let uq = u[i * n + q];
                    u[i * n + p] = c * up - s * uq;
                    u[i * n + q] = s * up + c * uq;
                }
                for i in 0..n {
                    let vp = v[i * n + p];
                    let vq = v[i * n + q];
                    v[i * n + p] = c * vp - s * vq;
                    v[i * n + q] = s * vp + c * vq;
                }
            }
        }
        if converged {
            break;
        }
    }

    let mut singular = vec![0.0f64; n];
    for j in 0..n {
        let mut norm_sq = 0.0f64;
        for i in 0..m {
            norm_sq += u[i * n + j] * u[i * n + j];
        }
        let s = norm_sq.sqrt();
        singular[j] = s;
        if s > 1e-15 {
            for i in 0..m {
                u[i * n + j] /= s;
            }
        }
    }
    Ok((u, singular, v))
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn csr_spmv_and_validation() {
        let mat = CsrMatrix {
            rows: 2,
            cols: 3,
            row_ptr: vec![0, 2, 3],
            col_idx: vec![0, 2, 1],
            values: vec![2.0, 3.0, 4.0],
        };
        let mut y = [1.0, 1.0];
        csr_spmv_ref(&mat, 1.0, &[10.0, 20.0, 30.0], 1.0, &mut y).unwrap();
        assert_eq!(y, [111.0, 81.0]);

        let bad = CsrMatrix {
            col_idx: vec![0, 5, 1],
            ..mat
        };
        assert!(validate_csr(&bad).is_err());
    }

    #[test]
    fn lu_cholesky_qr_and_svd_reconstruct() {
        let a = [4.0, 1.0, 1.0, 3.0];
        let b = [1.0, 2.0];
        let x_lu = lu_factor_solve_ref(2, &a, &b).unwrap();
        let x_chol = cholesky_factor_solve_ref(2, &a, &b).unwrap();
        assert!((x_lu[0] - x_chol[0]).abs() < 1e-10);
        assert!((x_lu[1] - x_chol[1]).abs() < 1e-10);
        assert!((4.0 * x_lu[0] + x_lu[1] - 1.0).abs() < 1e-10);

        // Non-SPD matrix fails Cholesky
        assert!(cholesky_factor_solve_ref(2, &[1.0, 2.0, 2.0, 1.0], &b).is_err());

        let (q, r) = qr_householder_ref(2, 2, &[1.0, 2.0, 3.0, 4.0]).unwrap();
        for i in 0..2 {
            for j in 0..2 {
                let mut sum = 0.0;
                for k in 0..2 {
                    sum += q[i * 2 + k] * r[k * 2 + j];
                }
                let orig = [1.0, 2.0, 3.0, 4.0][i * 2 + j];
                assert!((sum - orig).abs() < 1e-10);
            }
        }

        let mat = [3.0, 1.0, 1.0, 3.0];
        let (u, s, v) = svd_jacobi_ref(2, 2, &mat).unwrap();
        for i in 0..2 {
            for j in 0..2 {
                let mut rec = 0.0;
                for k in 0..2 {
                    rec += u[i * 2 + k] * s[k] * v[j * 2 + k];
                }
                assert!((rec - mat[i * 2 + j]).abs() < 1e-9);
            }
        }
    }
}
