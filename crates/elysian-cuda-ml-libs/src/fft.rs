//! Clean-room `libcufft` 1D/2D/3D power-of-two radix-2 Cooley-Tukey FFT
//! and real-to-complex / complex-to-real reference transforms.

use core::f64::consts::PI;

use crate::MlLibError;

/// Double-precision complex scalar.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Complex64 {
    /// Real component.
    pub re: f64,
    /// Imaginary component.
    pub im: f64,
}

impl Complex64 {
    /// Constructs a new complex number.
    #[must_use]
    pub const fn new(re: f64, im: f64) -> Self {
        Self { re, im }
    }

    /// Complex conjugate.
    #[must_use]
    pub const fn conj(self) -> Self {
        Self {
            re: self.re,
            im: -self.im,
        }
    }

    /// Squared magnitude `re^2 + im^2`.
    #[must_use]
    pub fn norm_sq(self) -> f64 {
        self.re * self.re + self.im * self.im
    }

    #[inline]
    fn add(self, rhs: Self) -> Self {
        Self::new(self.re + rhs.re, self.im + rhs.im)
    }

    #[inline]
    fn sub(self, rhs: Self) -> Self {
        Self::new(self.re - rhs.re, self.im - rhs.im)
    }

    #[inline]
    fn mul(self, rhs: Self) -> Self {
        Self::new(
            self.re * rhs.re - self.im * rhs.im,
            self.re * rhs.im + self.im * rhs.re,
        )
    }
}

fn require_pow2(n: usize) -> Result<(), MlLibError> {
    if n == 0 || !n.is_power_of_two() {
        Err(MlLibError::InvalidDimension {
            reason: "FFT dimension must be a non-zero power of two",
        })
    } else {
        Ok(())
    }
}

/// In-place-semantics 1D radix-2 Cooley-Tukey complex FFT.
///
/// Inverse transforms divide by `data.len()`.
pub fn fft_1d_c64(data: &[Complex64], inverse: bool) -> Result<Vec<Complex64>, MlLibError> {
    let n = data.len();
    require_pow2(n)?;
    let mut buf = data.to_vec();

    // Bit-reversal permutation.
    let mut j = 0usize;
    for i in 1..n {
        let mut bit = n >> 1;
        while (j & bit) != 0 {
            j ^= bit;
            bit >>= 1;
        }
        j ^= bit;
        if i < j {
            buf.swap(i, j);
        }
    }

    let sign = if inverse { 1.0 } else { -1.0 };
    let mut len = 2usize;
    while len <= n {
        let angle = sign * 2.0 * PI / (len as f64);
        let wlen = Complex64::new(angle.cos(), angle.sin());
        for start in (0..n).step_by(len) {
            let mut w = Complex64::new(1.0, 0.0);
            for offset in 0..(len / 2) {
                let u = buf[start + offset];
                let v = buf[start + offset + len / 2].mul(w);
                buf[start + offset] = u.add(v);
                buf[start + offset + len / 2] = u.sub(v);
                w = w.mul(wlen);
            }
        }
        len <<= 1;
    }

    if inverse {
        let inv_n = 1.0 / (n as f64);
        for val in &mut buf {
            val.re *= inv_n;
            val.im *= inv_n;
        }
    }
    Ok(buf)
}

/// 1D real-to-complex FFT returning the `n / 2 + 1` Hermitian half-spectrum.
pub fn fft_1d_r2c(real: &[f64]) -> Result<Vec<Complex64>, MlLibError> {
    let n = real.len();
    require_pow2(n)?;
    let complex: Vec<Complex64> = real
        .iter()
        .copied()
        .map(|r| Complex64::new(r, 0.0))
        .collect();
    let full = fft_1d_c64(&complex, false)?;
    Ok(full[..(n / 2 + 1)].to_vec())
}

/// 1D complex-to-real inverse FFT expanding the `n / 2 + 1` half-spectrum.
pub fn fft_1d_c2r(half: &[Complex64], n: usize) -> Result<Vec<f64>, MlLibError> {
    require_pow2(n)?;
    let expected = n / 2 + 1;
    if half.len() != expected {
        return Err(MlLibError::BufferLengthMismatch {
            actual: half.len(),
            expected,
        });
    }
    let mut full = vec![Complex64::default(); n];
    full[..expected].copy_from_slice(half);
    for k in 1..(n / 2) {
        full[n - k] = half[k].conj();
    }
    let out = fft_1d_c64(&full, true)?;
    Ok(out.into_iter().map(|c| c.re).collect())
}

/// 2D separable complex FFT over a row-major `rows x cols` grid.
pub fn fft_2d_c64(
    rows: usize,
    cols: usize,
    data: &[Complex64],
    inverse: bool,
) -> Result<Vec<Complex64>, MlLibError> {
    require_pow2(rows)?;
    require_pow2(cols)?;
    let expected = rows * cols;
    if data.len() != expected {
        return Err(MlLibError::BufferLengthMismatch {
            actual: data.len(),
            expected,
        });
    }
    let mut buf = data.to_vec();
    for r in 0..rows {
        let row_out = fft_1d_c64(&buf[r * cols..(r + 1) * cols], inverse)?;
        buf[r * cols..(r + 1) * cols].copy_from_slice(&row_out);
    }
    let mut col = vec![Complex64::default(); rows];
    for c in 0..cols {
        for r in 0..rows {
            col[r] = buf[r * cols + c];
        }
        let col_out = fft_1d_c64(&col, inverse)?;
        for r in 0..rows {
            buf[r * cols + c] = col_out[r];
        }
    }
    Ok(buf)
}

/// 3D separable complex FFT over a row-major `depth x rows x cols` grid.
pub fn fft_3d_c64(
    depth: usize,
    rows: usize,
    cols: usize,
    data: &[Complex64],
    inverse: bool,
) -> Result<Vec<Complex64>, MlLibError> {
    require_pow2(depth)?;
    require_pow2(rows)?;
    require_pow2(cols)?;
    let plane = rows * cols;
    let expected = depth * plane;
    if data.len() != expected {
        return Err(MlLibError::BufferLengthMismatch {
            actual: data.len(),
            expected,
        });
    }
    let mut buf = data.to_vec();
    for z in 0..depth {
        let p_out = fft_2d_c64(rows, cols, &buf[z * plane..(z + 1) * plane], inverse)?;
        buf[z * plane..(z + 1) * plane].copy_from_slice(&p_out);
    }
    let mut tube = vec![Complex64::default(); depth];
    for idx in 0..plane {
        for z in 0..depth {
            tube[z] = buf[z * plane + idx];
        }
        let t_out = fft_1d_c64(&tube, inverse)?;
        for z in 0..depth {
            buf[z * plane + idx] = t_out[z];
        }
    }
    Ok(buf)
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn fft_1d_roundtrip_and_parseval() {
        let signal = [1.0, -2.0, 3.5, 0.5, -1.0, 4.0, 0.25, -0.75];
        let half = fft_1d_r2c(&signal).unwrap();
        let recovered = fft_1d_c2r(&half, signal.len()).unwrap();
        for (a, b) in signal.iter().zip(recovered.iter()) {
            assert!((a - b).abs() < 1e-10);
        }

        let complex: Vec<Complex64> = signal
            .iter()
            .copied()
            .map(|r| Complex64::new(r, 0.0))
            .collect();
        let freq = fft_1d_c64(&complex, false).unwrap();
        let time_e: f64 = complex.iter().map(|c| c.norm_sq()).sum();
        let freq_e: f64 = freq.iter().map(|c| c.norm_sq()).sum::<f64>() / (signal.len() as f64);
        assert!((time_e - freq_e).abs() < 1e-10);
    }

    #[test]
    fn fft_2d_and_3d_roundtrip() {
        let grid2: Vec<Complex64> = (0..16)
            .map(|i| Complex64::new(i as f64, -(i as f64) * 0.25))
            .collect();
        let fwd2 = fft_2d_c64(4, 4, &grid2, false).unwrap();
        let inv2 = fft_2d_c64(4, 4, &fwd2, true).unwrap();
        for (a, b) in grid2.iter().zip(inv2.iter()) {
            assert!((a.re - b.re).abs() < 1e-10);
            assert!((a.im - b.im).abs() < 1e-10);
        }

        let grid3: Vec<Complex64> = (0..8)
            .map(|i| Complex64::new((i * 3) as f64, i as f64))
            .collect();
        let fwd3 = fft_3d_c64(2, 2, 2, &grid3, false).unwrap();
        let inv3 = fft_3d_c64(2, 2, 2, &fwd3, true).unwrap();
        for (a, b) in grid3.iter().zip(inv3.iter()) {
            assert!((a.re - b.re).abs() < 1e-10);
            assert!((a.im - b.im).abs() < 1e-10);
        }
    }
}
