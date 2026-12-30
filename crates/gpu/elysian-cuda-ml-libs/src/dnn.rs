//! Clean-room `libcudnn` CPU reference evaluators: NCHW `conv2d`, scaled
//! dot-product attention (SDPA), LayerNorm, RMSNorm, softmax, pooling, and activations.

use crate::MlLibError;
use crate::vk_shaders::{
    MAX_FLASH_TILE_SIZE, VulkanMlDispatchPlan, VulkanMlKernelKind, div_ceil_workgroups,
    emit_ml_shader, select_dispatch_target,
};

/// Elementwise activation function supported by the `libcudnn` reference layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActivationKind {
    /// Rectified linear unit: `max(0, x)`.
    Relu,
    /// Gaussian error linear unit (tanh approximation).
    Gelu,
    /// Sigmoid linear unit / Swish: `x * sigmoid(x)`.
    Silu,
    /// Logistic sigmoid: `1 / (1 + exp(-x))`.
    Sigmoid,
    /// Hyperbolic tangent.
    Tanh,
}

/// Parameters for NCHW 2D convolution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Conv2dDesc {
    /// Batch size `N`.
    pub n: usize,
    /// Input channels `C_in`.
    pub c_in: usize,
    /// Input height `H`.
    pub h: usize,
    /// Input width `W`.
    pub w: usize,
    /// Output channels `C_out`.
    pub c_out: usize,
    /// Kernel height `K_h`.
    pub k_h: usize,
    /// Kernel width `K_w`.
    pub k_w: usize,
    /// Vertical stride.
    pub stride_h: usize,
    /// Horizontal stride.
    pub stride_w: usize,
    /// Vertical zero-padding.
    pub pad_h: usize,
    /// Horizontal zero-padding.
    pub pad_w: usize,
}

impl Conv2dDesc {
    /// Computes validated `(h_out, w_out)` output spatial dimensions.
    pub fn output_shape(&self) -> Result<(usize, usize), MlLibError> {
        if self.n == 0
            || self.c_in == 0
            || self.c_out == 0
            || self.h == 0
            || self.w == 0
            || self.k_h == 0
            || self.k_w == 0
            || self.stride_h == 0
            || self.stride_w == 0
        {
            return Err(MlLibError::InvalidDimension {
                reason: "conv2d dimensions and strides must be non-zero",
            });
        }
        let h_pad = self.h + 2 * self.pad_h;
        let w_pad = self.w + 2 * self.pad_w;
        if h_pad < self.k_h || w_pad < self.k_w {
            return Err(MlLibError::InvalidDimension {
                reason: "conv2d kernel exceeds padded input size",
            });
        }
        Ok((
            (h_pad - self.k_h) / self.stride_h + 1,
            (w_pad - self.k_w) / self.stride_w + 1,
        ))
    }
}

/// Tiled online-softmax FlashAttention reference evaluator matching the
/// `FlashAttentionTiled` Vulkan 1.3 kernel schedule (`O(tile_size)` working memory).
pub fn flash_attention_tiled_ref(
    seq_len: usize,
    head_dim: usize,
    tile_size: usize,
    q: &[f32],
    k: &[f32],
    v: &[f32],
    causal: bool,
) -> Result<Vec<f32>, MlLibError> {
    if seq_len == 0 || head_dim == 0 || tile_size == 0 || tile_size > MAX_FLASH_TILE_SIZE as usize {
        return Err(MlLibError::InvalidDimension {
            reason: "FlashAttention seq_len, head_dim, and tile_size must be valid non-zero bounds",
        });
    }
    let expected = seq_len.checked_mul(head_dim).ok_or(MlLibError::Overflow {
        reason: "FlashAttention tensor size overflow",
    })?;
    for (name, buf) in [("Q", q), ("K", k), ("V", v)] {
        let _ = name;
        if buf.len() < expected {
            return Err(MlLibError::BufferLengthMismatch {
                actual: buf.len(),
                expected,
            });
        }
    }
    let scale = 1.0f64 / (head_dim as f64).sqrt();
    let mut out = vec![0.0f32; expected];

    for i in 0..seq_len {
        let mut m_i = f64::NEG_INFINITY;
        let mut l_i = 0.0f64;
        let mut acc = vec![0.0f64; head_dim];
        let max_j = if causal { i + 1 } else { seq_len };
        let mut j_base = 0usize;
        while j_base < max_j {
            let j_end = (j_base + tile_size).min(max_j);
            let mut m_tile = f64::NEG_INFINITY;
            let mut scores = Vec::with_capacity(j_end - j_base);
            for j in j_base..j_end {
                let mut dot = 0.0f64;
                for d in 0..head_dim {
                    dot += f64::from(q[i * head_dim + d]) * f64::from(k[j * head_dim + d]);
                }
                let s = dot * scale;
                if !s.is_finite() {
                    return Err(MlLibError::NumericalFailure {
                        reason: "FlashAttention score is non-finite",
                    });
                }
                if s > m_tile {
                    m_tile = s;
                }
                scores.push(s);
            }
            let m_new = m_i.max(m_tile);
            let alpha = if m_i.is_finite() {
                (m_i - m_new).exp()
            } else {
                0.0
            };
            let mut l_tile = 0.0f64;
            for d in &mut acc {
                *d *= alpha;
            }
            for (off, &s) in scores.iter().enumerate() {
                let p = (s - m_new).exp();
                l_tile += p;
                let j = j_base + off;
                for d in 0..head_dim {
                    acc[d] += p * f64::from(v[j * head_dim + d]);
                }
            }
            l_i = l_i * alpha + l_tile;
            m_i = m_new;
            j_base = j_end;
        }
        if l_i == 0.0 || !l_i.is_finite() {
            return Err(MlLibError::NumericalFailure {
                reason: "FlashAttention normalizer invalid",
            });
        }
        let inv_l = 1.0 / l_i;
        for d in 0..head_dim {
            out[i * head_dim + d] = (acc[d] * inv_l) as f32;
        }
    }
    Ok(out)
}

/// Builds a validated Vulkan 1.3 SPIR-V dispatch plan for a `cuDNN` primitive
/// (`FlashAttentionTiled`, `Conv2dNchw`, or `NormSoftmax`).
pub fn plan_dnn_vk_dispatch(
    kind: VulkanMlKernelKind,
    problem_elems: u32,
    vulkan_available: bool,
) -> Result<VulkanMlDispatchPlan, MlLibError> {
    if !matches!(
        kind,
        VulkanMlKernelKind::FlashAttentionTiled
            | VulkanMlKernelKind::Conv2dNchw
            | VulkanMlKernelKind::NormSoftmax
    ) {
        return Err(MlLibError::Unsupported {
            reason: "kernel kind is not a cuDNN primitive",
        });
    }
    if problem_elems == 0 {
        return Err(MlLibError::InvalidDimension {
            reason: "cuDNN problem_elems must be non-zero",
        });
    }
    let module = emit_ml_shader(kind)?;
    let target = select_dispatch_target(kind, vulkan_available, false);
    let gx = div_ceil_workgroups(problem_elems, module.local_size[0]);
    Ok(VulkanMlDispatchPlan {
        module,
        target,
        workgroups: [gx, 1, 1],
        stages: 1,
    })
}

/// CPU reference evaluator for NCHW 2D convolution.
pub fn conv2d_nchw_ref(
    desc: &Conv2dDesc,
    input: &[f32],
    weight: &[f32],
    bias: Option<&[f32]>,
) -> Result<Vec<f32>, MlLibError> {
    let (h_out, w_out) = desc.output_shape()?;
    let in_len = desc.n * desc.c_in * desc.h * desc.w;
    let w_len = desc.c_out * desc.c_in * desc.k_h * desc.k_w;
    if input.len() < in_len {
        return Err(MlLibError::BufferLengthMismatch {
            actual: input.len(),
            expected: in_len,
        });
    }
    if weight.len() < w_len {
        return Err(MlLibError::BufferLengthMismatch {
            actual: weight.len(),
            expected: w_len,
        });
    }
    if let Some(b) = bias
        && b.len() < desc.c_out
    {
        return Err(MlLibError::BufferLengthMismatch {
            actual: b.len(),
            expected: desc.c_out,
        });
    }

    let mut out = vec![0.0f32; desc.n * desc.c_out * h_out * w_out];
    for ni in 0..desc.n {
        for co in 0..desc.c_out {
            let b_val = bias.map_or(0.0f64, |b| f64::from(b[co]));
            for oh in 0..h_out {
                for ow in 0..w_out {
                    let mut acc = b_val;
                    for ci in 0..desc.c_in {
                        for kh in 0..desc.k_h {
                            let ih_s = (oh * desc.stride_h + kh) as isize - desc.pad_h as isize;
                            if ih_s < 0 || ih_s >= desc.h as isize {
                                continue;
                            }
                            let ih = ih_s as usize;
                            for kw in 0..desc.k_w {
                                let iw_s = (ow * desc.stride_w + kw) as isize - desc.pad_w as isize;
                                if iw_s < 0 || iw_s >= desc.w as isize {
                                    continue;
                                }
                                let iw = iw_s as usize;
                                let in_idx = ((ni * desc.c_in + ci) * desc.h + ih) * desc.w + iw;
                                let w_idx = ((co * desc.c_in + ci) * desc.k_h + kh) * desc.k_w + kw;
                                acc += f64::from(input[in_idx]) * f64::from(weight[w_idx]);
                            }
                        }
                    }
                    let out_idx = ((ni * desc.c_out + co) * h_out + oh) * w_out + ow;
                    out[out_idx] = acc as f32;
                }
            }
        }
    }
    Ok(out)
}

/// CPU reference evaluator for numerically stable softmax over a slice.
pub fn softmax_ref(input: &[f32]) -> Result<Vec<f32>, MlLibError> {
    if input.is_empty() {
        return Err(MlLibError::InvalidDimension {
            reason: "softmax input must be non-empty",
        });
    }
    let mut max_val = f64::NEG_INFINITY;
    for &x in input {
        if !x.is_finite() {
            return Err(MlLibError::NumericalFailure {
                reason: "softmax input contains non-finite value",
            });
        }
        let xd = f64::from(x);
        if xd > max_val {
            max_val = xd;
        }
    }
    let mut exps = Vec::with_capacity(input.len());
    let mut sum = 0.0f64;
    for &x in input {
        let e = (f64::from(x) - max_val).exp();
        exps.push(e);
        sum += e;
    }
    Ok(exps.into_iter().map(|e| (e / sum) as f32).collect())
}

/// CPU reference evaluator for LayerNorm over a single feature vector.
pub fn layernorm_ref(
    input: &[f32],
    gamma: &[f32],
    beta: &[f32],
    eps: f64,
) -> Result<Vec<f32>, MlLibError> {
    if input.is_empty() || !eps.is_finite() || eps < 0.0 {
        return Err(MlLibError::InvalidDimension {
            reason: "layernorm requires non-empty input and finite eps >= 0",
        });
    }
    if gamma.len() < input.len() || beta.len() < input.len() {
        return Err(MlLibError::BufferLengthMismatch {
            actual: gamma.len().min(beta.len()),
            expected: input.len(),
        });
    }
    let n = input.len() as f64;
    let mean: f64 = input.iter().map(|&x| f64::from(x)).sum::<f64>() / n;
    let var: f64 = input
        .iter()
        .map(|&x| {
            let d = f64::from(x) - mean;
            d * d
        })
        .sum::<f64>()
        / n;
    let inv_std = 1.0 / (var + eps).sqrt();
    Ok(input
        .iter()
        .enumerate()
        .map(|(i, &x)| {
            let norm = (f64::from(x) - mean) * inv_std;
            (norm * f64::from(gamma[i]) + f64::from(beta[i])) as f32
        })
        .collect())
}

/// CPU reference evaluator for RMSNorm over a single feature vector.
pub fn rmsnorm_ref(input: &[f32], weight: &[f32], eps: f64) -> Result<Vec<f32>, MlLibError> {
    if input.is_empty() || !eps.is_finite() || eps < 0.0 {
        return Err(MlLibError::InvalidDimension {
            reason: "rmsnorm requires non-empty input and finite eps >= 0",
        });
    }
    if weight.len() < input.len() {
        return Err(MlLibError::BufferLengthMismatch {
            actual: weight.len(),
            expected: input.len(),
        });
    }
    let n = input.len() as f64;
    let mean_sq: f64 = input
        .iter()
        .map(|&x| {
            let xd = f64::from(x);
            xd * xd
        })
        .sum::<f64>()
        / n;
    let inv_rms = 1.0 / (mean_sq + eps).sqrt();
    Ok(input
        .iter()
        .enumerate()
        .map(|(i, &x)| (f64::from(x) * inv_rms * f64::from(weight[i])) as f32)
        .collect())
}

/// CPU reference evaluator for single-head scaled dot-product attention (`SDPA`).
pub fn sdpa_ref(
    seq_len: usize,
    head_dim: usize,
    q: &[f32],
    k: &[f32],
    v: &[f32],
    causal: bool,
) -> Result<Vec<f32>, MlLibError> {
    if seq_len == 0 || head_dim == 0 {
        return Err(MlLibError::InvalidDimension {
            reason: "SDPA seq_len and head_dim must be non-zero",
        });
    }
    let expected = seq_len * head_dim;
    for slice in [q, k, v] {
        if slice.len() < expected {
            return Err(MlLibError::BufferLengthMismatch {
                actual: slice.len(),
                expected,
            });
        }
    }
    let scale = 1.0 / (head_dim as f64).sqrt();
    let mut out = vec![0.0f32; expected];
    let mut scores = vec![0.0f32; seq_len];

    for i in 0..seq_len {
        let max_j = if causal { i + 1 } else { seq_len };
        for (j, score_slot) in scores.iter_mut().enumerate().take(max_j) {
            let mut dot = 0.0f64;
            for d in 0..head_dim {
                dot += f64::from(q[i * head_dim + d]) * f64::from(k[j * head_dim + d]);
            }
            *score_slot = (dot * scale) as f32;
        }
        let probs = softmax_ref(&scores[..max_j])?;
        for d in 0..head_dim {
            let mut acc = 0.0f64;
            for (j, &p) in probs.iter().enumerate() {
                acc += f64::from(p) * f64::from(v[j * head_dim + d]);
            }
            out[i * head_dim + d] = acc as f32;
        }
    }
    Ok(out)
}

/// CPU reference evaluator for 2D max pooling (single plane, `H x W`).
pub fn max_pool2d_ref(
    h: usize,
    w: usize,
    k_h: usize,
    k_w: usize,
    stride: usize,
    input: &[f32],
) -> Result<Vec<f32>, MlLibError> {
    if h == 0 || w == 0 || k_h == 0 || k_w == 0 || stride == 0 || k_h > h || k_w > w {
        return Err(MlLibError::InvalidDimension {
            reason: "invalid max_pool2d dimensions",
        });
    }
    if input.len() < h * w {
        return Err(MlLibError::BufferLengthMismatch {
            actual: input.len(),
            expected: h * w,
        });
    }
    let h_out = (h - k_h) / stride + 1;
    let w_out = (w - k_w) / stride + 1;
    let mut out = Vec::with_capacity(h_out * w_out);
    for oh in 0..h_out {
        for ow in 0..w_out {
            let mut best = f32::NEG_INFINITY;
            for kh in 0..k_h {
                for kw in 0..k_w {
                    let v = input[(oh * stride + kh) * w + (ow * stride + kw)];
                    if v > best {
                        best = v;
                    }
                }
            }
            out.push(best);
        }
    }
    Ok(out)
}

/// CPU reference evaluator for 2D average pooling (single plane, `H x W`).
pub fn avg_pool2d_ref(
    h: usize,
    w: usize,
    k_h: usize,
    k_w: usize,
    stride: usize,
    input: &[f32],
) -> Result<Vec<f32>, MlLibError> {
    if h == 0 || w == 0 || k_h == 0 || k_w == 0 || stride == 0 || k_h > h || k_w > w {
        return Err(MlLibError::InvalidDimension {
            reason: "invalid avg_pool2d dimensions",
        });
    }
    if input.len() < h * w {
        return Err(MlLibError::BufferLengthMismatch {
            actual: input.len(),
            expected: h * w,
        });
    }
    let h_out = (h - k_h) / stride + 1;
    let w_out = (w - k_w) / stride + 1;
    let denom = (k_h * k_w) as f64;
    let mut out = Vec::with_capacity(h_out * w_out);
    for oh in 0..h_out {
        for ow in 0..w_out {
            let mut sum = 0.0f64;
            for kh in 0..k_h {
                for kw in 0..k_w {
                    sum += f64::from(input[(oh * stride + kh) * w + (ow * stride + kw)]);
                }
            }
            out.push((sum / denom) as f32);
        }
    }
    Ok(out)
}

/// Applies the requested activation elementwise.
#[must_use]
pub fn activation_ref(kind: ActivationKind, input: &[f32]) -> Vec<f32> {
    input
        .iter()
        .copied()
        .map(|x| {
            let xd = f64::from(x);
            let y = match kind {
                ActivationKind::Relu => xd.max(0.0),
                ActivationKind::Sigmoid => 1.0 / (1.0 + (-xd).exp()),
                ActivationKind::Tanh => xd.tanh(),
                ActivationKind::Silu => xd / (1.0 + (-xd).exp()),
                ActivationKind::Gelu => {
                    let c = (2.0 / core::f64::consts::PI).sqrt();
                    0.5 * xd * (1.0 + (c * (xd + 0.044_715 * xd * xd * xd)).tanh())
                }
            };
            y as f32
        })
        .collect()
}

#[cfg(all(test, not(loom)))]
mod tests {
    use super::*;

    #[test]
    fn conv2d_and_pooling_exact() {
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
        let out = conv2d_nchw_ref(&desc, &input, &[1.0, 1.0, 1.0, 1.0], Some(&[1.0])).unwrap();
        assert_eq!(out, vec![13.0, 17.0, 25.0, 29.0]);

        let mp = max_pool2d_ref(2, 2, 2, 2, 1, &[1.0, 4.0, 2.0, 3.0]).unwrap();
        assert_eq!(mp, vec![4.0]);
        let ap = avg_pool2d_ref(2, 2, 2, 2, 1, &[1.0, 4.0, 2.0, 3.0]).unwrap();
        assert_eq!(ap, vec![2.5]);
    }

    #[test]
    fn softmax_norms_sdpa_and_activations() {
        let sm = softmax_ref(&[1.0, 2.0, 3.0]).unwrap();
        let sum: f32 = sm.iter().sum();
        assert!((sum - 1.0).abs() < 1e-6);

        let ln = layernorm_ref(&[1.0, 2.0, 3.0, 4.0], &[1.0; 4], &[0.0; 4], 1e-5).unwrap();
        let ln_mean: f32 = ln.iter().sum::<f32>() / 4.0;
        assert!(ln_mean.abs() < 1e-5);

        let rn = rmsnorm_ref(&[3.0, 4.0], &[1.0, 1.0], 0.0).unwrap();
        let expected_rms = (12.5f32).sqrt();
        assert!((rn[0] - 3.0 / expected_rms).abs() < 1e-5);
        assert!((rn[1] - 4.0 / expected_rms).abs() < 1e-5);

        // Causal SDPA row 0 must attend only to v[0]
        let q = [1.0, 0.0, 0.0, 1.0];
        let k = [1.0, 0.0, 0.0, 1.0];
        let v = [10.0, 20.0, 30.0, 40.0];
        let attn = sdpa_ref(2, 2, &q, &k, &v, true).unwrap();
        assert!((attn[0] - 10.0).abs() < 1e-5);
        assert!((attn[1] - 20.0).abs() < 1e-5);

        assert_eq!(
            activation_ref(ActivationKind::Relu, &[-2.0, 3.0]),
            vec![0.0, 3.0]
        );
        assert!((activation_ref(ActivationKind::Silu, &[0.0])[0]).abs() < 1e-6);
        assert!((activation_ref(ActivationKind::Gelu, &[0.0])[0]).abs() < 1e-6);
        assert!((activation_ref(ActivationKind::Sigmoid, &[0.0])[0] - 0.5).abs() < 1e-6);
        assert!((activation_ref(ActivationKind::Tanh, &[0.0])[0]).abs() < 1e-6);
    }

    #[test]
    fn flash_attention_matches_sdpa_across_tile_sizes() {
        let seq = 5;
        let dim = 4;
        let q: Vec<f32> = (0..(seq * dim)).map(|i| (i as f32) * 0.1 - 0.5).collect();
        let k: Vec<f32> = (0..(seq * dim))
            .map(|i| ((i * 3) as f32) * 0.07 - 0.4)
            .collect();
        let v: Vec<f32> = (0..(seq * dim)).map(|i| ((i + 1) as f32) * 0.2).collect();

        for causal in [false, true] {
            let reference = sdpa_ref(seq, dim, &q, &k, &v, causal).unwrap();
            for tile in [1, 2, 3, 8] {
                let tiled = flash_attention_tiled_ref(seq, dim, tile, &q, &k, &v, causal).unwrap();
                for (a, b) in reference.iter().zip(tiled.iter()) {
                    assert!(
                        (a - b).abs() < 1e-5,
                        "mismatch causal={causal} tile={tile}: ref={a} tiled={b}"
                    );
                }
            }
        }
        assert!(flash_attention_tiled_ref(seq, dim, 0, &q, &k, &v, false).is_err());
        assert!(
            flash_attention_tiled_ref(
                seq,
                dim,
                (MAX_FLASH_TILE_SIZE as usize) + 1,
                &q,
                &k,
                &v,
                false
            )
            .is_err()
        );
        let plan =
            plan_dnn_vk_dispatch(VulkanMlKernelKind::FlashAttentionTiled, 20, false).unwrap();
        assert_eq!(plan.module.kind, VulkanMlKernelKind::FlashAttentionTiled);
        assert!(matches!(
            plan.target,
            crate::vk_shaders::ExecutionTarget::CpuFallback { .. }
        ));
    }
}
