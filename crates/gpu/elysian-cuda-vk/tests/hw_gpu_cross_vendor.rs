use core::ffi::c_void;
use core::ptr;
use std::ffi::CString;
use std::time::Instant;

use elysian_cuda_vk::cuda_rust::{DisjointSliceDesc, TileKernelDesc, validate_disjoint_slices};
use elysian_cuda_vk::ml_kernels::{ML_KERNELS_PTX, SIMT_BLOCK_THREADS};
use elysian_cuda_vk::ml_runtime::{
    CUBLAS_STATUS_SUCCESS, CUDNN_STATUS_SUCCESS, CublasHandle, CudnnHandle, cublasCreate_v2,
    cublasDestroy_v2, cublasSgemm_v2, cublasSgemmStridedBatched, cudnnConvolutionForwardF32,
    cudnnCreate, cudnnDestroy, cudnnLayerNormForwardF32, cudnnScaledDotProductAttentionF32,
};
use elysian_cuda_vk::{
    CUcontext, CUdevice, CUdeviceptr, CUfunction, CUmodule, active_vulkan_device_info,
    cuCtxCreate_v2, cuCtxSynchronize, cuDeviceGet, cuDeviceGetAttribute, cuInit, cuLaunchKernel,
    cuMemAlloc_v2, cuMemFree_v2, cuMemcpyDtoD_v2, cuMemcpyDtoH_v2, cuMemcpyHtoD_v2,
    cuModuleGetFunction, cuModuleLoadData, flush_vulkan_pipeline_cache, vulkan_memory_tier_stats,
};

const CUDA_SUCCESS: i32 = 0;
const CU_DEVICE_ATTRIBUTE_WARP_SIZE: i32 = 10;
const VK_PHYSICAL_DEVICE_TYPE_CPU: u32 = 4;

fn alloc_f32(vals: &[f32]) -> CUdeviceptr {
    let mut ptr: CUdeviceptr = 0;
    let bytes = vals.len() * 4;
    // SAFETY: Stack output pointer and host slice are valid.
    unsafe {
        assert_eq!(cuMemAlloc_v2(&mut ptr, bytes), CUDA_SUCCESS);
        assert_eq!(
            cuMemcpyHtoD_v2(ptr, vals.as_ptr().cast::<c_void>(), bytes),
            CUDA_SUCCESS
        );
    }
    ptr
}

fn read_f32(dptr: CUdeviceptr, len: usize) -> Vec<f32> {
    let mut out = vec![0f32; len];
    // SAFETY: `out` has capacity `len * 4` bytes.
    unsafe {
        assert_eq!(
            cuMemcpyDtoH_v2(out.as_mut_ptr().cast::<c_void>(), dptr, len * 4),
            CUDA_SUCCESS
        );
    }
    out
}

fn max_abs_err(name: &str, got: &[f32], want: &[f32], tol: f32) -> f32 {
    assert_eq!(got.len(), want.len(), "{name} length mismatch");
    let mut max_err = 0f32;
    for (i, (&g, &w)) in got.iter().zip(want.iter()).enumerate() {
        let err = (g - w).abs();
        if err > max_err {
            max_err = err;
        }
        assert!(
            g.is_finite() && err <= tol,
            "{name}[{i}]: got={g} want={w} err={err} > tol={tol}"
        );
    }
    max_err
}

fn load_ptx_fn(ptx: &str, entry: &str) -> (CUmodule, CUfunction) {
    let c_ptx = CString::new(ptx).expect("ptx NUL-free");
    let c_entry = CString::new(entry).expect("entry NUL-free");
    let mut module: CUmodule = ptr::null_mut();
    let mut func: CUfunction = ptr::null_mut();
    // SAFETY: Valid NUL-terminated PTX and entry strings, valid stack outputs.
    unsafe {
        assert_eq!(
            cuModuleLoadData(&mut module, c_ptx.as_ptr().cast::<c_void>()),
            CUDA_SUCCESS
        );
        assert_eq!(
            cuModuleGetFunction(&mut func, module, c_entry.as_ptr()),
            CUDA_SUCCESS
        );
    }
    (module, func)
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    out
}

#[test]
fn cross_vendor_hw_gpu_kernels_vram_and_bench() {
    assert_eq!(cuInit(0), CUDA_SUCCESS);
    let mut dev: CUdevice = -1;
    let mut ctx: CUcontext = ptr::null_mut();
    // SAFETY: Valid stack output pointers.
    unsafe {
        assert_eq!(cuDeviceGet(&mut dev, 0), CUDA_SUCCESS);
        assert_eq!(cuCtxCreate_v2(&mut ctx, 0, dev), CUDA_SUCCESS);
    }

    let info = active_vulkan_device_info().expect("active Vulkan device info");
    let mut warp_size = 0i32;
    // SAFETY: Valid stack output pointer.
    unsafe {
        assert_eq!(
            cuDeviceGetAttribute(&mut warp_size, CU_DEVICE_ATTRIBUTE_WARP_SIZE, dev),
            CUDA_SUCCESS
        );
    }
    assert_eq!(warp_size, info.subgroup_size as i32);

    println!(
        "DEVICE name=\"{}\" vendor_id=0x{:04x} api_version=0x{:08x} device_type={} total_mem_bytes={} is_rebar={} has_device_local={} subgroup_size={} has_fp16={} has_cooperative_matrix={} has_dmabuf_interop={} compute_qf={} dedicated_compute={} transfer_qf={}",
        info.name,
        info.vendor_id,
        info.api_version,
        info.device_type,
        info.total_mem_bytes,
        info.is_rebar,
        info.has_device_local,
        info.subgroup_size,
        info.has_fp16,
        info.has_cooperative_matrix,
        info.has_dmabuf_interop,
        info.compute_queue_family,
        info.has_dedicated_compute_queue,
        info.transfer_queue_family,
    );

    // 1 MiB HtoD -> DtoD -> DtoH VRAM roundtrip (exercises ReBAR or chunked DMA staging).
    let roundtrip_bytes = 1024 * 1024usize;
    let pattern: Vec<u8> = (0..roundtrip_bytes)
        .map(|i| ((i.wrapping_mul(37)) ^ (i >> 8)) as u8)
        .collect();
    let mut d_src: CUdeviceptr = 0;
    let mut d_dst: CUdeviceptr = 0;
    // SAFETY: Valid pointers and matching byte lengths.
    unsafe {
        assert_eq!(cuMemAlloc_v2(&mut d_src, roundtrip_bytes), CUDA_SUCCESS);
        assert_eq!(cuMemAlloc_v2(&mut d_dst, roundtrip_bytes), CUDA_SUCCESS);
        assert_eq!(
            cuMemcpyHtoD_v2(d_src, pattern.as_ptr().cast::<c_void>(), roundtrip_bytes),
            CUDA_SUCCESS
        );
    }
    assert_eq!(cuMemcpyDtoD_v2(d_dst, d_src, roundtrip_bytes), CUDA_SUCCESS);
    let mut readback = vec![0u8; roundtrip_bytes];
    // SAFETY: `readback` has capacity `roundtrip_bytes`.
    unsafe {
        assert_eq!(
            cuMemcpyDtoH_v2(
                readback.as_mut_ptr().cast::<c_void>(),
                d_dst,
                roundtrip_bytes
            ),
            CUDA_SUCCESS
        );
    }
    assert_eq!(readback, pattern, "1 MiB DtoD VRAM roundtrip mismatch");

    let (rebar_cnt, staged_cnt, host_cnt) = vulkan_memory_tier_stats().expect("memory tier stats");
    println!(
        "MEMORY_TIERS rebar={rebar_cnt} device_local_staged={staged_cnt} host_visible={host_cnt}"
    );
    if info.has_device_local && info.device_type != VK_PHYSICAL_DEVICE_TYPE_CPU {
        assert!(
            rebar_cnt > 0 || staged_cnt > 0,
            "expected hardware GPU allocations in DEVICE_LOCAL/ReBAR VRAM, got ({rebar_cnt}, {staged_cnt}, {host_cnt})"
        );
    }
    assert_eq!(cuMemFree_v2(d_src), CUDA_SUCCESS);
    assert_eq!(cuMemFree_v2(d_dst), CUDA_SUCCESS);

    let mut blas: CublasHandle = ptr::null_mut();
    let mut dnn: CudnnHandle = ptr::null_mut();
    // SAFETY: Valid stack output pointers.
    unsafe {
        assert_eq!(cublasCreate_v2(&mut blas), CUBLAS_STATUS_SUCCESS);
        assert_eq!(cudnnCreate(&mut dnn), CUDNN_STATUS_SUCCESS);
    }

    let mut kernel_errs: Vec<(&'static str, f32)> = Vec::with_capacity(8);

    // 1. cublasSgemm_v2 (16x16)
    let (m, n, k) = (16usize, 16usize, 16usize);
    let a: Vec<f32> = (0..m * k).map(|i| ((i % 7) as f32) * 0.25 - 0.5).collect();
    let b: Vec<f32> = (0..k * n).map(|i| ((i % 5) as f32) * 0.3 - 0.4).collect();
    let c0: Vec<f32> = (0..m * n).map(|i| (i as f32) * 0.01).collect();
    let (alpha, beta) = (1.5f32, 0.5f32);
    let mut c_ref = vec![0f32; m * n];
    for r in 0..m {
        for col in 0..n {
            let mut acc = 0f32;
            for kk in 0..k {
                acc += a[r * k + kk] * b[kk * n + col];
            }
            c_ref[r * n + col] = alpha * acc + beta * c0[r * n + col];
        }
    }
    let (da, db, dc) = (alloc_f32(&a), alloc_f32(&b), alloc_f32(&c0));
    assert_eq!(
        cublasSgemm_v2(blas, m as u32, n as u32, k as u32, alpha, da, db, beta, dc),
        CUBLAS_STATUS_SUCCESS
    );
    assert_eq!(cuCtxSynchronize(), CUDA_SUCCESS);
    kernel_errs.push((
        "cublasSgemm_v2",
        max_abs_err("cublasSgemm_v2", &read_f32(dc, m * n), &c_ref, 1e-5),
    ));
    assert_eq!(cuMemFree_v2(da), CUDA_SUCCESS);
    assert_eq!(cuMemFree_v2(db), CUDA_SUCCESS);
    assert_eq!(cuMemFree_v2(dc), CUDA_SUCCESS);

    // 1b. Odd non-tile-aligned GEMM (33x35x19) exercising bounds guards on fast 32x32 tile.
    let (om, on, ok) = (33usize, 35usize, 19usize);
    let oa: Vec<f32> = (0..om * ok).map(|i| ((i % 7) as f32) * 0.2 - 0.5).collect();
    let ob: Vec<f32> = (0..ok * on)
        .map(|i| ((i % 5) as f32) * 0.25 - 0.3)
        .collect();
    let oc0: Vec<f32> = (0..om * on).map(|i| (i as f32) * 0.005).collect();
    let mut oc_ref = vec![0f32; om * on];
    for r in 0..om {
        for col in 0..on {
            let mut acc = 0f32;
            for kk in 0..ok {
                acc += oa[r * ok + kk] * ob[kk * on + col];
            }
            oc_ref[r * on + col] = 0.75 * acc + 0.25 * oc0[r * on + col];
        }
    }
    let (doa, dob, doc) = (alloc_f32(&oa), alloc_f32(&ob), alloc_f32(&oc0));
    assert_eq!(
        cublasSgemm_v2(
            blas, om as u32, on as u32, ok as u32, 0.75, doa, dob, 0.25, doc
        ),
        CUBLAS_STATUS_SUCCESS
    );
    assert_eq!(cuCtxSynchronize(), CUDA_SUCCESS);
    kernel_errs.push((
        "cublasSgemm_v2_odd",
        max_abs_err("cublasSgemm_v2_odd", &read_f32(doc, om * on), &oc_ref, 1e-5),
    ));
    assert_eq!(cuMemFree_v2(doa), CUDA_SUCCESS);
    assert_eq!(cuMemFree_v2(dob), CUDA_SUCCESS);
    assert_eq!(cuMemFree_v2(doc), CUDA_SUCCESS);

    // 2. cublasSgemmStridedBatched (batch=2, 8x8)
    let (batch, bm, bn, bk) = (2usize, 8usize, 8usize, 8usize);
    let (sa, sb, sc) = (bm * bk, bk * bn, bm * bn);
    let ba: Vec<f32> = (0..batch * sa)
        .map(|i| ((i % 9) as f32) * 0.2 - 0.6)
        .collect();
    let bb: Vec<f32> = (0..batch * sb)
        .map(|i| ((i % 6) as f32) * 0.25 - 0.3)
        .collect();
    let mut bc_ref = vec![0f32; batch * sc];
    for bi in 0..batch {
        for r in 0..bm {
            for col in 0..bn {
                let mut acc = 0f32;
                for kk in 0..bk {
                    acc += ba[bi * sa + r * bk + kk] * bb[bi * sb + kk * bn + col];
                }
                bc_ref[bi * sc + r * bn + col] = acc;
            }
        }
    }
    let (dba, dbb, dbc) = (
        alloc_f32(&ba),
        alloc_f32(&bb),
        alloc_f32(&vec![0f32; batch * sc]),
    );
    assert_eq!(
        cublasSgemmStridedBatched(
            blas,
            bm as u32,
            bn as u32,
            bk as u32,
            1.0,
            dba,
            sa as u32,
            dbb,
            sb as u32,
            0.0,
            dbc,
            sc as u32,
            batch as u32,
        ),
        CUBLAS_STATUS_SUCCESS
    );
    kernel_errs.push((
        "cublasSgemmStridedBatched",
        max_abs_err(
            "cublasSgemmStridedBatched",
            &read_f32(dbc, batch * sc),
            &bc_ref,
            1e-5,
        ),
    ));
    assert_eq!(cuMemFree_v2(dba), CUDA_SUCCESS);
    assert_eq!(cuMemFree_v2(dbb), CUDA_SUCCESS);
    assert_eq!(cuMemFree_v2(dbc), CUDA_SUCCESS);

    // 3. cudnnConvolutionForwardF32
    let (nb, ci, hi, wi, co, kh, kw, pad, stride) = (2, 2, 6, 6, 2, 3, 3, 1, 1);
    let cin_data: Vec<f32> = (0..nb * ci * hi * wi)
        .map(|i| ((i % 11) as f32) * 0.1 - 0.5)
        .collect();
    let wt_data: Vec<f32> = (0..co * ci * kh * kw)
        .map(|i| ((i % 7) as f32) * 0.15 - 0.3)
        .collect();
    let bias_data = vec![0.25f32, -0.5f32];
    let mut conv_ref = vec![0f32; nb * co * hi * wi];
    for b_i in 0..nb {
        for co_i in 0..co {
            for oy in 0..hi {
                for ox in 0..wi {
                    let mut acc = bias_data[co_i];
                    for ci_i in 0..ci {
                        for ky in 0..kh {
                            for kx in 0..kw {
                                let iy = oy as isize + ky as isize - pad as isize;
                                let ix = ox as isize + kx as isize - pad as isize;
                                if iy >= 0 && iy < hi as isize && ix >= 0 && ix < wi as isize {
                                    let iv = cin_data
                                        [((b_i * ci + ci_i) * hi + iy as usize) * wi + ix as usize];
                                    let wv = wt_data[((co_i * ci + ci_i) * kh + ky) * kw + kx];
                                    acc += iv * wv;
                                }
                            }
                        }
                    }
                    conv_ref[((b_i * co + co_i) * hi + oy) * wi + ox] = acc;
                }
            }
        }
    }
    let (dcin, dwt, dbias, dcout) = (
        alloc_f32(&cin_data),
        alloc_f32(&wt_data),
        alloc_f32(&bias_data),
        alloc_f32(&vec![0f32; conv_ref.len()]),
    );
    assert_eq!(
        cudnnConvolutionForwardF32(
            dnn,
            dcin,
            dwt,
            dbias,
            dcout,
            nb as u32,
            ci as u32,
            hi as u32,
            wi as u32,
            co as u32,
            kh as u32,
            kw as u32,
            pad as u32,
            stride as u32,
        ),
        CUDNN_STATUS_SUCCESS
    );
    kernel_errs.push((
        "cudnnConvolutionForwardF32",
        max_abs_err(
            "cudnnConvolutionForwardF32",
            &read_f32(dcout, conv_ref.len()),
            &conv_ref,
            1e-5,
        ),
    ));
    assert_eq!(cuMemFree_v2(dcin), CUDA_SUCCESS);
    assert_eq!(cuMemFree_v2(dwt), CUDA_SUCCESS);
    assert_eq!(cuMemFree_v2(dbias), CUDA_SUCCESS);
    assert_eq!(cuMemFree_v2(dcout), CUDA_SUCCESS);

    // 4. cudnnLayerNormForwardF32
    let (rows, cols, eps) = (2usize, 16usize, 1e-5f32);
    let x: Vec<f32> = (0..rows * cols)
        .map(|i| ((i % 9) as f32) * 0.4 - 1.5)
        .collect();
    let gamma: Vec<f32> = (0..cols).map(|i| 0.5 + (i as f32) * 0.05).collect();
    let beta_ln: Vec<f32> = (0..cols).map(|i| -0.2 + (i as f32) * 0.02).collect();
    let mut ln_ref = vec![0f32; rows * cols];
    for r in 0..rows {
        let row = &x[r * cols..(r + 1) * cols];
        let mean: f32 = row.iter().sum::<f32>() / cols as f32;
        let var: f32 = row.iter().map(|v| (v - mean) * (v - mean)).sum::<f32>() / cols as f32;
        let inv_std = 1.0 / (var + eps).sqrt();
        for c in 0..cols {
            ln_ref[r * cols + c] = (row[c] - mean) * inv_std * gamma[c] + beta_ln[c];
        }
    }
    let (dx, dgamma, dbeta, dy) = (
        alloc_f32(&x),
        alloc_f32(&gamma),
        alloc_f32(&beta_ln),
        alloc_f32(&vec![0f32; rows * cols]),
    );
    assert_eq!(
        cudnnLayerNormForwardF32(dnn, dx, dgamma, dbeta, dy, rows as u32, cols as u32, eps),
        CUDNN_STATUS_SUCCESS
    );
    kernel_errs.push((
        "cudnnLayerNormForwardF32",
        max_abs_err(
            "cudnnLayerNormForwardF32",
            &read_f32(dy, rows * cols),
            &ln_ref,
            1e-5,
        ),
    ));
    assert_eq!(cuMemFree_v2(dx), CUDA_SUCCESS);
    assert_eq!(cuMemFree_v2(dgamma), CUDA_SUCCESS);
    assert_eq!(cuMemFree_v2(dbeta), CUDA_SUCCESS);
    assert_eq!(cuMemFree_v2(dy), CUDA_SUCCESS);

    // 5. sdpa_attention_f32 (non-causal)
    let (bh, seq, dim) = (2usize, 8usize, 16usize);
    let scale = 1.0f32 / (dim as f32).sqrt();
    let q: Vec<f32> = (0..bh * seq * dim)
        .map(|i| ((i % 7) as f32) * 0.2 - 0.6)
        .collect();
    let k_t: Vec<f32> = (0..bh * seq * dim)
        .map(|i| ((i % 5) as f32) * 0.25 - 0.5)
        .collect();
    let v: Vec<f32> = (0..bh * seq * dim)
        .map(|i| ((i % 11) as f32) * 0.1 - 0.4)
        .collect();
    let mut sdpa_ref = vec![0f32; bh * seq * dim];
    for b_i in 0..bh {
        let base = b_i * seq * dim;
        for qi in 0..seq {
            let mut scores = vec![0f32; seq];
            let mut max_s = f32::NEG_INFINITY;
            for (j, slot) in scores.iter_mut().enumerate() {
                let mut dot = 0f32;
                for d in 0..dim {
                    dot += q[base + qi * dim + d] * k_t[base + j * dim + d];
                }
                let s = dot * scale;
                *slot = s;
                if s > max_s {
                    max_s = s;
                }
            }
            let exps: Vec<f32> = scores.iter().map(|s| (s - max_s).exp()).collect();
            let denom: f32 = exps.iter().sum();
            for d in 0..dim {
                let mut acc = 0f32;
                for j in 0..seq {
                    acc += (exps[j] / denom) * v[base + j * dim + d];
                }
                sdpa_ref[base + qi * dim + d] = acc;
            }
        }
    }
    let (dq, dk, dv, dout) = (
        alloc_f32(&q),
        alloc_f32(&k_t),
        alloc_f32(&v),
        alloc_f32(&vec![0f32; bh * seq * dim]),
    );
    assert_eq!(
        cudnnScaledDotProductAttentionF32(
            dnn, dq, dk, dv, dout, bh as u32, seq as u32, dim as u32, scale, 0,
        ),
        CUDNN_STATUS_SUCCESS
    );
    kernel_errs.push((
        "sdpa_attention_f32",
        max_abs_err(
            "sdpa_attention_f32",
            &read_f32(dout, sdpa_ref.len()),
            &sdpa_ref,
            1e-5,
        ),
    ));
    assert_eq!(cuMemFree_v2(dq), CUDA_SUCCESS);
    assert_eq!(cuMemFree_v2(dk), CUDA_SUCCESS);
    assert_eq!(cuMemFree_v2(dv), CUDA_SUCCESS);
    assert_eq!(cuMemFree_v2(dout), CUDA_SUCCESS);

    // 6. cuda_oxide_saxpy via Driver API
    let len = 128usize;
    let sx: Vec<f32> = (0..len).map(|i| i as f32 * 0.5).collect();
    let sy0: Vec<f32> = (0..len).map(|i| -(i as f32) * 0.25).collect();
    let alpha_sx = 2.0f32;
    let sy_ref: Vec<f32> = sx
        .iter()
        .zip(sy0.iter())
        .map(|(xv, yv)| alpha_sx * xv + yv)
        .collect();
    let (dsx, dsy) = (alloc_f32(&sx), alloc_f32(&sy0));
    validate_disjoint_slices(&[
        DisjointSliceDesc {
            base_ptr: dsx,
            len: len as u64,
            elem_size: 4,
            mutable: false,
        },
        DisjointSliceDesc {
            base_ptr: dsy,
            len: len as u64,
            elem_size: 4,
            mutable: true,
        },
    ])
    .expect("disjoint slices valid");
    let (_, saxpy_fn) = load_ptx_fn(ML_KERNELS_PTX, "cuda_oxide_saxpy");
    let mut px = dsx;
    let mut py = dsy;
    let mut plen = len as u32;
    let mut pa = alpha_sx;
    let mut saxpy_params = [
        (&mut px as *mut u64).cast::<c_void>(),
        (&mut py as *mut u64).cast::<c_void>(),
        (&mut plen as *mut u32).cast::<c_void>(),
        (&mut pa as *mut f32).cast::<c_void>(),
    ];
    // SAFETY: Valid function handle and parameter array matching `cuda_oxide_saxpy`.
    unsafe {
        assert_eq!(
            cuLaunchKernel(
                saxpy_fn,
                (len as u32).div_ceil(SIMT_BLOCK_THREADS),
                1,
                1,
                SIMT_BLOCK_THREADS,
                1,
                1,
                0,
                ptr::null_mut(),
                saxpy_params.as_mut_ptr(),
                ptr::null_mut(),
            ),
            CUDA_SUCCESS
        );
    }
    kernel_errs.push((
        "cuda_oxide_saxpy",
        max_abs_err("cuda_oxide_saxpy", &read_f32(dsy, len), &sy_ref, 1e-5),
    ));
    assert_eq!(cuMemFree_v2(dsx), CUDA_SUCCESS);
    assert_eq!(cuMemFree_v2(dsy), CUDA_SUCCESS);

    // 7. cutile_gemm_f32
    let (gemm_entry, gemm_ptx, gemm_local) =
        elysian_cuda_vk::cuda_rust::lower_tile_to_ptx(&TileKernelDesc::gemm_8x8_f32())
            .expect("lower cutile gemm");
    let (_, gemm_fn) = load_ptx_fn(&gemm_ptx, gemm_entry);
    let (da8, db8, dc8) = (
        alloc_f32(&ba[..64]),
        alloc_f32(&bb[..64]),
        alloc_f32(&vec![0f32; 64]),
    );
    let mut g_a = da8;
    let mut g_b = db8;
    let mut g_c = dc8;
    let mut g_m = 8u32;
    let mut g_n = 8u32;
    let mut g_k = 8u32;
    let mut g_alpha = 1.0f32;
    let mut g_beta = 0.0f32;
    let mut gemm_params = [
        (&mut g_a as *mut u64).cast::<c_void>(),
        (&mut g_b as *mut u64).cast::<c_void>(),
        (&mut g_c as *mut u64).cast::<c_void>(),
        (&mut g_m as *mut u32).cast::<c_void>(),
        (&mut g_n as *mut u32).cast::<c_void>(),
        (&mut g_k as *mut u32).cast::<c_void>(),
        (&mut g_alpha as *mut f32).cast::<c_void>(),
        (&mut g_beta as *mut f32).cast::<c_void>(),
    ];
    // SAFETY: Valid function handle and parameter array matching `cutile_gemm_f32`.
    unsafe {
        assert_eq!(
            cuLaunchKernel(
                gemm_fn,
                1,
                1,
                1,
                gemm_local[0],
                gemm_local[1],
                gemm_local[2],
                0,
                ptr::null_mut(),
                gemm_params.as_mut_ptr(),
                ptr::null_mut(),
            ),
            CUDA_SUCCESS
        );
    }
    kernel_errs.push((
        "cutile_gemm_f32",
        max_abs_err("cutile_gemm_f32", &read_f32(dc8, 64), &bc_ref[..64], 1e-5),
    ));
    assert_eq!(cuMemFree_v2(da8), CUDA_SUCCESS);
    assert_eq!(cuMemFree_v2(db8), CUDA_SUCCESS);
    assert_eq!(cuMemFree_v2(dc8), CUDA_SUCCESS);

    // 8. cutile_flash_attn_f32
    let (flash_entry, flash_ptx, flash_local) =
        elysian_cuda_vk::cuda_rust::lower_tile_to_ptx(&TileKernelDesc::flash_attention_f32(16))
            .expect("lower cutile flash attn");
    let (_, flash_fn) = load_ptx_fn(&flash_ptx, flash_entry);
    let (dq_f, dk_f, dv_f, dout_f) = (
        alloc_f32(&q),
        alloc_f32(&k_t),
        alloc_f32(&v),
        alloc_f32(&vec![0f32; bh * seq * dim]),
    );
    let mut f_q = dq_f;
    let mut f_k = dk_f;
    let mut f_v = dv_f;
    let mut f_o = dout_f;
    let mut f_seq = seq as u32;
    let mut f_dim = dim as u32;
    let mut f_scale = scale;
    let mut f_causal = 0u32;
    let mut flash_params = [
        (&mut f_q as *mut u64).cast::<c_void>(),
        (&mut f_k as *mut u64).cast::<c_void>(),
        (&mut f_v as *mut u64).cast::<c_void>(),
        (&mut f_o as *mut u64).cast::<c_void>(),
        (&mut f_seq as *mut u32).cast::<c_void>(),
        (&mut f_dim as *mut u32).cast::<c_void>(),
        (&mut f_scale as *mut f32).cast::<c_void>(),
        (&mut f_causal as *mut u32).cast::<c_void>(),
    ];
    // SAFETY: Valid function handle and parameter array matching `cutile_flash_attn_f32`.
    unsafe {
        assert_eq!(
            cuLaunchKernel(
                flash_fn,
                seq as u32,
                1,
                bh as u32,
                flash_local[0],
                flash_local[1],
                flash_local[2],
                0,
                ptr::null_mut(),
                flash_params.as_mut_ptr(),
                ptr::null_mut(),
            ),
            CUDA_SUCCESS
        );
    }
    kernel_errs.push((
        "cutile_flash_attn_f32",
        max_abs_err(
            "cutile_flash_attn_f32",
            &read_f32(dout_f, sdpa_ref.len()),
            &sdpa_ref,
            1e-5,
        ),
    ));
    assert_eq!(cuMemFree_v2(dq_f), CUDA_SUCCESS);
    assert_eq!(cuMemFree_v2(dk_f), CUDA_SUCCESS);
    assert_eq!(cuMemFree_v2(dv_f), CUDA_SUCCESS);
    assert_eq!(cuMemFree_v2(dout_f), CUDA_SUCCESS);

    for (name, err) in &kernel_errs {
        println!("PASS_KERNEL {name} max_err={err:.2e}");
    }

    // Verify VkPipelineCache persistence when env var is set.
    let mut cache_bytes = 0usize;
    if let Ok(cache_path) = std::env::var("ELYSIAN_CUDA_VK_PIPELINE_CACHE")
        && !cache_path.is_empty()
    {
        cache_bytes = flush_vulkan_pipeline_cache().unwrap_or(0);
        let meta = std::fs::metadata(&cache_path).expect("pipeline cache file written");
        assert!(meta.len() > 0, "pipeline cache file is empty");
        println!("PIPELINE_CACHE path=\"{cache_path}\" bytes={}", meta.len());
    }

    // Optional wall-clock GEMM + DtoD VRAM bandwidth benchmark.
    if std::env::var("ELYSIAN_CUDA_VK_BENCH").as_deref() == Ok("1") {
        let bench_gemm = |dim_n: usize, iters: usize| -> (f64, f64) {
            let mat_a: Vec<f32> = (0..dim_n * dim_n)
                .map(|i| ((i % 13) as f32) * 0.05 - 0.3)
                .collect();
            let mat_b: Vec<f32> = (0..dim_n * dim_n)
                .map(|i| ((i % 17) as f32) * 0.04 - 0.25)
                .collect();
            let mat_c = vec![0f32; dim_n * dim_n];
            let (da_b, db_b, dc_b) = (alloc_f32(&mat_a), alloc_f32(&mat_b), alloc_f32(&mat_c));
            // Warmup dispatch (compiles/caches pipeline).
            assert_eq!(
                cublasSgemm_v2(
                    blas,
                    dim_n as u32,
                    dim_n as u32,
                    dim_n as u32,
                    1.0,
                    da_b,
                    db_b,
                    0.0,
                    dc_b,
                ),
                CUBLAS_STATUS_SUCCESS
            );
            assert_eq!(cuCtxSynchronize(), CUDA_SUCCESS);
            let t0 = Instant::now();
            for _ in 0..iters {
                assert_eq!(
                    cublasSgemm_v2(
                        blas,
                        dim_n as u32,
                        dim_n as u32,
                        dim_n as u32,
                        1.0,
                        da_b,
                        db_b,
                        0.0,
                        dc_b,
                    ),
                    CUBLAS_STATUS_SUCCESS
                );
            }
            assert_eq!(cuCtxSynchronize(), CUDA_SUCCESS);
            let dt = t0.elapsed().as_secs_f64();
            assert_eq!(cuMemFree_v2(da_b), CUDA_SUCCESS);
            assert_eq!(cuMemFree_v2(db_b), CUDA_SUCCESS);
            assert_eq!(cuMemFree_v2(dc_b), CUDA_SUCCESS);
            let avg_ms = (dt * 1000.0) / (iters as f64);
            let flops = 2.0 * (dim_n as f64).powi(3) * (iters as f64);
            let gflops = flops / dt / 1e9;
            (avg_ms, gflops)
        };

        let (g256_ms, g256_gflops) = bench_gemm(256, 3);
        let (g512_ms, g512_gflops) = if info.device_type == VK_PHYSICAL_DEVICE_TYPE_CPU {
            bench_gemm(512, 1)
        } else {
            bench_gemm(512, 3)
        };

        let dtod_bytes = 16 * 1024 * 1024usize;
        let dtod_iters = 8usize;
        let mut s_buf: CUdeviceptr = 0;
        let mut d_buf: CUdeviceptr = 0;
        let init_host = vec![0xA5u8; dtod_bytes];
        // SAFETY: Valid pointers and matching byte lengths.
        unsafe {
            assert_eq!(cuMemAlloc_v2(&mut s_buf, dtod_bytes), CUDA_SUCCESS);
            assert_eq!(cuMemAlloc_v2(&mut d_buf, dtod_bytes), CUDA_SUCCESS);
            assert_eq!(
                cuMemcpyHtoD_v2(s_buf, init_host.as_ptr().cast::<c_void>(), dtod_bytes),
                CUDA_SUCCESS
            );
        }
        assert_eq!(cuMemcpyDtoD_v2(d_buf, s_buf, dtod_bytes), CUDA_SUCCESS);
        let t0 = Instant::now();
        for _ in 0..dtod_iters {
            assert_eq!(cuMemcpyDtoD_v2(d_buf, s_buf, dtod_bytes), CUDA_SUCCESS);
        }
        let dt_copy = t0.elapsed().as_secs_f64();
        let copy_ms = (dt_copy * 1000.0) / (dtod_iters as f64);
        let copy_gibs = ((dtod_bytes * dtod_iters) as f64) / dt_copy / (1024.0 * 1024.0 * 1024.0);
        assert_eq!(cuMemFree_v2(s_buf), CUDA_SUCCESS);
        assert_eq!(cuMemFree_v2(d_buf), CUDA_SUCCESS);

        let (dispatches, desc_skips) =
            elysian_cuda_vk::vulkan_dispatch_cache_stats().unwrap_or((0, 0));
        assert!(
            desc_skips > 0,
            "expected descriptor cache skips during repeated GEMM bench, got dispatches={dispatches} skips={desc_skips}"
        );
        println!("DISPATCH_CACHE dispatches={dispatches} desc_update_skips={desc_skips}");

        let errs_json = kernel_errs
            .iter()
            .map(|(k, v)| format!("\"{k}\":{v:.3e}"))
            .collect::<Vec<_>>()
            .join(",");
        println!(
            "BENCH_JSON:{{\"device\":\"{}\",\"vendor_id\":\"0x{:04x}\",\"api_version\":\"{}.{}.{}\",\"device_type\":{},\"total_mem_bytes\":{},\"is_rebar\":{},\"has_device_local\":{},\"subgroup_size\":{},\"has_fp16\":{},\"has_cooperative_matrix\":{},\"has_dmabuf_interop\":{},\"compute_queue_family\":{},\"has_dedicated_compute_queue\":{},\"transfer_queue_family\":{},\"memory_tiers\":{{\"rebar\":{},\"device_local_staged\":{},\"host_visible\":{}}},\"pipeline_cache_bytes\":{},\"gemm_256_ms\":{:.3},\"gemm_256_gflops\":{:.3},\"gemm_512_ms\":{:.3},\"gemm_512_gflops\":{:.3},\"dtod_16mib_ms\":{:.3},\"dtod_16mib_gibs\":{:.3},\"kernel_max_err\":{{{}}}}}",
            json_escape(&info.name),
            info.vendor_id,
            (info.api_version >> 22) & 0x7f,
            (info.api_version >> 12) & 0x3ff,
            info.api_version & 0xfff,
            info.device_type,
            info.total_mem_bytes,
            info.is_rebar,
            info.has_device_local,
            info.subgroup_size,
            info.has_fp16,
            info.has_cooperative_matrix,
            info.has_dmabuf_interop,
            info.compute_queue_family,
            info.has_dedicated_compute_queue,
            info.transfer_queue_family,
            rebar_cnt,
            staged_cnt,
            host_cnt,
            cache_bytes,
            g256_ms,
            g256_gflops,
            g512_ms,
            g512_gflops,
            copy_ms,
            copy_gibs,
            errs_json,
        );
    }

    assert_eq!(cublasDestroy_v2(blas), CUBLAS_STATUS_SUCCESS);
    assert_eq!(cudnnDestroy(dnn), CUDNN_STATUS_SUCCESS);
}
