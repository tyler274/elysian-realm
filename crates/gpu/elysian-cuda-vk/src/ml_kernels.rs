//! Embedded PTX 8.0 compute kernels for ML runtime shims (`libcublas`,
//! `libcublasLt`, `libcudnn`), CUDA Graphs, and `NVIDIA/cuda-rust` tracks.
//!
//! Every kernel uses only instructions lowered by `elysian-cuda-vk-core::spirv`
//! (`StorageBuffer` descriptors, `<= 128 B` push constants, optional
//! `Workgroup` shared memory, `bar.sync 0`, and structured single-block loops
//! using `selp`-guarded index clamping). All generated SPIR-V 1.5 modules are
//! validated with Khronos `spirv-val --target-env vulkan1.3` in tests.

/// Workgroup size used by `sgemm_tiled` and `sgemm_batched` (`8x8` threads).
pub const GEMM_TILE_DIM: u32 = 8;
/// Workgroup dimension used by `sgemm_tiled_32x32` (`16x16` threads).
pub const GEMM_FAST_BLOCK_DIM: u32 = 16;
/// Output tile edge length computed per workgroup by `sgemm_tiled_32x32` (`2x2` per thread).
pub const GEMM_FAST_TILE_DIM: u32 = 32;
/// Workgroup size used by `layernorm_f32`, `rmsnorm_f32`, `softmax_f32`, and
/// `sdpa_attention_f32` (one workgroup per row/query, 1D layout).
pub const ROW_BLOCK_THREADS: u32 = 64;
/// Workgroup size used by `conv2d_nchw` (`8x8` output pixels per workgroup).
pub const CONV_BLOCK_DIM: u32 = 8;
/// Workgroup size used by `cuda_oxide_saxpy`.
pub const SIMT_BLOCK_THREADS: u32 = 64;

/// Combined PTX 8.0 module containing all ML runtime kernels.
pub const ML_KERNELS_PTX: &str = r#"
.version 8.0
.target sm_80
.address_size 64

// C[i, j] = alpha * sum_k A[i, k] * B[k, j] + beta * C[i, j]
// Grid: (ceil(N/8), ceil(M/8), 1), Block: (8, 8, 1)
// Shared memory: 64 floats tileA + 64 floats tileB (512 B total).
.visible .entry sgemm_tiled(
    .param .u64 ptr_a,
    .param .u64 ptr_b,
    .param .u64 ptr_c,
    .param .u32 m,
    .param .u32 n,
    .param .u32 k_dim,
    .param .f32 alpha,
    .param .f32 beta
)
{
    .shared .align 4 .f32 tile_ab[128];
    .reg .pred %p<6>;
    .reg .b32 %r<28>;
    .reg .f32 %f<10>;
    .reg .b64 %rd<16>;

    mov.u32 %r0, %tid.x;
    mov.u32 %r1, %tid.y;
    mov.u32 %r2, %ctaid.x;
    mov.u32 %r3, %ctaid.y;

    // row = ctaid.y * 8 + tid.y, col = ctaid.x * 8 + tid.x
    mad.lo.u32 %r4, %r3, 8, %r1;
    mad.lo.u32 %r5, %r2, 8, %r0;
    // tid_flat = tid.y * 8 + tid.x
    mad.lo.u32 %r6, %r1, 8, %r0;

    ld.param.u32 %r7, [m];
    ld.param.u32 %r8, [n];
    ld.param.u32 %r9, [k_dim];
    ld.param.f32 %f0, [alpha];
    ld.param.f32 %f1, [beta];

    ld.param.u64 %rd0, [ptr_a];
    ld.param.u64 %rd1, [ptr_b];
    ld.param.u64 %rd2, [ptr_c];

    // acc = 0.0, t = 0
    mov.f32 %f2, 0f00000000;
    mov.u32 %r10, 0;
    // Overflow-free num_tiles = (k_dim == 0) ? 0 : ((k_dim - 1) >> 3) + 1
    setp.eq.u32 %p0, %r9, 0;
    @%p0 bra WRITE_OUT;
    sub.u32 %r11, %r9, 1;
    shr.u32 %r11, %r11, 3;
    add.u32 %r11, %r11, 1;

TILE_LOOP:
    // Load A[row, t*8 + tid.x] into tile_ab[tid_flat]
    mad.lo.u32 %r12, %r10, 8, %r0;
    setp.lt.u32 %p1, %r4, %r7;
    setp.lt.u32 %p2, %r12, %r9;
    selp.u32 %r13, 1, 0, %p1;
    selp.u32 %r14, 1, 0, %p2;
    and.b32 %r13, %r13, %r14;
    setp.ne.u32 %p1, %r13, 0;
    selp.u32 %r13, %r4, 0, %p1;
    selp.u32 %r14, %r12, 0, %p1;
    mad.lo.u32 %r15, %r13, %r9, %r14;
    mul.wide.u32 %rd3, %r15, 4;
    add.u64 %rd4, %rd0, %rd3;
    ld.global.f32 %f3, [%rd4];
    selp.f32 %f3, %f3, 0f00000000, %p1;
    mul.wide.u32 %rd5, %r6, 4;
    st.shared.f32 [tile_ab+%rd5], %f3;

    // Load B[t*8 + tid.y, col] into tile_ab[64 + tid_flat]
    mad.lo.u32 %r16, %r10, 8, %r1;
    setp.lt.u32 %p3, %r16, %r9;
    setp.lt.u32 %p4, %r5, %r8;
    selp.u32 %r17, 1, 0, %p3;
    selp.u32 %r18, 1, 0, %p4;
    and.b32 %r17, %r17, %r18;
    setp.ne.u32 %p3, %r17, 0;
    selp.u32 %r17, %r16, 0, %p3;
    selp.u32 %r18, %r5, 0, %p3;
    mad.lo.u32 %r19, %r17, %r8, %r18;
    mul.wide.u32 %rd6, %r19, 4;
    add.u64 %rd7, %rd1, %rd6;
    ld.global.f32 %f4, [%rd7];
    selp.f32 %f4, %f4, 0f00000000, %p3;
    add.u32 %r20, %r6, 64;
    mul.wide.u32 %rd8, %r20, 4;
    st.shared.f32 [tile_ab+%rd8], %f4;

    bar.sync 0;

    // Unrolled inner dot over 8 tile elements: row_base = tid.y * 8
    mul.lo.u32 %r21, %r1, 8;
    // j = 0
    mul.wide.u32 %rd9, %r21, 4;
    ld.shared.f32 %f5, [tile_ab+%rd9];
    add.u32 %r22, %r0, 64;
    mul.wide.u32 %rd10, %r22, 4;
    ld.shared.f32 %f6, [tile_ab+%rd10];
    fma.rn.f32 %f2, %f5, %f6, %f2;
    // j = 1
    add.u32 %r23, %r21, 1;
    mul.wide.u32 %rd9, %r23, 4;
    ld.shared.f32 %f5, [tile_ab+%rd9];
    add.u32 %r22, %r0, 72;
    mul.wide.u32 %rd10, %r22, 4;
    ld.shared.f32 %f6, [tile_ab+%rd10];
    fma.rn.f32 %f2, %f5, %f6, %f2;
    // j = 2
    add.u32 %r23, %r21, 2;
    mul.wide.u32 %rd9, %r23, 4;
    ld.shared.f32 %f5, [tile_ab+%rd9];
    add.u32 %r22, %r0, 80;
    mul.wide.u32 %rd10, %r22, 4;
    ld.shared.f32 %f6, [tile_ab+%rd10];
    fma.rn.f32 %f2, %f5, %f6, %f2;
    // j = 3
    add.u32 %r23, %r21, 3;
    mul.wide.u32 %rd9, %r23, 4;
    ld.shared.f32 %f5, [tile_ab+%rd9];
    add.u32 %r22, %r0, 88;
    mul.wide.u32 %rd10, %r22, 4;
    ld.shared.f32 %f6, [tile_ab+%rd10];
    fma.rn.f32 %f2, %f5, %f6, %f2;
    // j = 4
    add.u32 %r23, %r21, 4;
    mul.wide.u32 %rd9, %r23, 4;
    ld.shared.f32 %f5, [tile_ab+%rd9];
    add.u32 %r22, %r0, 96;
    mul.wide.u32 %rd10, %r22, 4;
    ld.shared.f32 %f6, [tile_ab+%rd10];
    fma.rn.f32 %f2, %f5, %f6, %f2;
    // j = 5
    add.u32 %r23, %r21, 5;
    mul.wide.u32 %rd9, %r23, 4;
    ld.shared.f32 %f5, [tile_ab+%rd9];
    add.u32 %r22, %r0, 104;
    mul.wide.u32 %rd10, %r22, 4;
    ld.shared.f32 %f6, [tile_ab+%rd10];
    fma.rn.f32 %f2, %f5, %f6, %f2;
    // j = 6
    add.u32 %r23, %r21, 6;
    mul.wide.u32 %rd9, %r23, 4;
    ld.shared.f32 %f5, [tile_ab+%rd9];
    add.u32 %r22, %r0, 112;
    mul.wide.u32 %rd10, %r22, 4;
    ld.shared.f32 %f6, [tile_ab+%rd10];
    fma.rn.f32 %f2, %f5, %f6, %f2;
    // j = 7
    add.u32 %r23, %r21, 7;
    mul.wide.u32 %rd9, %r23, 4;
    ld.shared.f32 %f5, [tile_ab+%rd9];
    add.u32 %r22, %r0, 120;
    mul.wide.u32 %rd10, %r22, 4;
    ld.shared.f32 %f6, [tile_ab+%rd10];
    fma.rn.f32 %f2, %f5, %f6, %f2;

    bar.sync 0;

    add.u32 %r10, %r10, 1;
    setp.lt.u32 %p5, %r10, %r11;
    @%p5 bra TILE_LOOP;

WRITE_OUT:
    setp.lt.u32 %p1, %r4, %r7;
    setp.lt.u32 %p2, %r5, %r8;
    selp.u32 %r13, 1, 0, %p1;
    selp.u32 %r14, 1, 0, %p2;
    and.b32 %r13, %r13, %r14;
    setp.ne.u32 %p1, %r13, 0;
    @!%p1 bra DONE;
    mad.lo.u32 %r24, %r4, %r8, %r5;
    mul.wide.u32 %rd11, %r24, 4;
    add.u64 %rd12, %rd2, %rd11;
    ld.global.f32 %f7, [%rd12];
    mul.f32 %f8, %f0, %f2;
    fma.rn.f32 %f9, %f1, %f7, %f8;
    st.global.f32 [%rd12], %f9;
DONE:
    ret;
}

// Strided batched GEMM: Grid (ceil(N/8), ceil(M/8), batch), Block (8, 8, 1)
.visible .entry sgemm_batched(
    .param .u64 ptr_a,
    .param .u64 ptr_b,
    .param .u64 ptr_c,
    .param .u32 m,
    .param .u32 n,
    .param .u32 k_dim,
    .param .u32 stride_a,
    .param .u32 stride_b,
    .param .u32 stride_c,
    .param .f32 alpha,
    .param .f32 beta
)
{
    .shared .align 4 .f32 tile_ab[128];
    .reg .pred %p<6>;
    .reg .b32 %r<32>;
    .reg .f32 %f<10>;
    .reg .b64 %rd<18>;

    mov.u32 %r0, %tid.x;
    mov.u32 %r1, %tid.y;
    mov.u32 %r2, %ctaid.x;
    mov.u32 %r3, %ctaid.y;
    mov.u32 %r25, %ctaid.z;

    mad.lo.u32 %r4, %r3, 8, %r1;
    mad.lo.u32 %r5, %r2, 8, %r0;
    mad.lo.u32 %r6, %r1, 8, %r0;

    ld.param.u32 %r7, [m];
    ld.param.u32 %r8, [n];
    ld.param.u32 %r9, [k_dim];
    ld.param.u32 %r26, [stride_a];
    ld.param.u32 %r27, [stride_b];
    ld.param.u32 %r28, [stride_c];
    ld.param.f32 %f0, [alpha];
    ld.param.f32 %f1, [beta];

    ld.param.u64 %rd0, [ptr_a];
    ld.param.u64 %rd1, [ptr_b];
    ld.param.u64 %rd2, [ptr_c];

    mul.lo.u32 %r29, %r25, %r26;
    mul.lo.u32 %r30, %r25, %r27;
    mul.lo.u32 %r31, %r25, %r28;
    mul.wide.u32 %rd13, %r29, 4;
    mul.wide.u32 %rd14, %r30, 4;
    mul.wide.u32 %rd15, %r31, 4;
    add.u64 %rd0, %rd0, %rd13;
    add.u64 %rd1, %rd1, %rd14;
    add.u64 %rd2, %rd2, %rd15;

    mov.f32 %f2, 0f00000000;
    mov.u32 %r10, 0;
    // Overflow-free num_tiles = (k_dim == 0) ? 0 : ((k_dim - 1) >> 3) + 1
    setp.eq.u32 %p0, %r9, 0;
    @%p0 bra WRITE_OUT;
    sub.u32 %r11, %r9, 1;
    shr.u32 %r11, %r11, 3;
    add.u32 %r11, %r11, 1;

TILE_LOOP:
    mad.lo.u32 %r12, %r10, 8, %r0;
    setp.lt.u32 %p1, %r4, %r7;
    setp.lt.u32 %p2, %r12, %r9;
    selp.u32 %r13, 1, 0, %p1;
    selp.u32 %r14, 1, 0, %p2;
    and.b32 %r13, %r13, %r14;
    setp.ne.u32 %p1, %r13, 0;
    selp.u32 %r13, %r4, 0, %p1;
    selp.u32 %r14, %r12, 0, %p1;
    mad.lo.u32 %r15, %r13, %r9, %r14;
    mul.wide.u32 %rd3, %r15, 4;
    add.u64 %rd4, %rd0, %rd3;
    ld.global.f32 %f3, [%rd4];
    selp.f32 %f3, %f3, 0f00000000, %p1;
    mul.wide.u32 %rd5, %r6, 4;
    st.shared.f32 [tile_ab+%rd5], %f3;

    mad.lo.u32 %r16, %r10, 8, %r1;
    setp.lt.u32 %p3, %r16, %r9;
    setp.lt.u32 %p4, %r5, %r8;
    selp.u32 %r17, 1, 0, %p3;
    selp.u32 %r18, 1, 0, %p4;
    and.b32 %r17, %r17, %r18;
    setp.ne.u32 %p3, %r17, 0;
    selp.u32 %r17, %r16, 0, %p3;
    selp.u32 %r18, %r5, 0, %p3;
    mad.lo.u32 %r19, %r17, %r8, %r18;
    mul.wide.u32 %rd6, %r19, 4;
    add.u64 %rd7, %rd1, %rd6;
    ld.global.f32 %f4, [%rd7];
    selp.f32 %f4, %f4, 0f00000000, %p3;
    add.u32 %r20, %r6, 64;
    mul.wide.u32 %rd8, %r20, 4;
    st.shared.f32 [tile_ab+%rd8], %f4;

    bar.sync 0;

    mul.lo.u32 %r21, %r1, 8;
    mul.wide.u32 %rd9, %r21, 4;
    ld.shared.f32 %f5, [tile_ab+%rd9];
    add.u32 %r22, %r0, 64;
    mul.wide.u32 %rd10, %r22, 4;
    ld.shared.f32 %f6, [tile_ab+%rd10];
    fma.rn.f32 %f2, %f5, %f6, %f2;
    add.u32 %r23, %r21, 1;
    mul.wide.u32 %rd9, %r23, 4;
    ld.shared.f32 %f5, [tile_ab+%rd9];
    add.u32 %r22, %r0, 72;
    mul.wide.u32 %rd10, %r22, 4;
    ld.shared.f32 %f6, [tile_ab+%rd10];
    fma.rn.f32 %f2, %f5, %f6, %f2;
    add.u32 %r23, %r21, 2;
    mul.wide.u32 %rd9, %r23, 4;
    ld.shared.f32 %f5, [tile_ab+%rd9];
    add.u32 %r22, %r0, 80;
    mul.wide.u32 %rd10, %r22, 4;
    ld.shared.f32 %f6, [tile_ab+%rd10];
    fma.rn.f32 %f2, %f5, %f6, %f2;
    add.u32 %r23, %r21, 3;
    mul.wide.u32 %rd9, %r23, 4;
    ld.shared.f32 %f5, [tile_ab+%rd9];
    add.u32 %r22, %r0, 88;
    mul.wide.u32 %rd10, %r22, 4;
    ld.shared.f32 %f6, [tile_ab+%rd10];
    fma.rn.f32 %f2, %f5, %f6, %f2;
    add.u32 %r23, %r21, 4;
    mul.wide.u32 %rd9, %r23, 4;
    ld.shared.f32 %f5, [tile_ab+%rd9];
    add.u32 %r22, %r0, 96;
    mul.wide.u32 %rd10, %r22, 4;
    ld.shared.f32 %f6, [tile_ab+%rd10];
    fma.rn.f32 %f2, %f5, %f6, %f2;
    add.u32 %r23, %r21, 5;
    mul.wide.u32 %rd9, %r23, 4;
    ld.shared.f32 %f5, [tile_ab+%rd9];
    add.u32 %r22, %r0, 104;
    mul.wide.u32 %rd10, %r22, 4;
    ld.shared.f32 %f6, [tile_ab+%rd10];
    fma.rn.f32 %f2, %f5, %f6, %f2;
    add.u32 %r23, %r21, 6;
    mul.wide.u32 %rd9, %r23, 4;
    ld.shared.f32 %f5, [tile_ab+%rd9];
    add.u32 %r22, %r0, 112;
    mul.wide.u32 %rd10, %r22, 4;
    ld.shared.f32 %f6, [tile_ab+%rd10];
    fma.rn.f32 %f2, %f5, %f6, %f2;
    add.u32 %r23, %r21, 7;
    mul.wide.u32 %rd9, %r23, 4;
    ld.shared.f32 %f5, [tile_ab+%rd9];
    add.u32 %r22, %r0, 120;
    mul.wide.u32 %rd10, %r22, 4;
    ld.shared.f32 %f6, [tile_ab+%rd10];
    fma.rn.f32 %f2, %f5, %f6, %f2;

    bar.sync 0;

    add.u32 %r10, %r10, 1;
    setp.lt.u32 %p5, %r10, %r11;
    @%p5 bra TILE_LOOP;

WRITE_OUT:
    setp.lt.u32 %p1, %r4, %r7;
    setp.lt.u32 %p2, %r5, %r8;
    selp.u32 %r13, 1, 0, %p1;
    selp.u32 %r14, 1, 0, %p2;
    and.b32 %r13, %r13, %r14;
    setp.ne.u32 %p1, %r13, 0;
    @!%p1 bra DONE;
    mad.lo.u32 %r24, %r4, %r8, %r5;
    mul.wide.u32 %rd11, %r24, 4;
    add.u64 %rd12, %rd2, %rd11;
    ld.global.f32 %f7, [%rd12];
    mul.f32 %f8, %f0, %f2;
    fma.rn.f32 %f9, %f1, %f7, %f8;
    st.global.f32 [%rd12], %f9;
DONE:
    ret;
}

// NCHW Conv2D: Grid (ceil(OW/8), ceil(OH/8), N * C_out), Block (8, 8, 1)
// Single-block loop over total = C_in * KH * KW.
.visible .entry conv2d_nchw(
    .param .u64 ptr_in,
    .param .u64 ptr_wt,
    .param .u64 ptr_bias,
    .param .u64 ptr_out,
    .param .u32 c_in,
    .param .u32 h_in,
    .param .u32 w_in,
    .param .u32 c_out,
    .param .u32 kh,
    .param .u32 kw,
    .param .u32 pad,
    .param .u32 stride
)
{
    .reg .pred %p<6>;
    .reg .b32 %r<40>;
    .reg .f32 %f<6>;
    .reg .b64 %rd<12>;

    mad.lo.u32 %r0, %ctaid.x, 8, %tid.x;
    mad.lo.u32 %r1, %ctaid.y, 8, %tid.y;
    mov.u32 %r2, %ctaid.z;

    ld.param.u32 %r3, [c_in];
    ld.param.u32 %r4, [h_in];
    ld.param.u32 %r5, [w_in];
    ld.param.u32 %r6, [c_out];
    ld.param.u32 %r7, [kh];
    ld.param.u32 %r8, [kw];
    ld.param.u32 %r9, [pad];
    ld.param.u32 %r10, [stride];

    // batch = ctaid.z / c_out, co = ctaid.z % c_out
    div.u32 %r11, %r2, %r6;
    rem.u32 %r12, %r2, %r6;

    // oh = (h_in + 2*pad - kh) / stride + 1
    shl.b32 %r13, %r9, 1;
    add.u32 %r14, %r4, %r13;
    sub.u32 %r14, %r14, %r7;
    div.u32 %r14, %r14, %r10;
    add.u32 %r14, %r14, 1;

    // ow = (w_in + 2*pad - kw) / stride + 1
    add.u32 %r15, %r5, %r13;
    sub.u32 %r15, %r15, %r8;
    div.u32 %r15, %r15, %r10;
    add.u32 %r15, %r15, 1;

    setp.lt.u32 %p0, %r1, %r14;
    setp.lt.u32 %p1, %r0, %r15;
    selp.u32 %r16, 1, 0, %p0;
    selp.u32 %r17, 1, 0, %p1;
    and.b32 %r16, %r16, %r17;
    setp.ne.u32 %p0, %r16, 0;
    @!%p0 bra DONE;

    ld.param.u64 %rd0, [ptr_in];
    ld.param.u64 %rd1, [ptr_wt];
    ld.param.u64 %rd2, [ptr_bias];
    ld.param.u64 %rd3, [ptr_out];

    // acc = bias[co]
    mul.wide.u32 %rd4, %r12, 4;
    add.u64 %rd5, %rd2, %rd4;
    ld.global.f32 %f0, [%rd5];

    // kh_kw = kh * kw, total = c_in * kh_kw
    mul.lo.u32 %r16, %r7, %r8;
    mul.lo.u32 %r17, %r3, %r16;
    // in_hw = h_in * w_in
    mul.lo.u32 %r18, %r4, %r5;
    // in_batch_base = batch * c_in * in_hw
    mul.lo.u32 %r19, %r11, %r3;
    mul.lo.u32 %r19, %r19, %r18;
    // wt_co_base = co * total
    mul.lo.u32 %r20, %r12, %r17;

    // Signed oy_base = oy * stride - pad, ox_base = ox * stride - pad
    mul.lo.u32 %r21, %r1, %r10;
    sub.s32 %r21, %r21, %r9;
    mul.lo.u32 %r22, %r0, %r10;
    sub.s32 %r22, %r22, %r9;

    mov.u32 %r23, 0;
CONV_LOOP:
    // ci = idx / kh_kw, rem_hw = idx % kh_kw
    div.u32 %r24, %r23, %r16;
    rem.u32 %r25, %r23, %r16;
    // ky = rem_hw / kw, kx = rem_hw % kw
    div.u32 %r26, %r25, %r8;
    rem.u32 %r27, %r25, %r8;
    add.s32 %r28, %r21, %r26;
    add.s32 %r29, %r22, %r27;

    // valid = (0 <= iy < h_in) && (0 <= ix < w_in)
    setp.ge.s32 %p1, %r28, 0;
    setp.lt.s32 %p2, %r28, %r4;
    setp.ge.s32 %p3, %r29, 0;
    setp.lt.s32 %p4, %r29, %r5;
    selp.u32 %r30, 1, 0, %p1;
    selp.u32 %r31, 1, 0, %p2;
    and.b32 %r30, %r30, %r31;
    selp.u32 %r31, 1, 0, %p3;
    and.b32 %r30, %r30, %r31;
    selp.u32 %r31, 1, 0, %p4;
    and.b32 %r30, %r30, %r31;
    setp.ne.u32 %p1, %r30, 0;

    selp.u32 %r30, %r28, 0, %p1;
    selp.u32 %r31, %r29, 0, %p1;
    mad.lo.u32 %r32, %r24, %r18, %r19;
    mad.lo.u32 %r33, %r30, %r5, %r31;
    add.u32 %r32, %r32, %r33;
    mul.wide.u32 %rd6, %r32, 4;
    add.u64 %rd7, %rd0, %rd6;
    ld.global.f32 %f1, [%rd7];
    selp.f32 %f1, %f1, 0f00000000, %p1;

    add.u32 %r34, %r20, %r23;
    mul.wide.u32 %rd8, %r34, 4;
    add.u64 %rd9, %rd1, %rd8;
    ld.global.f32 %f2, [%rd9];
    fma.rn.f32 %f0, %f1, %f2, %f0;

    add.u32 %r23, %r23, 1;
    setp.lt.u32 %p5, %r23, %r17;
    @%p5 bra CONV_LOOP;

    // out_idx = ((batch * c_out + co) * oh + oy) * ow + ox
    mad.lo.u32 %r35, %r2, %r14, %r1;
    mad.lo.u32 %r35, %r35, %r15, %r0;
    mul.wide.u32 %rd10, %r35, 4;
    add.u64 %rd11, %rd3, %rd10;
    st.global.f32 [%rd11], %f0;
DONE:
    ret;
}

// LayerNorm forward: Grid (rows, 1, 1), Block (64, 1, 1)
// y[r, c] = ((x[r, c] - mean) * rsqrt(var + eps)) * gamma[c] + beta[c]
.visible .entry layernorm_f32(
    .param .u64 ptr_x,
    .param .u64 ptr_gamma,
    .param .u64 ptr_beta,
    .param .u64 ptr_y,
    .param .u32 rows,
    .param .u32 cols,
    .param .f32 eps
)
{
    .shared .align 4 .f32 sdata[64];
    .reg .pred %p<4>;
    .reg .b32 %r<16>;
    .reg .f32 %f<16>;
    .reg .b64 %rd<16>;

    mov.u32 %r0, %tid.x;
    mov.u32 %r1, %ctaid.x;
    ld.param.u32 %r2, [rows];
    ld.param.u32 %r3, [cols];
    ld.param.f32 %f0, [eps];
    setp.ge.u32 %p0, %r1, %r2;
    @%p0 bra DONE;

    ld.param.u64 %rd0, [ptr_x];
    ld.param.u64 %rd1, [ptr_gamma];
    ld.param.u64 %rd2, [ptr_beta];
    ld.param.u64 %rd3, [ptr_y];

    mul.lo.u32 %r4, %r1, %r3;
    cvt.rn.f32.u32 %f1, %r3;
    div.rn.f32 %f2, 1.0, %f1;

    // Pass 1: thread-local sum for mean.
    mov.f32 %f3, 0f00000000;
    mov.u32 %r5, %r0;
SUM_LOOP:
    setp.lt.u32 %p1, %r5, %r3;
    selp.u32 %r6, %r5, 0, %p1;
    add.u32 %r7, %r4, %r6;
    mul.wide.u32 %rd4, %r7, 4;
    add.u64 %rd5, %rd0, %rd4;
    ld.global.f32 %f4, [%rd5];
    selp.f32 %f4, %f4, 0f00000000, %p1;
    add.f32 %f3, %f3, %f4;
    add.u32 %r5, %r5, 64;
    setp.lt.u32 %p2, %r5, %r3;
    @%p2 bra SUM_LOOP;

    mul.wide.u32 %rd6, %r0, 4;
    st.shared.f32 [sdata+%rd6], %f3;
    bar.sync 0;

    // Reduction for mean (64 -> 1).
    mov.u32 %r8, 32;
RED_SUM:
    setp.lt.u32 %p1, %r0, %r8;
    add.u32 %r9, %r0, %r8;
    selp.u32 %r9, %r9, %r0, %p1;
    mul.wide.u32 %rd7, %r9, 4;
    ld.shared.f32 %f4, [sdata+%rd6];
    ld.shared.f32 %f5, [sdata+%rd7];
    bar.sync 0;
    add.f32 %f6, %f4, %f5;
    selp.f32 %f4, %f6, %f4, %p1;
    st.shared.f32 [sdata+%rd6], %f4;
    bar.sync 0;
    shr.u32 %r8, %r8, 1;
    setp.gt.u32 %p2, %r8, 0;
    @%p2 bra RED_SUM;

    mul.wide.u32 %rd8, 0, 4;
    ld.shared.f32 %f7, [sdata+%rd8];
    bar.sync 0;
    mul.f32 %f7, %f7, %f2;

    // Pass 2: thread-local variance sum.
    mov.f32 %f3, 0f00000000;
    mov.u32 %r5, %r0;
VAR_LOOP:
    setp.lt.u32 %p1, %r5, %r3;
    selp.u32 %r6, %r5, 0, %p1;
    add.u32 %r7, %r4, %r6;
    mul.wide.u32 %rd4, %r7, 4;
    add.u64 %rd5, %rd0, %rd4;
    ld.global.f32 %f4, [%rd5];
    sub.f32 %f4, %f4, %f7;
    mul.f32 %f4, %f4, %f4;
    selp.f32 %f4, %f4, 0f00000000, %p1;
    add.f32 %f3, %f3, %f4;
    add.u32 %r5, %r5, 64;
    setp.lt.u32 %p2, %r5, %r3;
    @%p2 bra VAR_LOOP;

    st.shared.f32 [sdata+%rd6], %f3;
    bar.sync 0;

    mov.u32 %r8, 32;
RED_VAR:
    setp.lt.u32 %p1, %r0, %r8;
    add.u32 %r9, %r0, %r8;
    selp.u32 %r9, %r9, %r0, %p1;
    mul.wide.u32 %rd7, %r9, 4;
    ld.shared.f32 %f4, [sdata+%rd6];
    ld.shared.f32 %f5, [sdata+%rd7];
    bar.sync 0;
    add.f32 %f6, %f4, %f5;
    selp.f32 %f4, %f6, %f4, %p1;
    st.shared.f32 [sdata+%rd6], %f4;
    bar.sync 0;
    shr.u32 %r8, %r8, 1;
    setp.gt.u32 %p2, %r8, 0;
    @%p2 bra RED_VAR;

    ld.shared.f32 %f8, [sdata+%rd8];
    fma.rn.f32 %f8, %f8, %f2, %f0;

    // inv_std = rsqrt(var + eps) via IEEE-754 initial guess + 3 Newton-Raphson steps.
    mul.f32 %f9, %f8, 0.5;
    mov.b32 %r10, %f8;
    shr.u32 %r10, %r10, 1;
    sub.u32 %r10, 1597463007, %r10;
    mov.b32 %f10, %r10;
    // NR step 1
    mul.f32 %f11, %f10, %f10;
    mul.f32 %f11, %f9, %f11;
    sub.f32 %f11, 1.5, %f11;
    mul.f32 %f10, %f10, %f11;
    // NR step 2
    mul.f32 %f11, %f10, %f10;
    mul.f32 %f11, %f9, %f11;
    sub.f32 %f11, 1.5, %f11;
    mul.f32 %f10, %f10, %f11;
    // NR step 3
    mul.f32 %f11, %f10, %f10;
    mul.f32 %f11, %f9, %f11;
    sub.f32 %f11, 1.5, %f11;
    mul.f32 %f10, %f10, %f11;

    // Pass 3: write normalized output.
    mov.u32 %r5, %r0;
NORM_LOOP:
    setp.lt.u32 %p1, %r5, %r3;
    selp.u32 %r6, %r5, 0, %p1;
    add.u32 %r7, %r4, %r6;
    mul.wide.u32 %rd4, %r7, 4;
    add.u64 %rd5, %rd0, %rd4;
    ld.global.f32 %f4, [%rd5];
    mul.wide.u32 %rd9, %r6, 4;
    add.u64 %rd10, %rd1, %rd9;
    ld.global.f32 %f12, [%rd10];
    add.u64 %rd11, %rd2, %rd9;
    ld.global.f32 %f13, [%rd11];
    sub.f32 %f14, %f4, %f7;
    mul.f32 %f14, %f14, %f10;
    fma.rn.f32 %f15, %f14, %f12, %f13;
    add.u64 %rd12, %rd3, %rd4;
    @%p1 st.global.f32 [%rd12], %f15;
    add.u32 %r5, %r5, 64;
    setp.lt.u32 %p2, %r5, %r3;
    @%p2 bra NORM_LOOP;
DONE:
    ret;
}

// RMSNorm forward: Grid (rows, 1, 1), Block (64, 1, 1)
// y[r, c] = x[r, c] * rsqrt(mean(x[r]^2) + eps) * weight[c]
.visible .entry rmsnorm_f32(
    .param .u64 ptr_x,
    .param .u64 ptr_w,
    .param .u64 ptr_y,
    .param .u32 rows,
    .param .u32 cols,
    .param .f32 eps
)
{
    .shared .align 4 .f32 sdata[64];
    .reg .pred %p<4>;
    .reg .b32 %r<16>;
    .reg .f32 %f<14>;
    .reg .b64 %rd<14>;

    mov.u32 %r0, %tid.x;
    mov.u32 %r1, %ctaid.x;
    ld.param.u32 %r2, [rows];
    ld.param.u32 %r3, [cols];
    ld.param.f32 %f0, [eps];
    setp.ge.u32 %p0, %r1, %r2;
    @%p0 bra DONE;

    ld.param.u64 %rd0, [ptr_x];
    ld.param.u64 %rd1, [ptr_w];
    ld.param.u64 %rd2, [ptr_y];

    mul.lo.u32 %r4, %r1, %r3;
    cvt.rn.f32.u32 %f1, %r3;
    div.rn.f32 %f2, 1.0, %f1;

    mov.f32 %f3, 0f00000000;
    mov.u32 %r5, %r0;
SQ_LOOP:
    setp.lt.u32 %p1, %r5, %r3;
    selp.u32 %r6, %r5, 0, %p1;
    add.u32 %r7, %r4, %r6;
    mul.wide.u32 %rd4, %r7, 4;
    add.u64 %rd5, %rd0, %rd4;
    ld.global.f32 %f4, [%rd5];
    mul.f32 %f4, %f4, %f4;
    selp.f32 %f4, %f4, 0f00000000, %p1;
    add.f32 %f3, %f3, %f4;
    add.u32 %r5, %r5, 64;
    setp.lt.u32 %p2, %r5, %r3;
    @%p2 bra SQ_LOOP;

    mul.wide.u32 %rd6, %r0, 4;
    st.shared.f32 [sdata+%rd6], %f3;
    bar.sync 0;

    mov.u32 %r8, 32;
RED_SQ:
    setp.lt.u32 %p1, %r0, %r8;
    add.u32 %r9, %r0, %r8;
    selp.u32 %r9, %r9, %r0, %p1;
    mul.wide.u32 %rd7, %r9, 4;
    ld.shared.f32 %f4, [sdata+%rd6];
    ld.shared.f32 %f5, [sdata+%rd7];
    bar.sync 0;
    add.f32 %f6, %f4, %f5;
    selp.f32 %f4, %f6, %f4, %p1;
    st.shared.f32 [sdata+%rd6], %f4;
    bar.sync 0;
    shr.u32 %r8, %r8, 1;
    setp.gt.u32 %p2, %r8, 0;
    @%p2 bra RED_SQ;

    mul.wide.u32 %rd8, 0, 4;
    ld.shared.f32 %f8, [sdata+%rd8];
    fma.rn.f32 %f8, %f8, %f2, %f0;

    mul.f32 %f9, %f8, 0.5;
    mov.b32 %r10, %f8;
    shr.u32 %r10, %r10, 1;
    sub.u32 %r10, 1597463007, %r10;
    mov.b32 %f10, %r10;
    mul.f32 %f11, %f10, %f10;
    mul.f32 %f11, %f9, %f11;
    sub.f32 %f11, 1.5, %f11;
    mul.f32 %f10, %f10, %f11;
    mul.f32 %f11, %f10, %f10;
    mul.f32 %f11, %f9, %f11;
    sub.f32 %f11, 1.5, %f11;
    mul.f32 %f10, %f10, %f11;
    mul.f32 %f11, %f10, %f10;
    mul.f32 %f11, %f9, %f11;
    sub.f32 %f11, 1.5, %f11;
    mul.f32 %f10, %f10, %f11;

    mov.u32 %r5, %r0;
RMS_OUT:
    setp.lt.u32 %p1, %r5, %r3;
    selp.u32 %r6, %r5, 0, %p1;
    add.u32 %r7, %r4, %r6;
    mul.wide.u32 %rd4, %r7, 4;
    add.u64 %rd5, %rd0, %rd4;
    ld.global.f32 %f4, [%rd5];
    mul.wide.u32 %rd9, %r6, 4;
    add.u64 %rd10, %rd1, %rd9;
    ld.global.f32 %f12, [%rd10];
    mul.f32 %f13, %f4, %f10;
    mul.f32 %f13, %f13, %f12;
    add.u64 %rd11, %rd2, %rd4;
    @%p1 st.global.f32 [%rd11], %f13;
    add.u32 %r5, %r5, 64;
    setp.lt.u32 %p2, %r5, %r3;
    @%p2 bra RMS_OUT;
DONE:
    ret;
}

// Numerically stable row-wise Softmax: Grid (rows, 1, 1), Block (64, 1, 1)
// Uses IEEE-754 range-reduced degree-5 Horner exp(x - max) in pure f32.
.visible .entry softmax_f32(
    .param .u64 ptr_x,
    .param .u64 ptr_y,
    .param .u32 rows,
    .param .u32 cols
)
{
    .shared .align 4 .f32 sdata[64];
    .reg .pred %p<5>;
    .reg .b32 %r<16>;
    .reg .f32 %f<18>;
    .reg .b64 %rd<12>;

    mov.u32 %r0, %tid.x;
    mov.u32 %r1, %ctaid.x;
    ld.param.u32 %r2, [rows];
    ld.param.u32 %r3, [cols];
    setp.ge.u32 %p0, %r1, %r2;
    @%p0 bra DONE;

    ld.param.u64 %rd0, [ptr_x];
    ld.param.u64 %rd1, [ptr_y];
    mul.lo.u32 %r4, %r1, %r3;

    // Pass 1: find row max.
    mov.f32 %f0, 0fff7fffff;
    mov.u32 %r5, %r0;
MAX_LOOP:
    setp.lt.u32 %p1, %r5, %r3;
    selp.u32 %r6, %r5, 0, %p1;
    add.u32 %r7, %r4, %r6;
    mul.wide.u32 %rd2, %r7, 4;
    add.u64 %rd3, %rd0, %rd2;
    ld.global.f32 %f1, [%rd3];
    selp.f32 %f1, %f1, 0fff7fffff, %p1;
    max.f32 %f0, %f0, %f1;
    add.u32 %r5, %r5, 64;
    setp.lt.u32 %p2, %r5, %r3;
    @%p2 bra MAX_LOOP;

    mul.wide.u32 %rd4, %r0, 4;
    st.shared.f32 [sdata+%rd4], %f0;
    bar.sync 0;

    mov.u32 %r8, 32;
RED_MAX:
    setp.lt.u32 %p1, %r0, %r8;
    add.u32 %r9, %r0, %r8;
    selp.u32 %r9, %r9, %r0, %p1;
    mul.wide.u32 %rd5, %r9, 4;
    ld.shared.f32 %f1, [sdata+%rd4];
    ld.shared.f32 %f2, [sdata+%rd5];
    bar.sync 0;
    max.f32 %f3, %f1, %f2;
    selp.f32 %f1, %f3, %f1, %p1;
    st.shared.f32 [sdata+%rd4], %f1;
    bar.sync 0;
    shr.u32 %r8, %r8, 1;
    setp.gt.u32 %p2, %r8, 0;
    @%p2 bra RED_MAX;

    mul.wide.u32 %rd6, 0, 4;
    ld.shared.f32 %f4, [sdata+%rd6];
    bar.sync 0;

    // Pass 2: compute exp(x - max) and accumulate sum.
    mov.f32 %f5, 0f00000000;
    mov.u32 %r5, %r0;
EXP_LOOP:
    setp.lt.u32 %p1, %r5, %r3;
    selp.u32 %r6, %r5, 0, %p1;
    add.u32 %r7, %r4, %r6;
    mul.wide.u32 %rd2, %r7, 4;
    add.u64 %rd3, %rd0, %rd2;
    ld.global.f32 %f6, [%rd3];
    sub.f32 %f6, %f6, %f4;
    // Clamp to [-80.0, 0.0]
    max.f32 %f7, %f6, 0fc2a00000;
    setp.lt.f32 %p3, %f6, 0fc2a00000;
    // k = round(x * LOG2E)
    mul.f32 %f8, %f7, 0f3fb8aa3b;
    setp.ge.f32 %p4, %f8, 0f00000000;
    selp.f32 %f9, 0.5, -0.5, %p4;
    add.f32 %f8, %f8, %f9;
    cvt.rzi.s32.f32 %r10, %f8;
    cvt.rn.f32.s32 %f10, %r10;
    // r = x - k * LN2
    fma.rn.f32 %f11, %f10, 0fbf317218, %f7;
    // Degree-5 Horner poly for exp(r)
    fma.rn.f32 %f12, %f11, 0f3c088889, 0f3d2aaaab;
    fma.rn.f32 %f12, %f12, %f11, 0f3e2aaaab;
    fma.rn.f32 %f12, %f12, %f11, 0.5;
    fma.rn.f32 %f12, %f12, %f11, 1.0;
    fma.rn.f32 %f12, %f12, %f11, 1.0;
    // scale = 2^k = bitcast((k + 127) << 23)
    add.s32 %r11, %r10, 127;
    shl.b32 %r11, %r11, 23;
    mov.b32 %f13, %r11;
    mul.f32 %f14, %f12, %f13;
    selp.f32 %f14, 0f00000000, %f14, %p3;
    selp.f32 %f14, %f14, 0f00000000, %p1;
    add.u64 %rd7, %rd1, %rd2;
    @%p1 st.global.f32 [%rd7], %f14;
    add.f32 %f5, %f5, %f14;
    add.u32 %r5, %r5, 64;
    setp.lt.u32 %p2, %r5, %r3;
    @%p2 bra EXP_LOOP;

    st.shared.f32 [sdata+%rd4], %f5;
    bar.sync 0;

    mov.u32 %r8, 32;
RED_SUM:
    setp.lt.u32 %p1, %r0, %r8;
    add.u32 %r9, %r0, %r8;
    selp.u32 %r9, %r9, %r0, %p1;
    mul.wide.u32 %rd5, %r9, 4;
    ld.shared.f32 %f1, [sdata+%rd4];
    ld.shared.f32 %f2, [sdata+%rd5];
    bar.sync 0;
    add.f32 %f3, %f1, %f2;
    selp.f32 %f1, %f3, %f1, %p1;
    st.shared.f32 [sdata+%rd4], %f1;
    bar.sync 0;
    shr.u32 %r8, %r8, 1;
    setp.gt.u32 %p2, %r8, 0;
    @%p2 bra RED_SUM;

    ld.shared.f32 %f15, [sdata+%rd6];
    div.rn.f32 %f16, 1.0, %f15;

    // Pass 3: normalize.
    mov.u32 %r5, %r0;
NORM_LOOP:
    setp.lt.u32 %p1, %r5, %r3;
    selp.u32 %r6, %r5, 0, %p1;
    add.u32 %r7, %r4, %r6;
    mul.wide.u32 %rd2, %r7, 4;
    add.u64 %rd7, %rd1, %rd2;
    ld.global.f32 %f17, [%rd7];
    mul.f32 %f17, %f17, %f16;
    @%p1 st.global.f32 [%rd7], %f17;
    add.u32 %r5, %r5, 64;
    setp.lt.u32 %p2, %r5, %r3;
    @%p2 bra NORM_LOOP;
DONE:
    ret;
}

// Scaled dot-product attention (Flash-style online softmax per query row):
// Grid (seq_len, 1, batch_heads), Block (64, 1, 1)
// Supports seq_len <= 1024 and head_dim <= 64 (each lane handles one output dim).
.visible .entry sdpa_attention_f32(
    .param .u64 ptr_q,
    .param .u64 ptr_k,
    .param .u64 ptr_v,
    .param .u64 ptr_out,
    .param .u32 seq_len,
    .param .u32 head_dim,
    .param .f32 scale,
    .param .u32 causal
)
{
    .shared .align 4 .f32 sdata[64];
    .reg .pred %p<6>;
    .reg .b32 %r<20>;
    .reg .f32 %f<22>;
    .reg .b64 %rd<16>;

    mov.u32 %r0, %tid.x;
    mov.u32 %r1, %ctaid.x;
    mov.u32 %r2, %ctaid.z;

    ld.param.u32 %r3, [seq_len];
    ld.param.u32 %r4, [head_dim];
    ld.param.f32 %f0, [scale];
    ld.param.u32 %r5, [causal];

    setp.ge.u32 %p0, %r1, %r3;
    @%p0 bra DONE;

    ld.param.u64 %rd0, [ptr_q];
    ld.param.u64 %rd1, [ptr_k];
    ld.param.u64 %rd2, [ptr_v];
    ld.param.u64 %rd3, [ptr_out];

    // batch_base = ctaid.z * seq_len * head_dim
    mul.lo.u32 %r6, %r3, %r4;
    mul.lo.u32 %r7, %r2, %r6;
    // q_row_base = batch_base + q_idx * head_dim
    mad.lo.u32 %r8, %r1, %r4, %r7;

    // Load q[d] into shared memory sdata[0..head_dim)
    setp.lt.u32 %p1, %r0, %r4;
    selp.u32 %r9, %r0, 0, %p1;
    add.u32 %r10, %r8, %r9;
    mul.wide.u32 %rd4, %r10, 4;
    add.u64 %rd5, %rd0, %rd4;
    ld.global.f32 %f1, [%rd5];
    selp.f32 %f1, %f1, 0f00000000, %p1;
    mul.wide.u32 %rd6, %r0, 4;
    st.shared.f32 [sdata+%rd6], %f1;
    bar.sync 0;

    // Online softmax state per thread (each thread owns output dimension d = tid.x):
    // m_prev = -FLT_MAX, l_prev = 0.0, acc_o = 0.0
    mov.f32 %f2, 0fff7fffff;
    mov.f32 %f3, 0f00000000;
    mov.f32 %f4, 0f00000000;

    // j_end = causal ? (q_idx + 1) : seq_len
    add.u32 %r11, %r1, 1;
    setp.ne.u32 %p2, %r5, 0;
    selp.u32 %r12, %r11, %r3, %p2;

    mov.u32 %r13, 0;
ATTN_K_LOOP:
    // Compute dot(Q[q_idx], K[j]) into %f5 (single-block inner dot over d).
    // Note: since head_dim <= 64, accumulate locally via dot loop using shared Q.
    mad.lo.u32 %r14, %r13, %r4, %r7;
    // Partial term for tid.x: store in temp? Better: every thread reads K[j, d]
    // directly with simple dot product over head_dim? Keep single-block using reduction!
    // Thread tid.x computes Q[d] * K[j, d], reduces across 64 lanes into sdata?
    // Wait: we must not overwrite sdata (which holds Q[d])! Keep Q[d] in register %f1!
    selp.u32 %r15, %r0, 0, %p1;
    add.u32 %r16, %r14, %r15;
    mul.wide.u32 %rd7, %r16, 4;
    add.u64 %rd8, %rd1, %rd7;
    ld.global.f32 %f5, [%rd8];
    mul.f32 %f5, %f1, %f5;
    selp.f32 %f5, %f5, 0f00000000, %p1;
    st.shared.f32 [sdata+%rd6], %f5;
    bar.sync 0;

    // Fixed 6-step butterfly reduction (unrolled, zero nested loops!).
    xor.b32 %r17, %r0, 32;
    mul.wide.u32 %rd9, %r17, 4;
    ld.shared.f32 %f6, [sdata+%rd9];
    bar.sync 0;
    add.f32 %f5, %f5, %f6;
    st.shared.f32 [sdata+%rd6], %f5;
    bar.sync 0;

    xor.b32 %r17, %r0, 16;
    mul.wide.u32 %rd9, %r17, 4;
    ld.shared.f32 %f6, [sdata+%rd9];
    bar.sync 0;
    add.f32 %f5, %f5, %f6;
    st.shared.f32 [sdata+%rd6], %f5;
    bar.sync 0;

    xor.b32 %r17, %r0, 8;
    mul.wide.u32 %rd9, %r17, 4;
    ld.shared.f32 %f6, [sdata+%rd9];
    bar.sync 0;
    add.f32 %f5, %f5, %f6;
    st.shared.f32 [sdata+%rd6], %f5;
    bar.sync 0;

    xor.b32 %r17, %r0, 4;
    mul.wide.u32 %rd9, %r17, 4;
    ld.shared.f32 %f6, [sdata+%rd9];
    bar.sync 0;
    add.f32 %f5, %f5, %f6;
    st.shared.f32 [sdata+%rd6], %f5;
    bar.sync 0;

    xor.b32 %r17, %r0, 2;
    mul.wide.u32 %rd9, %r17, 4;
    ld.shared.f32 %f6, [sdata+%rd9];
    bar.sync 0;
    add.f32 %f5, %f5, %f6;
    st.shared.f32 [sdata+%rd6], %f5;
    bar.sync 0;

    xor.b32 %r17, %r0, 1;
    mul.wide.u32 %rd9, %r17, 4;
    ld.shared.f32 %f6, [sdata+%rd9];
    bar.sync 0;
    add.f32 %f5, %f5, %f6;

    // Now every thread holds full dot product in %f5!
    mul.f32 %f7, %f5, %f0;
    // m_new = max(m_prev, score)
    max.f32 %f8, %f2, %f7;

    // Compute alpha_scale = exp(m_prev - m_new)
    sub.f32 %f9, %f2, %f8;
    max.f32 %f10, %f9, 0fc2a00000;
    setp.lt.f32 %p3, %f9, 0fc2a00000;
    mul.f32 %f11, %f10, 0f3fb8aa3b;
    setp.ge.f32 %p4, %f11, 0f00000000;
    selp.f32 %f12, 0.5, -0.5, %p4;
    add.f32 %f11, %f11, %f12;
    cvt.rzi.s32.f32 %r18, %f11;
    cvt.rn.f32.s32 %f13, %r18;
    fma.rn.f32 %f14, %f13, 0fbf317218, %f10;
    fma.rn.f32 %f15, %f14, 0f3c088889, 0f3d2aaaab;
    fma.rn.f32 %f15, %f15, %f14, 0f3e2aaaab;
    fma.rn.f32 %f15, %f15, %f14, 0.5;
    fma.rn.f32 %f15, %f15, %f14, 1.0;
    fma.rn.f32 %f15, %f15, %f14, 1.0;
    add.s32 %r19, %r18, 127;
    shl.b32 %r19, %r19, 23;
    mov.b32 %f16, %r19;
    mul.f32 %f17, %f15, %f16;
    selp.f32 %f17, 0f00000000, %f17, %p3;

    // Compute p_j = exp(score - m_new)
    sub.f32 %f9, %f7, %f8;
    max.f32 %f10, %f9, 0fc2a00000;
    setp.lt.f32 %p3, %f9, 0fc2a00000;
    mul.f32 %f11, %f10, 0f3fb8aa3b;
    setp.ge.f32 %p4, %f11, 0f00000000;
    selp.f32 %f12, 0.5, -0.5, %p4;
    add.f32 %f11, %f11, %f12;
    cvt.rzi.s32.f32 %r18, %f11;
    cvt.rn.f32.s32 %f13, %r18;
    fma.rn.f32 %f14, %f13, 0fbf317218, %f10;
    fma.rn.f32 %f15, %f14, 0f3c088889, 0f3d2aaaab;
    fma.rn.f32 %f15, %f15, %f14, 0f3e2aaaab;
    fma.rn.f32 %f15, %f15, %f14, 0.5;
    fma.rn.f32 %f15, %f15, %f14, 1.0;
    fma.rn.f32 %f15, %f15, %f14, 1.0;
    add.s32 %r19, %r18, 127;
    shl.b32 %r19, %r19, 23;
    mov.b32 %f16, %r19;
    mul.f32 %f18, %f15, %f16;
    selp.f32 %f18, 0f00000000, %f18, %p3;

    // Update online normalizer and output accumulator:
    // l = l * alpha_scale + p_j
    fma.rn.f32 %f3, %f3, %f17, %f18;
    // Load V[j, d]
    add.u64 %rd10, %rd2, %rd7;
    ld.global.f32 %f19, [%rd10];
    // acc_o = acc_o * alpha_scale + p_j * V[j, d]
    mul.f32 %f20, %f4, %f17;
    fma.rn.f32 %f4, %f18, %f19, %f20;
    mov.f32 %f2, %f8;

    add.u32 %r13, %r13, 1;
    setp.lt.u32 %p5, %r13, %r12;
    @%p5 bra ATTN_K_LOOP;

    // Write out[q_idx, d] = acc_o / l
    @!%p1 bra DONE;
    div.rn.f32 %f21, %f4, %f3;
    add.u64 %rd11, %rd3, %rd4;
    st.global.f32 [%rd11], %f21;
DONE:
    ret;
}

// cuda-oxide SIMT track: DisjointSlice SAXPY kernel.
.visible .entry cuda_oxide_saxpy(
    .param .u64 ptr_x,
    .param .u64 ptr_y,
    .param .u32 len,
    .param .f32 alpha
)
{
    .reg .pred %p<2>;
    .reg .b32 %r<4>;
    .reg .f32 %f<4>;
    .reg .b64 %rd<6>;

    mad.lo.u32 %r0, %ctaid.x, %ntid.x, %tid.x;
    ld.param.u32 %r1, [len];
    setp.ge.u32 %p0, %r0, %r1;
    @%p0 bra DONE;

    ld.param.f32 %f0, [alpha];
    ld.param.u64 %rd0, [ptr_x];
    ld.param.u64 %rd1, [ptr_y];
    mul.wide.u32 %rd2, %r0, 4;
    add.u64 %rd3, %rd0, %rd2;
    add.u64 %rd4, %rd1, %rd2;
    ld.global.f32 %f1, [%rd3];
    ld.global.f32 %f2, [%rd4];
    fma.rn.f32 %f3, %f0, %f1, %f2;
    st.global.f32 [%rd4], %f3;
DONE:
    ret;
}

// High-throughput register-blocked GEMM: C = alpha * (A @ B) + beta * C
// Grid: (ceil(N/32), ceil(M/32), 1), Block: (16, 16, 1) (256 threads).
// Each thread computes a 2x2 output sub-tile: (row0, col0), (row0, col1),
// (row1, col0), (row1, col1) where row1=row0+16 and col1=col0+16 so all global
// B loads and C stores are fully coalesced across tx.
// Shared memory: 32x8 A tile + 8x32 B tile = 512 floats (2 KiB total).
.visible .entry sgemm_tiled_32x32(
    .param .u64 ptr_a,
    .param .u64 ptr_b,
    .param .u64 ptr_c,
    .param .u32 m,
    .param .u32 n,
    .param .u32 k_dim,
    .param .f32 alpha,
    .param .f32 beta
)
{
    .shared .align 4 .f32 tile_ab[512];
    .reg .pred %p<6>;
    .reg .b32 %r<32>;
    .reg .f32 %f<16>;
    .reg .b64 %rd<12>;

    mov.u32 %r0, %tid.x;
    mov.u32 %r1, %tid.y;
    mov.u32 %r2, %ctaid.x;
    mov.u32 %r3, %ctaid.y;

    // tid_flat = ty * 16 + tx (0..255)
    mad.lo.u32 %r4, %r1, 16, %r0;
    // block origin: row_base = ctaid.y * 32, col_base = ctaid.x * 32
    mad.lo.u32 %r5, %r3, 32, 0;
    mad.lo.u32 %r6, %r2, 32, 0;
    // thread output coordinates (2x2 stride-16 for coalesced access)
    add.u32 %r7, %r5, %r1;
    add.u32 %r8, %r7, 16;
    add.u32 %r9, %r6, %r0;
    add.u32 %r10, %r9, 16;

    // A loader coordinates (32 rows x 8 cols): a_row = tid_flat >> 3, a_k = tid_flat & 7
    shr.u32 %r11, %r4, 3;
    and.b32 %r12, %r4, 7;
    add.u32 %r13, %r5, %r11;

    // B loader coordinates (8 rows x 32 cols): b_k = tid_flat >> 5, b_col = tid_flat & 31
    shr.u32 %r14, %r4, 5;
    and.b32 %r15, %r4, 31;
    add.u32 %r16, %r6, %r15;

    ld.param.u32 %r17, [m];
    ld.param.u32 %r18, [n];
    ld.param.u32 %r19, [k_dim];
    ld.param.f32 %f0, [alpha];
    ld.param.f32 %f1, [beta];

    ld.param.u64 %rd0, [ptr_a];
    ld.param.u64 %rd1, [ptr_b];
    ld.param.u64 %rd2, [ptr_c];

    // 4 register accumulators
    mov.f32 %f2, 0f00000000;
    mov.f32 %f3, 0f00000000;
    mov.f32 %f4, 0f00000000;
    mov.f32 %f5, 0f00000000;

    mov.u32 %r20, 0;
    // Overflow-free num_tiles = (k_dim == 0) ? 0 : ((k_dim - 1) >> 3) + 1
    setp.eq.u32 %p0, %r19, 0;
    @%p0 bra WRITE_OUT;
    sub.u32 %r21, %r19, 1;
    shr.u32 %r21, %r21, 3;
    add.u32 %r21, %r21, 1;

TILE_LOOP:
    // Load A[row_base + a_row, t*8 + a_k] -> tile_ab[tid_flat]
    mad.lo.u32 %r22, %r20, 8, %r12;
    setp.lt.u32 %p1, %r13, %r17;
    setp.lt.u32 %p2, %r22, %r19;
    selp.u32 %r23, 1, 0, %p1;
    selp.u32 %r24, 1, 0, %p2;
    and.b32 %r23, %r23, %r24;
    setp.ne.u32 %p1, %r23, 0;
    selp.u32 %r23, %r13, 0, %p1;
    selp.u32 %r24, %r22, 0, %p1;
    mad.lo.u32 %r25, %r23, %r19, %r24;
    mul.wide.u32 %rd3, %r25, 4;
    add.u64 %rd4, %rd0, %rd3;
    ld.global.f32 %f6, [%rd4];
    selp.f32 %f6, %f6, 0f00000000, %p1;
    mul.wide.u32 %rd5, %r4, 4;
    st.shared.f32 [tile_ab+%rd5], %f6;

    // Load B[t*8 + b_k, col_base + b_col] -> tile_ab[256 + tid_flat]
    mad.lo.u32 %r26, %r20, 8, %r14;
    setp.lt.u32 %p3, %r26, %r19;
    setp.lt.u32 %p4, %r16, %r18;
    selp.u32 %r23, 1, 0, %p3;
    selp.u32 %r24, 1, 0, %p4;
    and.b32 %r23, %r23, %r24;
    setp.ne.u32 %p3, %r23, 0;
    selp.u32 %r23, %r26, 0, %p3;
    selp.u32 %r24, %r16, 0, %p3;
    mad.lo.u32 %r25, %r23, %r18, %r24;
    mul.wide.u32 %rd6, %r25, 4;
    add.u64 %rd7, %rd1, %rd6;
    ld.global.f32 %f7, [%rd7];
    selp.f32 %f7, %f7, 0f00000000, %p3;
    add.u32 %r27, %r4, 256;
    mul.wide.u32 %rd8, %r27, 4;
    st.shared.f32 [tile_ab+%rd8], %f7;

    bar.sync 0;

    // a0_base = ty * 8, a1_base = ty * 8 + 128
    // b0_base = 256 + tx, b1_base = 272 + tx
    mul.lo.u32 %r28, %r1, 8;
    // kk = 0
    mul.wide.u32 %rd9, %r28, 4;
    ld.shared.f32 %f8, [tile_ab+%rd9];
    add.u32 %r29, %r28, 128;
    mul.wide.u32 %rd10, %r29, 4;
    ld.shared.f32 %f9, [tile_ab+%rd10];
    add.u32 %r30, %r0, 256;
    mul.wide.u32 %rd9, %r30, 4;
    ld.shared.f32 %f10, [tile_ab+%rd9];
    add.u32 %r31, %r0, 272;
    mul.wide.u32 %rd10, %r31, 4;
    ld.shared.f32 %f11, [tile_ab+%rd10];
    fma.rn.f32 %f2, %f8, %f10, %f2;
    fma.rn.f32 %f3, %f8, %f11, %f3;
    fma.rn.f32 %f4, %f9, %f10, %f4;
    fma.rn.f32 %f5, %f9, %f11, %f5;
    // kk = 1
    add.u32 %r29, %r28, 1;
    mul.wide.u32 %rd9, %r29, 4;
    ld.shared.f32 %f8, [tile_ab+%rd9];
    add.u32 %r29, %r28, 129;
    mul.wide.u32 %rd10, %r29, 4;
    ld.shared.f32 %f9, [tile_ab+%rd10];
    add.u32 %r30, %r0, 288;
    mul.wide.u32 %rd9, %r30, 4;
    ld.shared.f32 %f10, [tile_ab+%rd9];
    add.u32 %r31, %r0, 304;
    mul.wide.u32 %rd10, %r31, 4;
    ld.shared.f32 %f11, [tile_ab+%rd10];
    fma.rn.f32 %f2, %f8, %f10, %f2;
    fma.rn.f32 %f3, %f8, %f11, %f3;
    fma.rn.f32 %f4, %f9, %f10, %f4;
    fma.rn.f32 %f5, %f9, %f11, %f5;
    // kk = 2
    add.u32 %r29, %r28, 2;
    mul.wide.u32 %rd9, %r29, 4;
    ld.shared.f32 %f8, [tile_ab+%rd9];
    add.u32 %r29, %r28, 130;
    mul.wide.u32 %rd10, %r29, 4;
    ld.shared.f32 %f9, [tile_ab+%rd10];
    add.u32 %r30, %r0, 320;
    mul.wide.u32 %rd9, %r30, 4;
    ld.shared.f32 %f10, [tile_ab+%rd9];
    add.u32 %r31, %r0, 336;
    mul.wide.u32 %rd10, %r31, 4;
    ld.shared.f32 %f11, [tile_ab+%rd10];
    fma.rn.f32 %f2, %f8, %f10, %f2;
    fma.rn.f32 %f3, %f8, %f11, %f3;
    fma.rn.f32 %f4, %f9, %f10, %f4;
    fma.rn.f32 %f5, %f9, %f11, %f5;
    // kk = 3
    add.u32 %r29, %r28, 3;
    mul.wide.u32 %rd9, %r29, 4;
    ld.shared.f32 %f8, [tile_ab+%rd9];
    add.u32 %r29, %r28, 131;
    mul.wide.u32 %rd10, %r29, 4;
    ld.shared.f32 %f9, [tile_ab+%rd10];
    add.u32 %r30, %r0, 352;
    mul.wide.u32 %rd9, %r30, 4;
    ld.shared.f32 %f10, [tile_ab+%rd9];
    add.u32 %r31, %r0, 368;
    mul.wide.u32 %rd10, %r31, 4;
    ld.shared.f32 %f11, [tile_ab+%rd10];
    fma.rn.f32 %f2, %f8, %f10, %f2;
    fma.rn.f32 %f3, %f8, %f11, %f3;
    fma.rn.f32 %f4, %f9, %f10, %f4;
    fma.rn.f32 %f5, %f9, %f11, %f5;
    // kk = 4
    add.u32 %r29, %r28, 4;
    mul.wide.u32 %rd9, %r29, 4;
    ld.shared.f32 %f8, [tile_ab+%rd9];
    add.u32 %r29, %r28, 132;
    mul.wide.u32 %rd10, %r29, 4;
    ld.shared.f32 %f9, [tile_ab+%rd10];
    add.u32 %r30, %r0, 384;
    mul.wide.u32 %rd9, %r30, 4;
    ld.shared.f32 %f10, [tile_ab+%rd9];
    add.u32 %r31, %r0, 400;
    mul.wide.u32 %rd10, %r31, 4;
    ld.shared.f32 %f11, [tile_ab+%rd10];
    fma.rn.f32 %f2, %f8, %f10, %f2;
    fma.rn.f32 %f3, %f8, %f11, %f3;
    fma.rn.f32 %f4, %f9, %f10, %f4;
    fma.rn.f32 %f5, %f9, %f11, %f5;
    // kk = 5
    add.u32 %r29, %r28, 5;
    mul.wide.u32 %rd9, %r29, 4;
    ld.shared.f32 %f8, [tile_ab+%rd9];
    add.u32 %r29, %r28, 133;
    mul.wide.u32 %rd10, %r29, 4;
    ld.shared.f32 %f9, [tile_ab+%rd10];
    add.u32 %r30, %r0, 416;
    mul.wide.u32 %rd9, %r30, 4;
    ld.shared.f32 %f10, [tile_ab+%rd9];
    add.u32 %r31, %r0, 432;
    mul.wide.u32 %rd10, %r31, 4;
    ld.shared.f32 %f11, [tile_ab+%rd10];
    fma.rn.f32 %f2, %f8, %f10, %f2;
    fma.rn.f32 %f3, %f8, %f11, %f3;
    fma.rn.f32 %f4, %f9, %f10, %f4;
    fma.rn.f32 %f5, %f9, %f11, %f5;
    // kk = 6
    add.u32 %r29, %r28, 6;
    mul.wide.u32 %rd9, %r29, 4;
    ld.shared.f32 %f8, [tile_ab+%rd9];
    add.u32 %r29, %r28, 134;
    mul.wide.u32 %rd10, %r29, 4;
    ld.shared.f32 %f9, [tile_ab+%rd10];
    add.u32 %r30, %r0, 448;
    mul.wide.u32 %rd9, %r30, 4;
    ld.shared.f32 %f10, [tile_ab+%rd9];
    add.u32 %r31, %r0, 464;
    mul.wide.u32 %rd10, %r31, 4;
    ld.shared.f32 %f11, [tile_ab+%rd10];
    fma.rn.f32 %f2, %f8, %f10, %f2;
    fma.rn.f32 %f3, %f8, %f11, %f3;
    fma.rn.f32 %f4, %f9, %f10, %f4;
    fma.rn.f32 %f5, %f9, %f11, %f5;
    // kk = 7
    add.u32 %r29, %r28, 7;
    mul.wide.u32 %rd9, %r29, 4;
    ld.shared.f32 %f8, [tile_ab+%rd9];
    add.u32 %r29, %r28, 135;
    mul.wide.u32 %rd10, %r29, 4;
    ld.shared.f32 %f9, [tile_ab+%rd10];
    add.u32 %r30, %r0, 480;
    mul.wide.u32 %rd9, %r30, 4;
    ld.shared.f32 %f10, [tile_ab+%rd9];
    add.u32 %r31, %r0, 496;
    mul.wide.u32 %rd10, %r31, 4;
    ld.shared.f32 %f11, [tile_ab+%rd10];
    fma.rn.f32 %f2, %f8, %f10, %f2;
    fma.rn.f32 %f3, %f8, %f11, %f3;
    fma.rn.f32 %f4, %f9, %f10, %f4;
    fma.rn.f32 %f5, %f9, %f11, %f5;

    bar.sync 0;

    add.u32 %r20, %r20, 1;
    setp.lt.u32 %p5, %r20, %r21;
    @%p5 bra TILE_LOOP;

WRITE_OUT:
    // (r0, c0)
    setp.lt.u32 %p1, %r7, %r17;
    setp.lt.u32 %p2, %r9, %r18;
    selp.u32 %r23, 1, 0, %p1;
    selp.u32 %r24, 1, 0, %p2;
    and.b32 %r23, %r23, %r24;
    setp.ne.u32 %p1, %r23, 0;
    @!%p1 bra OUT_01;
    mad.lo.u32 %r25, %r7, %r18, %r9;
    mul.wide.u32 %rd11, %r25, 4;
    add.u64 %rd11, %rd2, %rd11;
    ld.global.f32 %f12, [%rd11];
    mul.f32 %f13, %f0, %f2;
    fma.rn.f32 %f14, %f1, %f12, %f13;
    st.global.f32 [%rd11], %f14;
OUT_01:
    // (r0, c1)
    setp.lt.u32 %p1, %r7, %r17;
    setp.lt.u32 %p2, %r10, %r18;
    selp.u32 %r23, 1, 0, %p1;
    selp.u32 %r24, 1, 0, %p2;
    and.b32 %r23, %r23, %r24;
    setp.ne.u32 %p1, %r23, 0;
    @!%p1 bra OUT_10;
    mad.lo.u32 %r25, %r7, %r18, %r10;
    mul.wide.u32 %rd11, %r25, 4;
    add.u64 %rd11, %rd2, %rd11;
    ld.global.f32 %f12, [%rd11];
    mul.f32 %f13, %f0, %f3;
    fma.rn.f32 %f14, %f1, %f12, %f13;
    st.global.f32 [%rd11], %f14;
OUT_10:
    // (r1, c0)
    setp.lt.u32 %p1, %r8, %r17;
    setp.lt.u32 %p2, %r9, %r18;
    selp.u32 %r23, 1, 0, %p1;
    selp.u32 %r24, 1, 0, %p2;
    and.b32 %r23, %r23, %r24;
    setp.ne.u32 %p1, %r23, 0;
    @!%p1 bra OUT_11;
    mad.lo.u32 %r25, %r8, %r18, %r9;
    mul.wide.u32 %rd11, %r25, 4;
    add.u64 %rd11, %rd2, %rd11;
    ld.global.f32 %f12, [%rd11];
    mul.f32 %f13, %f0, %f4;
    fma.rn.f32 %f14, %f1, %f12, %f13;
    st.global.f32 [%rd11], %f14;
OUT_11:
    // (r1, c1)
    setp.lt.u32 %p1, %r8, %r17;
    setp.lt.u32 %p2, %r10, %r18;
    selp.u32 %r23, 1, 0, %p1;
    selp.u32 %r24, 1, 0, %p2;
    and.b32 %r23, %r23, %r24;
    setp.ne.u32 %p1, %r23, 0;
    @!%p1 bra DONE;
    mad.lo.u32 %r25, %r8, %r18, %r10;
    mul.wide.u32 %rd11, %r25, 4;
    add.u64 %rd11, %rd2, %rd11;
    ld.global.f32 %f12, [%rd11];
    mul.f32 %f13, %f0, %f5;
    fma.rn.f32 %f14, %f1, %f12, %f13;
    st.global.f32 [%rd11], %f14;
DONE:
    ret;
}
"#;

/// All ML kernel entry names exported by [`ML_KERNELS_PTX`].
pub const ML_KERNEL_NAMES: &[&str] = &[
    "sgemm_tiled",
    "sgemm_tiled_32x32",
    "sgemm_batched",
    "conv2d_nchw",
    "layernorm_f32",
    "rmsnorm_f32",
    "softmax_f32",
    "sdpa_attention_f32",
    "cuda_oxide_saxpy",
];
