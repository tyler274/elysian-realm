/*
 * Real C CUDA Driver/Runtime smoke test executed against libelysian_cuda_vk.so
 * (Vulkan compute backend on Mesa Lavapipe or hardware Vulkan GPU — zero
 * NVIDIA proprietary driver required).
 *
 * Tests:
 *   1. CUDA Driver API init, device query, context, stream, events, error strings
 *   2. Memory allocation, HtoD/DtoH/DtoD copies, memsetD8/memsetD32, base+offset
 *   3. PTX kernel execution with bit/ULP verification vs CPU reference:
 *      - vector_add (f32, 1D grid + pointer offset)
 *      - saxpy (fma.rn.f32, scalar before pointer params)
 *      - int32_atomic_sum (atom.global.add.s32)
 *      - shared_reduce (.shared f32[64] + bar.sync 0 + loop)
 *      - fill_2d (2D grid with ctaid.{x,y} / ntid.{x,y} / tid.{x,y})
 *   4. CUDA Runtime API (__cudaRegisterFatBinary, __cudaRegisterFunction,
 *      cudaMalloc, cudaMemcpy, cudaMemset, cudaLaunchKernel, cudaEvent*,
 *      cudaGetDeviceProperties, cudaGetLastError, cudaFree)
 */

#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef int CUresult;
typedef int CUdevice;
typedef uint64_t CUdeviceptr;
typedef void* CUcontext;
typedef void* CUmodule;
typedef void* CUfunction;
typedef void* CUstream;
typedef void* CUevent;
typedef int cudaError_t;

typedef struct {
    unsigned int x;
    unsigned int y;
    unsigned int z;
} dim3_c;

typedef struct {
    int magic;
    int version;
    const void* data;
    void* filename_or_fatbins;
} fatbin_wrapper_c;

#define CUDA_SUCCESS 0
#define CUDA_MEMCPY_HOST_TO_DEVICE 1
#define CUDA_MEMCPY_DEVICE_TO_HOST 2
#define CUDA_MEMCPY_DEVICE_TO_DEVICE 3
#define FATBINC_MAGIC 0x466243B1

/* CUDA Driver API (libcuda.so.1) */
extern CUresult cuInit(unsigned int flags);
extern CUresult cuDriverGetVersion(int* driverVersion);
extern CUresult cuDeviceGetCount(int* count);
extern CUresult cuDeviceGet(CUdevice* device, int ordinal);
extern CUresult cuDeviceGetName(char* name, int len, CUdevice dev);
extern CUresult cuDeviceGetAttribute(int* pi, int attrib, CUdevice dev);
extern CUresult cuDeviceTotalMem_v2(size_t* bytes, CUdevice dev);
extern CUresult cuDeviceComputeCapability(int* major, int* minor, CUdevice dev);
extern CUresult cuCtxCreate_v2(CUcontext* pctx, unsigned int flags, CUdevice dev);
extern CUresult cuCtxDestroy_v2(CUcontext ctx);
extern CUresult cuCtxSynchronize(void);
extern CUresult cuCtxGetCurrent(CUcontext* pctx);
extern CUresult cuCtxSetCurrent(CUcontext ctx);
extern CUresult cuDevicePrimaryCtxRetain(CUcontext* pctx, CUdevice dev);
extern CUresult cuDevicePrimaryCtxRelease_v2(CUdevice dev);
extern CUresult cuMemAlloc_v2(CUdeviceptr* dptr, size_t bytesize);
extern CUresult cuMemFree_v2(CUdeviceptr dptr);
extern CUresult cuMemcpyHtoD_v2(CUdeviceptr dstDevice, const void* srcHost, size_t byteCount);
extern CUresult cuMemcpyDtoH_v2(void* dstHost, CUdeviceptr srcDevice, size_t byteCount);
extern CUresult cuMemcpyDtoD_v2(CUdeviceptr dstDevice, CUdeviceptr srcDevice, size_t byteCount);
extern CUresult cuMemsetD8_v2(CUdeviceptr dstDevice, unsigned char uc, size_t N);
extern CUresult cuMemsetD32_v2(CUdeviceptr dstDevice, unsigned int ui, size_t N);
extern CUresult cuModuleLoadData(CUmodule* module, const void* image);
extern CUresult cuModuleUnload(CUmodule hmod);
extern CUresult cuModuleGetFunction(CUfunction* hfunc, CUmodule hmod, const char* name);
extern CUresult cuLaunchKernel(
    CUfunction f,
    unsigned int gridDimX, unsigned int gridDimY, unsigned int gridDimZ,
    unsigned int blockDimX, unsigned int blockDimY, unsigned int blockDimZ,
    unsigned int sharedMemBytes, CUstream hStream,
    void** kernelParams, void** extra);
extern CUresult cuStreamCreate(CUstream* phStream, unsigned int flags);
extern CUresult cuStreamDestroy_v2(CUstream hStream);
extern CUresult cuStreamSynchronize(CUstream hStream);
extern CUresult cuEventCreate(CUevent* phEvent, unsigned int flags);
extern CUresult cuEventDestroy_v2(CUevent hEvent);
extern CUresult cuEventRecord(CUevent hEvent, CUstream hStream);
extern CUresult cuEventSynchronize(CUevent hEvent);
extern CUresult cuEventElapsedTime(float* pMilliseconds, CUevent hStart, CUevent hEnd);
extern CUresult cuGetErrorString(CUresult error, const char** pStr);
extern CUresult cuGetErrorName(CUresult error, const char** pStr);

/* CUDA Runtime API (libcudart.so) */
extern cudaError_t cudaGetDeviceCount(int* count);
extern cudaError_t cudaGetDeviceProperties(void* prop, int device);
extern cudaError_t cudaMalloc(void** devPtr, size_t size);
extern cudaError_t cudaFree(void* devPtr);
extern cudaError_t cudaMemcpy(void* dst, const void* src, size_t count, int kind);
extern cudaError_t cudaMemset(void* devPtr, int value, size_t count);
extern cudaError_t cudaDeviceSynchronize(void);
extern cudaError_t cudaStreamCreate(CUstream* pStream);
extern cudaError_t cudaStreamSynchronize(CUstream stream);
extern cudaError_t cudaEventCreate(CUevent* event);
extern cudaError_t cudaEventRecord(CUevent event, CUstream stream);
extern cudaError_t cudaEventElapsedTime(float* ms, CUevent start, CUevent end);
extern cudaError_t cudaGetLastError(void);
extern const char* cudaGetErrorString(cudaError_t error);
extern void** __cudaRegisterFatBinary(const void* fatCubin);
extern void __cudaRegisterFunction(
    void** fatCubinHandle, const char* hostFun, char* deviceFun,
    const char* deviceName, int threadLimit, void* tid, void* bid,
    void* bdim, void* gdim, int* wSize);
extern cudaError_t cudaLaunchKernel(
    const void* func, dim3_c gridDim, dim3_c blockDim,
    void** args, size_t sharedMem, CUstream stream);

static void check_cu(CUresult rc, const char* expr) {
    if (rc != CUDA_SUCCESS) {
        const char* name = NULL;
        const char* msg = NULL;
        cuGetErrorName(rc, &name);
        cuGetErrorString(rc, &msg);
        fprintf(stderr, "FAIL: %s -> %d (%s: %s)\n", expr, rc,
                name ? name : "?", msg ? msg : "?");
        exit(1);
    }
}

#define CHECK(expr) check_cu((expr), #expr)

static void host_fn_vector_add_stub(void) {}

static const char* kTestPtx =
    ".version 8.0\n"
    ".target sm_89\n"
    ".address_size 64\n"
    "\n"
    ".visible .entry vector_add(\n"
    "    .param .u64 ptr_a,\n"
    "    .param .u64 ptr_b,\n"
    "    .param .u64 ptr_c,\n"
    "    .param .u32 n\n"
    ")\n"
    "{\n"
    "    .reg .pred %p<2>;\n"
    "    .reg .f32 %f<4>;\n"
    "    .reg .b32 %r<4>;\n"
    "    .reg .b64 %rd<8>;\n"
    "    mov.u32 %r0, %tid.x;\n"
    "    mov.u32 %r1, %ctaid.x;\n"
    "    mov.u32 %r2, %ntid.x;\n"
    "    mad.lo.s32 %r0, %r1, %r2, %r0;\n"
    "    ld.param.u32 %r3, [n];\n"
    "    setp.ge.u32 %p1, %r0, %r3;\n"
    "    @%p1 bra EXIT;\n"
    "    mul.wide.u32 %rd0, %r0, 4;\n"
    "    ld.param.u64 %rd1, [ptr_a];\n"
    "    ld.param.u64 %rd2, [ptr_b];\n"
    "    ld.param.u64 %rd3, [ptr_c];\n"
    "    add.u64 %rd4, %rd1, %rd0;\n"
    "    add.u64 %rd5, %rd2, %rd0;\n"
    "    add.u64 %rd6, %rd3, %rd0;\n"
    "    ld.global.f32 %f0, [%rd4];\n"
    "    ld.global.f32 %f1, [%rd5];\n"
    "    add.f32 %f2, %f0, %f1;\n"
    "    st.global.f32 [%rd6], %f2;\n"
    "EXIT:\n"
    "    ret;\n"
    "}\n"
    "\n"
    ".visible .entry saxpy(\n"
    "    .param .f32 alpha,\n"
    "    .param .u64 x,\n"
    "    .param .u64 y,\n"
    "    .param .u32 n\n"
    ")\n"
    "{\n"
    "    .reg .pred %p<2>;\n"
    "    .reg .f32 %f<4>;\n"
    "    .reg .b32 %r<4>;\n"
    "    .reg .b64 %rd<6>;\n"
    "    mov.u32 %r0, %tid.x;\n"
    "    mov.u32 %r1, %ctaid.x;\n"
    "    mov.u32 %r2, %ntid.x;\n"
    "    mad.lo.s32 %r0, %r1, %r2, %r0;\n"
    "    ld.param.u32 %r3, [n];\n"
    "    setp.ge.u32 %p1, %r0, %r3;\n"
    "    @%p1 bra DONE;\n"
    "    mul.wide.u32 %rd0, %r0, 4;\n"
    "    ld.param.f32 %f0, [alpha];\n"
    "    ld.param.u64 %rd1, [x];\n"
    "    ld.param.u64 %rd2, [y];\n"
    "    add.u64 %rd3, %rd1, %rd0;\n"
    "    add.u64 %rd4, %rd2, %rd0;\n"
    "    ld.global.f32 %f1, [%rd3];\n"
    "    ld.global.f32 %f2, [%rd4];\n"
    "    fma.rn.f32 %f3, %f0, %f1, %f2;\n"
    "    st.global.f32 [%rd4], %f3;\n"
    "DONE:\n"
    "    ret;\n"
    "}\n"
    "\n"
    ".visible .entry int32_atomic_sum(\n"
    "    .param .u64 in_ptr,\n"
    "    .param .u64 out_ptr,\n"
    "    .param .u32 n\n"
    ")\n"
    "{\n"
    "    .reg .pred %p<2>;\n"
    "    .reg .b32 %r<6>;\n"
    "    .reg .b64 %rd<5>;\n"
    "    mov.u32 %r0, %tid.x;\n"
    "    mov.u32 %r1, %ctaid.x;\n"
    "    mov.u32 %r2, %ntid.x;\n"
    "    mad.lo.s32 %r0, %r1, %r2, %r0;\n"
    "    ld.param.u32 %r3, [n];\n"
    "    setp.ge.u32 %p1, %r0, %r3;\n"
    "    @%p1 bra EXIT;\n"
    "    mul.wide.u32 %rd0, %r0, 4;\n"
    "    ld.param.u64 %rd1, [in_ptr];\n"
    "    ld.param.u64 %rd2, [out_ptr];\n"
    "    add.u64 %rd3, %rd1, %rd0;\n"
    "    ld.global.s32 %r4, [%rd3];\n"
    "    atom.global.add.s32 %r5, [%rd2], %r4;\n"
    "EXIT:\n"
    "    ret;\n"
    "}\n"
    "\n"
    ".visible .entry shared_reduce(\n"
    "    .param .u64 in_ptr,\n"
    "    .param .u64 out_ptr,\n"
    "    .param .u32 n\n"
    ")\n"
    "{\n"
    "    .shared .align 4 .f32 sdata[64];\n"
    "    .reg .pred %p<4>;\n"
    "    .reg .f32 %f<4>;\n"
    "    .reg .b32 %r<8>;\n"
    "    .reg .b64 %rd<6>;\n"
    "    mov.u32 %r0, %tid.x;\n"
    "    ld.param.u32 %r1, [n];\n"
    "    ld.param.u64 %rd0, [in_ptr];\n"
    "    ld.param.u64 %rd1, [out_ptr];\n"
    "    mul.wide.u32 %rd2, %r0, 4;\n"
    "    add.u64 %rd3, %rd0, %rd2;\n"
    "    mov.f32 %f0, 0f00000000;\n"
    "    setp.lt.u32 %p1, %r0, %r1;\n"
    "    @%p1 ld.global.f32 %f0, [%rd3];\n"
    "    st.shared.f32 [sdata+%rd2], %f0;\n"
    "    bar.sync 0;\n"
    "    mov.u32 %r2, 32;\n"
    "LOOP:\n"
    "    setp.lt.u32 %p2, %r0, %r2;\n"
    "    @%p2 add.u32 %r3, %r0, %r2;\n"
    "    @%p2 mul.wide.u32 %r4, %r3, 4;\n"
    "    @%p2 ld.shared.f32 %f1, [sdata+%r4];\n"
    "    @%p2 add.f32 %f0, %f0, %f1;\n"
    "    @%p2 st.shared.f32 [sdata+%rd2], %f0;\n"
    "    bar.sync 0;\n"
    "    shr.u32 %r2, %r2, 1;\n"
    "    setp.gt.u32 %p3, %r2, 0;\n"
    "    @%p3 bra LOOP;\n"
    "    setp.eq.u32 %p0, %r0, 0;\n"
    "    @%p0 st.global.f32 [%rd1], %f0;\n"
    "    ret;\n"
    "}\n"
    "\n"
    ".visible .entry fill_2d(\n"
    "    .param .u64 out_ptr,\n"
    "    .param .u32 width,\n"
    "    .param .u32 height\n"
    ")\n"
    "{\n"
    "    .reg .pred %p<3>;\n"
    "    .reg .b32 %r<10>;\n"
    "    .reg .b64 %rd<4>;\n"
    "    mov.u32 %r0, %ctaid.x;\n"
    "    mov.u32 %r1, %ntid.x;\n"
    "    mov.u32 %r2, %tid.x;\n"
    "    mad.lo.s32 %r3, %r0, %r1, %r2;\n"
    "    mov.u32 %r4, %ctaid.y;\n"
    "    mov.u32 %r5, %ntid.y;\n"
    "    mov.u32 %r6, %tid.y;\n"
    "    mad.lo.s32 %r7, %r4, %r5, %r6;\n"
    "    ld.param.u32 %r8, [width];\n"
    "    ld.param.u32 %r9, [height];\n"
    "    setp.ge.u32 %p1, %r3, %r8;\n"
    "    @%p1 bra EXIT;\n"
    "    setp.ge.u32 %p2, %r7, %r9;\n"
    "    @%p2 bra EXIT;\n"
    "    mad.lo.s32 %r0, %r7, %r8, %r3;\n"
    "    mul.wide.u32 %rd0, %r0, 4;\n"
    "    ld.param.u64 %rd1, [out_ptr];\n"
    "    add.u64 %rd2, %rd1, %rd0;\n"
    "    st.global.u32 [%rd2], %r0;\n"
    "EXIT:\n"
    "    ret;\n"
    "}\n"
    "\n"
    ".visible .entry sgemm_tiled(\n"
    "    .param .u64 ptr_a,\n"
    "    .param .u64 ptr_b,\n"
    "    .param .u64 ptr_c,\n"
    "    .param .u32 n\n"
    ")\n"
    "{\n"
    "    .shared .align 4 .f32 tileA[64];\n"
    "    .shared .align 4 .f32 tileB[64];\n"
    "    .reg .pred %p<2>;\n"
    "    .reg .f32 %f<4>;\n"
    "    .reg .b32 %r<20>;\n"
    "    .reg .b64 %rd<10>;\n"
    "    mov.u32 %r0, %tid.x;\n"
    "    mov.u32 %r1, %tid.y;\n"
    "    mov.u32 %r2, %ctaid.x;\n"
    "    mov.u32 %r3, %ctaid.y;\n"
    "    ld.param.u32 %r4, [n];\n"
    "    mad.lo.s32 %r5, %r3, 8, %r1;\n"
    "    mad.lo.s32 %r6, %r2, 8, %r0;\n"
    "    mad.lo.s32 %r7, %r1, 8, %r0;\n"
    "    mul.wide.u32 %r8, %r7, 4;\n"
    "    ld.param.u64 %rd0, [ptr_a];\n"
    "    ld.param.u64 %rd1, [ptr_b];\n"
    "    ld.param.u64 %rd2, [ptr_c];\n"
    "    mov.f32 %f0, 0f00000000;\n"
    "    mad.lo.s32 %r9, %r5, %r4, %r0;\n"
    "    mul.wide.u32 %rd3, %r9, 4;\n"
    "    add.u64 %rd4, %rd0, %rd3;\n"
    "    ld.global.f32 %f1, [%rd4];\n"
    "    st.shared.f32 [tileA+%r8], %f1;\n"
    "    mad.lo.s32 %r10, %r1, %r4, %r6;\n"
    "    mul.wide.u32 %rd5, %r10, 4;\n"
    "    add.u64 %rd6, %rd1, %rd5;\n"
    "    ld.global.f32 %f2, [%rd6];\n"
    "    st.shared.f32 [tileB+%r8], %f2;\n"
    "    bar.sync 0;\n"
    "    mov.u32 %r11, 0;\n"
    "LOOP0:\n"
    "    mad.lo.s32 %r12, %r1, 8, %r11;\n"
    "    mul.wide.u32 %r13, %r12, 4;\n"
    "    ld.shared.f32 %f1, [tileA+%r13];\n"
    "    mad.lo.s32 %r14, %r11, 8, %r0;\n"
    "    mul.wide.u32 %r15, %r14, 4;\n"
    "    ld.shared.f32 %f2, [tileB+%r15];\n"
    "    fma.rn.f32 %f0, %f1, %f2, %f0;\n"
    "    add.u32 %r11, %r11, 1;\n"
    "    setp.lt.u32 %p0, %r11, 8;\n"
    "    @%p0 bra LOOP0;\n"
    "    bar.sync 0;\n"
    "    add.u32 %r16, %r0, 8;\n"
    "    mad.lo.s32 %r9, %r5, %r4, %r16;\n"
    "    mul.wide.u32 %rd3, %r9, 4;\n"
    "    add.u64 %rd4, %rd0, %rd3;\n"
    "    ld.global.f32 %f1, [%rd4];\n"
    "    st.shared.f32 [tileA+%r8], %f1;\n"
    "    add.u32 %r17, %r1, 8;\n"
    "    mad.lo.s32 %r10, %r17, %r4, %r6;\n"
    "    mul.wide.u32 %rd5, %r10, 4;\n"
    "    add.u64 %rd6, %rd1, %rd5;\n"
    "    ld.global.f32 %f2, [%rd6];\n"
    "    st.shared.f32 [tileB+%r8], %f2;\n"
    "    bar.sync 0;\n"
    "    mov.u32 %r11, 0;\n"
    "LOOP1:\n"
    "    mad.lo.s32 %r12, %r1, 8, %r11;\n"
    "    mul.wide.u32 %r13, %r12, 4;\n"
    "    ld.shared.f32 %f1, [tileA+%r13];\n"
    "    mad.lo.s32 %r14, %r11, 8, %r0;\n"
    "    mul.wide.u32 %r15, %r14, 4;\n"
    "    ld.shared.f32 %f2, [tileB+%r15];\n"
    "    fma.rn.f32 %f0, %f1, %f2, %f0;\n"
    "    add.u32 %r11, %r11, 1;\n"
    "    setp.lt.u32 %p1, %r11, 8;\n"
    "    @%p1 bra LOOP1;\n"
    "    mad.lo.s32 %r18, %r5, %r4, %r6;\n"
    "    mul.wide.u32 %rd7, %r18, 4;\n"
    "    add.u64 %rd8, %rd2, %rd7;\n"
    "    st.global.f32 [%rd8], %f0;\n"
    "    ret;\n"
    "}\n"
    "\n"
    ".visible .entry prefix_scan(\n"
    "    .param .u64 in_ptr,\n"
    "    .param .u64 out_ptr,\n"
    "    .param .u32 n\n"
    ")\n"
    "{\n"
    "    .shared .align 4 .u32 sdata[64];\n"
    "    .reg .pred %p<3>;\n"
    "    .reg .b32 %r<10>;\n"
    "    .reg .b64 %rd<6>;\n"
    "    mov.u32 %r0, %tid.x;\n"
    "    ld.param.u32 %r1, [n];\n"
    "    ld.param.u64 %rd0, [in_ptr];\n"
    "    ld.param.u64 %rd1, [out_ptr];\n"
    "    mul.wide.u32 %r2, %r0, 4;\n"
    "    add.u64 %rd2, %rd0, %r2;\n"
    "    mov.u32 %r3, 0;\n"
    "    setp.lt.u32 %p0, %r0, %r1;\n"
    "    @%p0 ld.global.u32 %r3, [%rd2];\n"
    "    st.shared.u32 [sdata+%r2], %r3;\n"
    "    bar.sync 0;\n"
    "    mov.u32 %r4, 1;\n"
    "SCAN_LOOP:\n"
    "    mov.u32 %r5, 0;\n"
    "    setp.ge.u32 %p1, %r0, %r4;\n"
    "    @%p1 sub.u32 %r6, %r0, %r4;\n"
    "    @%p1 mul.wide.u32 %r7, %r6, 4;\n"
    "    @%p1 ld.shared.u32 %r5, [sdata+%r7];\n"
    "    bar.sync 0;\n"
    "    add.u32 %r3, %r3, %r5;\n"
    "    st.shared.u32 [sdata+%r2], %r3;\n"
    "    bar.sync 0;\n"
    "    shl.b32 %r4, %r4, 1;\n"
    "    setp.lt.u32 %p2, %r4, 64;\n"
    "    @%p2 bra SCAN_LOOP;\n"
    "    add.u64 %rd3, %rd1, %r2;\n"
    "    @%p0 st.global.u32 [%rd3], %r3;\n"
    "    ret;\n"
    "}\n"
    "\n"
    ".visible .entry atomic_histogram(\n"
    "    .param .u64 in_ptr,\n"
    "    .param .u64 hist_ptr,\n"
    "    .param .u32 n\n"
    ")\n"
    "{\n"
    "    .reg .pred %p<2>;\n"
    "    .reg .b32 %r<8>;\n"
    "    .reg .b64 %rd<6>;\n"
    "    mov.u32 %r0, %tid.x;\n"
    "    mov.u32 %r1, %ctaid.x;\n"
    "    mov.u32 %r2, %ntid.x;\n"
    "    mad.lo.s32 %r0, %r1, %r2, %r0;\n"
    "    ld.param.u32 %r3, [n];\n"
    "    setp.ge.u32 %p0, %r0, %r3;\n"
    "    @%p0 bra EXIT;\n"
    "    mul.wide.u32 %rd0, %r0, 4;\n"
    "    ld.param.u64 %rd1, [in_ptr];\n"
    "    ld.param.u64 %rd2, [hist_ptr];\n"
    "    add.u64 %rd3, %rd1, %rd0;\n"
    "    ld.global.u32 %r4, [%rd3];\n"
    "    and.b32 %r5, %r4, 15;\n"
    "    mul.wide.u32 %r6, %r5, 4;\n"
    "    add.u64 %rd4, %rd2, %r6;\n"
    "    atom.global.add.u32 _, [%rd4], 1;\n"
    "EXIT:\n"
    "    ret;\n"
    "}\n";

int main(void) {
    CHECK(cuInit(0));

    int drv_ver = 0;
    CHECK(cuDriverGetVersion(&drv_ver));

    int dev_count = 0;
    CHECK(cuDeviceGetCount(&dev_count));
    if (dev_count < 1) {
        fprintf(stderr, "FAIL: no Vulkan devices found\n");
        return 1;
    }

    CUdevice dev = 0;
    CHECK(cuDeviceGet(&dev, 0));

    char dev_name[256] = {0};
    CHECK(cuDeviceGetName(dev_name, sizeof(dev_name), dev));

    size_t total_mem = 0;
    CHECK(cuDeviceTotalMem_v2(&total_mem, dev));

    int cc_maj = 0, cc_min = 0;
    CHECK(cuDeviceComputeCapability(&cc_maj, &cc_min, dev));

    int warp = 0;
    CHECK(cuDeviceGetAttribute(&warp, 10, dev));
    printf("DEVICE: %s (cuda_ver=%d cc=%d.%d warp=%d mem=%zu MiB)\n",
           dev_name, drv_ver, cc_maj, cc_min, warp, total_mem / (1024 * 1024));

    CUcontext ctx = NULL;
    CHECK(cuCtxCreate_v2(&ctx, 0, dev));
    CUcontext cur = NULL;
    CHECK(cuCtxGetCurrent(&cur));
    if (cur != ctx) {
        fprintf(stderr, "FAIL: cuCtxGetCurrent mismatch\n");
        return 1;
    }

    CUstream stream = NULL;
    CHECK(cuStreamCreate(&stream, 0));
    CUevent ev_start = NULL, ev_end = NULL;
    CHECK(cuEventCreate(&ev_start, 0));
    CHECK(cuEventCreate(&ev_end, 0));

    CUmodule mod = NULL;
    CHECK(cuModuleLoadData(&mod, kTestPtx));

    /* ---- 1. vector_add (f32, 1D grid) + base+offset sub-allocation ---- */
    const unsigned int N = 256;
    float h_a[N], h_b[N], h_c[N];
    for (unsigned int i = 0; i < N; i++) {
        h_a[i] = (float)i * 1.25f - 17.5f;
        h_b[i] = (float)(N - i) * 0.5f + 3.0f;
        h_c[i] = 0.0f;
    }

    CUdeviceptr d_a = 0, d_b = 0, d_c = 0, d_copy = 0;
    CHECK(cuMemAlloc_v2(&d_a, sizeof(h_a)));
    CHECK(cuMemAlloc_v2(&d_b, sizeof(h_b)));
    CHECK(cuMemAlloc_v2(&d_c, sizeof(h_c)));
    CHECK(cuMemAlloc_v2(&d_copy, sizeof(h_c)));
    CHECK(cuMemcpyHtoD_v2(d_a, h_a, sizeof(h_a)));
    CHECK(cuMemcpyHtoD_v2(d_b, h_b, sizeof(h_b)));
    CHECK(cuMemsetD8_v2(d_c, 0, sizeof(h_c)));

    CUfunction fn_vadd = NULL;
    CHECK(cuModuleGetFunction(&fn_vadd, mod, "vector_add"));
    unsigned int n_arg = N;
    void* vadd_params[] = { &d_a, &d_b, &d_c, &n_arg };
    CHECK(cuEventRecord(ev_start, stream));
    CHECK(cuLaunchKernel(fn_vadd, 4, 1, 1, 64, 1, 1, 0, stream, vadd_params, NULL));
    CHECK(cuEventRecord(ev_end, stream));
    CHECK(cuEventSynchronize(ev_end));

    float elapsed_ms = -1.0f;
    CHECK(cuEventElapsedTime(&elapsed_ms, ev_start, ev_end));
    if (elapsed_ms < 0.0f) {
        fprintf(stderr, "FAIL: negative elapsed time %.3f\n", elapsed_ms);
        return 1;
    }

    CHECK(cuMemcpyDtoD_v2(d_copy, d_c, sizeof(h_c)));
    CHECK(cuMemcpyDtoH_v2(h_c, d_copy, sizeof(h_c)));
    for (unsigned int i = 0; i < N; i++) {
        float ref = h_a[i] + h_b[i];
        if (fabsf(h_c[i] - ref) > 1e-6f) {
            fprintf(stderr, "FAIL: vector_add[%u] got=%g ref=%g\n", i, h_c[i], ref);
            return 1;
        }
    }
    printf("PASS: vector_add (N=%u, elapsed=%.3f ms)\n", N, elapsed_ms);

    /* Sub-range pointer arithmetic check (offset = +64 floats = 256 bytes) */
    CUdeviceptr d_a_off = d_a + 64 * sizeof(float);
    CUdeviceptr d_b_off = d_b + 64 * sizeof(float);
    CUdeviceptr d_c_off = d_c + 64 * sizeof(float);
    unsigned int n_sub = 64;
    CHECK(cuMemsetD8_v2(d_c_off, 0, n_sub * sizeof(float)));
    void* vadd_off_params[] = { &d_a_off, &d_b_off, &d_c_off, &n_sub };
    CHECK(cuLaunchKernel(fn_vadd, 1, 1, 1, 64, 1, 1, 0, stream, vadd_off_params, NULL));
    CHECK(cuStreamSynchronize(stream));
    float h_sub[64] = {0};
    CHECK(cuMemcpyDtoH_v2(h_sub, d_c_off, sizeof(h_sub)));
    for (unsigned int i = 0; i < n_sub; i++) {
        float ref = h_a[64 + i] + h_b[64 + i];
        if (fabsf(h_sub[i] - ref) > 1e-6f) {
            fprintf(stderr, "FAIL: vector_add_offset[%u] got=%g ref=%g\n", i, h_sub[i], ref);
            return 1;
        }
    }
    printf("PASS: vector_add_offset (base+256B, N=%u)\n", n_sub);

    /* ---- 2. saxpy (fma.rn.f32, scalar before pointers) ---- */
    float alpha = 2.5f;
    float h_y[N];
    memcpy(h_y, h_b, sizeof(h_y));
    CUfunction fn_saxpy = NULL;
    CHECK(cuModuleGetFunction(&fn_saxpy, mod, "saxpy"));
    void* saxpy_params[] = { &alpha, &d_a, &d_b, &n_arg };
    CHECK(cuLaunchKernel(fn_saxpy, 4, 1, 1, 64, 1, 1, 0, stream, saxpy_params, NULL));
    CHECK(cuCtxSynchronize());
    CHECK(cuMemcpyDtoH_v2(h_c, d_b, sizeof(h_c)));
    for (unsigned int i = 0; i < N; i++) {
        float ref = fmaf(alpha, h_a[i], h_y[i]);
        if (fabsf(h_c[i] - ref) > 1e-5f) {
            fprintf(stderr, "FAIL: saxpy[%u] got=%g ref=%g\n", i, h_c[i], ref);
            return 1;
        }
    }
    printf("PASS: saxpy (FMA, N=%u)\n", N);

    /* ---- 3. int32_atomic_sum (atom.global.add.s32 + memsetD32) ---- */
    int32_t h_in_i32[N];
    int64_t ref_sum = 0;
    for (unsigned int i = 0; i < N; i++) {
        h_in_i32[i] = (int32_t)(i + 1) * ((i & 1) ? -1 : 1);
        ref_sum += h_in_i32[i];
    }
    CUdeviceptr d_in_i32 = 0, d_sum = 0;
    CHECK(cuMemAlloc_v2(&d_in_i32, sizeof(h_in_i32)));
    CHECK(cuMemAlloc_v2(&d_sum, sizeof(int32_t)));
    CHECK(cuMemcpyHtoD_v2(d_in_i32, h_in_i32, sizeof(h_in_i32)));
    CHECK(cuMemsetD32_v2(d_sum, 0, 1));
    CUfunction fn_atom = NULL;
    CHECK(cuModuleGetFunction(&fn_atom, mod, "int32_atomic_sum"));
    void* atom_params[] = { &d_in_i32, &d_sum, &n_arg };
    CHECK(cuLaunchKernel(fn_atom, 4, 1, 1, 64, 1, 1, 0, stream, atom_params, NULL));
    CHECK(cuCtxSynchronize());
    int32_t got_sum = 0;
    CHECK(cuMemcpyDtoH_v2(&got_sum, d_sum, sizeof(got_sum)));
    if (got_sum != (int32_t)ref_sum) {
        fprintf(stderr, "FAIL: int32_atomic_sum got=%d ref=%lld\n", got_sum, (long long)ref_sum);
        return 1;
    }
    printf("PASS: int32_atomic_sum (sum=%d)\n", got_sum);

    /* ---- 4. shared_reduce (.shared f32[64] + bar.sync 0) ---- */
    float h_red_in[64];
    float ref_red = 0.0f;
    for (unsigned int i = 0; i < 64; i++) {
        h_red_in[i] = (float)(i + 1);
        ref_red += h_red_in[i];
    }
    CUdeviceptr d_red_in = 0, d_red_out = 0;
    CHECK(cuMemAlloc_v2(&d_red_in, sizeof(h_red_in)));
    CHECK(cuMemAlloc_v2(&d_red_out, sizeof(float)));
    CHECK(cuMemcpyHtoD_v2(d_red_in, h_red_in, sizeof(h_red_in)));
    CHECK(cuMemsetD32_v2(d_red_out, 0, 1));
    CUfunction fn_red = NULL;
    CHECK(cuModuleGetFunction(&fn_red, mod, "shared_reduce"));
    unsigned int n_red = 64;
    void* red_params[] = { &d_red_in, &d_red_out, &n_red };
    CHECK(cuLaunchKernel(fn_red, 1, 1, 1, 64, 1, 1, 0, stream, red_params, NULL));
    CHECK(cuCtxSynchronize());
    float got_red = 0.0f;
    CHECK(cuMemcpyDtoH_v2(&got_red, d_red_out, sizeof(got_red)));
    if (fabsf(got_red - ref_red) > 1e-4f) {
        fprintf(stderr, "FAIL: shared_reduce got=%g ref=%g\n", got_red, ref_red);
        return 1;
    }
    printf("PASS: shared_reduce (sum=%g)\n", got_red);

    /* ---- 5. fill_2d (2D grid: ctaid.{x,y}, ntid.{x,y}, tid.{x,y}) ---- */
    const unsigned int W = 16, H = 8;
    uint32_t h_2d[W * H];
    CUdeviceptr d_2d = 0;
    CHECK(cuMemAlloc_v2(&d_2d, sizeof(h_2d)));
    CHECK(cuMemsetD8_v2(d_2d, 0xAA, sizeof(h_2d)));
    CUfunction fn_2d = NULL;
    CHECK(cuModuleGetFunction(&fn_2d, mod, "fill_2d"));
    unsigned int w_arg = W, h_arg = H;
    void* fill2d_params[] = { &d_2d, &w_arg, &h_arg };
    CHECK(cuLaunchKernel(fn_2d, 2, 2, 1, 8, 4, 1, 0, stream, fill2d_params, NULL));
    CHECK(cuCtxSynchronize());
    CHECK(cuMemcpyDtoH_v2(h_2d, d_2d, sizeof(h_2d)));
    for (unsigned int i = 0; i < W * H; i++) {
        if (h_2d[i] != i) {
            fprintf(stderr, "FAIL: fill_2d[%u] got=%u ref=%u\n", i, h_2d[i], i);
            return 1;
        }
    }
    printf("PASS: fill_2d (2D grid %ux%u)\n", W, H);

    /* ---- 6. sgemm_tiled (16x16 matmul, 2x2 grid of 8x8, .shared + bar.sync + fma) ---- */
    const unsigned int M = 16;
    float h_ma[M * M], h_mb[M * M], h_mc[M * M];
    for (unsigned int r = 0; r < M; r++) {
        for (unsigned int c = 0; c < M; c++) {
            h_ma[r * M + c] = (float)((r * 3 + c * 7) % 11) * 0.25f - 1.0f;
            h_mb[r * M + c] = (float)((r * 5 + c * 2) % 9) * 0.5f - 1.5f;
            h_mc[r * M + c] = 0.0f;
        }
    }
    CUdeviceptr d_ma = 0, d_mb = 0, d_mc = 0;
    CHECK(cuMemAlloc_v2(&d_ma, sizeof(h_ma)));
    CHECK(cuMemAlloc_v2(&d_mb, sizeof(h_mb)));
    CHECK(cuMemAlloc_v2(&d_mc, sizeof(h_mc)));
    CHECK(cuMemcpyHtoD_v2(d_ma, h_ma, sizeof(h_ma)));
    CHECK(cuMemcpyHtoD_v2(d_mb, h_mb, sizeof(h_mb)));
    CHECK(cuMemsetD32_v2(d_mc, 0, M * M));
    CUfunction fn_sgemm = NULL;
    CHECK(cuModuleGetFunction(&fn_sgemm, mod, "sgemm_tiled"));
    unsigned int m_arg = M;
    void* sgemm_params[] = { &d_ma, &d_mb, &d_mc, &m_arg };
    CHECK(cuLaunchKernel(fn_sgemm, 2, 2, 1, 8, 8, 1, 0, stream, sgemm_params, NULL));
    CHECK(cuCtxSynchronize());
    CHECK(cuMemcpyDtoH_v2(h_mc, d_mc, sizeof(h_mc)));
    float sgemm_max_err = 0.0f;
    for (unsigned int r = 0; r < M; r++) {
        for (unsigned int c = 0; c < M; c++) {
            float ref = 0.0f;
            for (unsigned int k = 0; k < M; k++) {
                ref = fmaf(h_ma[r * M + k], h_mb[k * M + c], ref);
            }
            float err = fabsf(h_mc[r * M + c] - ref);
            if (err > sgemm_max_err) sgemm_max_err = err;
            if (err > 1e-4f) {
                fprintf(stderr, "FAIL: sgemm_tiled[%u,%u] got=%g ref=%g err=%g\n",
                        r, c, h_mc[r * M + c], ref, err);
                return 1;
            }
        }
    }
    printf("PASS: sgemm_tiled (16x16, max_err=%.2e)\n", sgemm_max_err);

    /* ---- 7. prefix_scan (Hillis-Steele inclusive scan, N=64, .shared + bar.sync) ---- */
    uint32_t h_scan_in[64], h_scan_out[64], h_scan_ref[64];
    uint32_t running = 0;
    for (unsigned int i = 0; i < 64; i++) {
        h_scan_in[i] = (i * 7 + 3) % 13;
        running += h_scan_in[i];
        h_scan_ref[i] = running;
        h_scan_out[i] = 0;
    }
    CUdeviceptr d_scan_in = 0, d_scan_out = 0;
    CHECK(cuMemAlloc_v2(&d_scan_in, sizeof(h_scan_in)));
    CHECK(cuMemAlloc_v2(&d_scan_out, sizeof(h_scan_out)));
    CHECK(cuMemcpyHtoD_v2(d_scan_in, h_scan_in, sizeof(h_scan_in)));
    CHECK(cuMemsetD32_v2(d_scan_out, 0, 64));
    CUfunction fn_scan = NULL;
    CHECK(cuModuleGetFunction(&fn_scan, mod, "prefix_scan"));
    unsigned int n_scan = 64;
    void* scan_params[] = { &d_scan_in, &d_scan_out, &n_scan };
    CHECK(cuLaunchKernel(fn_scan, 1, 1, 1, 64, 1, 1, 0, stream, scan_params, NULL));
    CHECK(cuCtxSynchronize());
    CHECK(cuMemcpyDtoH_v2(h_scan_out, d_scan_out, sizeof(h_scan_out)));
    for (unsigned int i = 0; i < 64; i++) {
        if (h_scan_out[i] != h_scan_ref[i]) {
            fprintf(stderr, "FAIL: prefix_scan[%u] got=%u ref=%u\n",
                    i, h_scan_out[i], h_scan_ref[i]);
            return 1;
        }
    }
    printf("PASS: prefix_scan (N=64, final=%u)\n", h_scan_out[63]);

    /* ---- 8. atomic_histogram (N=256, 16 bins, atom.global.add.u32) ---- */
    uint32_t h_hist_in[N], h_hist_out[16], h_hist_ref[16];
    memset(h_hist_ref, 0, sizeof(h_hist_ref));
    memset(h_hist_out, 0, sizeof(h_hist_out));
    for (unsigned int i = 0; i < N; i++) {
        h_hist_in[i] = (i * 29 + (i >> 2) * 5) & 0xFFu;
        h_hist_ref[h_hist_in[i] & 15u]++;
    }
    CUdeviceptr d_hist_in = 0, d_hist_out = 0;
    CHECK(cuMemAlloc_v2(&d_hist_in, sizeof(h_hist_in)));
    CHECK(cuMemAlloc_v2(&d_hist_out, sizeof(h_hist_out)));
    CHECK(cuMemcpyHtoD_v2(d_hist_in, h_hist_in, sizeof(h_hist_in)));
    CHECK(cuMemsetD32_v2(d_hist_out, 0, 16));
    CUfunction fn_hist = NULL;
    CHECK(cuModuleGetFunction(&fn_hist, mod, "atomic_histogram"));
    void* hist_params[] = { &d_hist_in, &d_hist_out, &n_arg };
    CHECK(cuLaunchKernel(fn_hist, 4, 1, 1, 64, 1, 1, 0, stream, hist_params, NULL));
    CHECK(cuCtxSynchronize());
    CHECK(cuMemcpyDtoH_v2(h_hist_out, d_hist_out, sizeof(h_hist_out)));
    for (unsigned int b = 0; b < 16; b++) {
        if (h_hist_out[b] != h_hist_ref[b]) {
            fprintf(stderr, "FAIL: atomic_histogram[%u] got=%u ref=%u\n",
                    b, h_hist_out[b], h_hist_ref[b]);
            return 1;
        }
    }
    printf("PASS: atomic_histogram (N=%u, bins=16)\n", N);

    /* ---- 9. CUDA Runtime API (__cudaRegisterFatBinary + cudaLaunchKernel) ---- */
    int rt_count = 0;
    CHECK(cudaGetDeviceCount(&rt_count));
    unsigned char prop_buf[1024];
    CHECK(cudaGetDeviceProperties(prop_buf, 0));
    if (strlen((const char*)prop_buf) == 0) {
        fprintf(stderr, "FAIL: cudaGetDeviceProperties empty name\n");
        return 1;
    }

    fatbin_wrapper_c wrap = { FATBINC_MAGIC, 1, kTestPtx, NULL };
    void** rt_mod = __cudaRegisterFatBinary(&wrap);
    if (!rt_mod) {
        fprintf(stderr, "FAIL: __cudaRegisterFatBinary returned NULL\n");
        return 1;
    }
    __cudaRegisterFunction(rt_mod, (const char*)(uintptr_t)&host_fn_vector_add_stub,
                           NULL, "vector_add", 0, NULL, NULL, NULL, NULL, NULL);

    void *r_a = NULL, *r_b = NULL, *r_c = NULL;
    CHECK(cudaMalloc(&r_a, sizeof(h_a)));
    CHECK(cudaMalloc(&r_b, sizeof(h_b)));
    CHECK(cudaMalloc(&r_c, sizeof(h_c)));
    CHECK(cudaMemcpy(r_a, h_a, sizeof(h_a), CUDA_MEMCPY_HOST_TO_DEVICE));
    CHECK(cudaMemcpy(r_b, h_y, sizeof(h_y), CUDA_MEMCPY_HOST_TO_DEVICE));
    CHECK(cudaMemset(r_c, 0, sizeof(h_c)));

    dim3_c g = { 4, 1, 1 };
    dim3_c b = { 64, 1, 1 };
    void* rt_args[] = { &r_a, &r_b, &r_c, &n_arg };
    CHECK(cudaLaunchKernel((const void*)(uintptr_t)&host_fn_vector_add_stub, g, b, rt_args, 0, NULL));
    CHECK(cudaDeviceSynchronize());
    CHECK(cudaMemcpy(h_c, r_c, sizeof(h_c), CUDA_MEMCPY_DEVICE_TO_HOST));
    for (unsigned int i = 0; i < N; i++) {
        float ref = h_a[i] + h_y[i];
        if (fabsf(h_c[i] - ref) > 1e-6f) {
            fprintf(stderr, "FAIL: runtime cudaLaunchKernel[%u] got=%g ref=%g\n", i, h_c[i], ref);
            return 1;
        }
    }
    CHECK(cudaFree(r_a));
    CHECK(cudaFree(r_b));
    CHECK(cudaFree(r_c));
    CHECK(cudaGetLastError());
    printf("PASS: runtime_api (cudaLaunchKernel + fatbin wrapper + device props '%s')\n",
           (const char*)prop_buf);

    /* Cleanup Driver API resources. */
    CHECK(cuMemFree_v2(d_a));
    CHECK(cuMemFree_v2(d_b));
    CHECK(cuMemFree_v2(d_c));
    CHECK(cuMemFree_v2(d_copy));
    CHECK(cuMemFree_v2(d_in_i32));
    CHECK(cuMemFree_v2(d_sum));
    CHECK(cuMemFree_v2(d_red_in));
    CHECK(cuMemFree_v2(d_red_out));
    CHECK(cuMemFree_v2(d_2d));
    CHECK(cuMemFree_v2(d_ma));
    CHECK(cuMemFree_v2(d_mb));
    CHECK(cuMemFree_v2(d_mc));
    CHECK(cuMemFree_v2(d_scan_in));
    CHECK(cuMemFree_v2(d_scan_out));
    CHECK(cuMemFree_v2(d_hist_in));
    CHECK(cuMemFree_v2(d_hist_out));
    CHECK(cuModuleUnload(mod));
    CHECK(cuEventDestroy_v2(ev_start));
    CHECK(cuEventDestroy_v2(ev_end));
    CHECK(cuStreamDestroy_v2(stream));
    CHECK(cuCtxDestroy_v2(ctx));
    printf("ALL_CUDA_VK_SMOKE_TESTS_PASSED\n");
    return 0;
}
