#include <cuda.h>
#include <nvrtc.h>
#include <stdio.h>
#include <stdlib.h>

static const char* kKernelSrc =
    "extern \"C\" __global__ void jit_mul_add(const float* x, float* y, float a, int n) {\n"
    "    int i = blockIdx.x * blockDim.x + threadIdx.x;\n"
    "    if (i < n) { y[i] = x[i] * a + 3.0f; }\n"
    "}\n";

int main(void) {
    nvrtcProgram prog = NULL;
    nvrtcResult nr = nvrtcCreateProgram(&prog, kKernelSrc, "jit_mul_add.cu", 0, NULL, NULL);
    if (nr != NVRTC_SUCCESS) {
        fprintf(stderr, "nvrtcCreateProgram failed: %d (%s)\n", (int)nr, nvrtcGetErrorString(nr));
        return 10;
    }
    const char* opts[] = { "--gpu-architecture=compute_80" };
    nr = nvrtcCompileProgram(prog, 1, opts);
    if (nr != NVRTC_SUCCESS) {
        size_t log_sz = 0;
        nvrtcGetProgramLogSize(prog, &log_sz);
        char* log = (char*)calloc(log_sz + 1, 1);
        if (log) {
            nvrtcGetProgramLog(prog, log);
            fprintf(stderr, "nvrtc log: %s\n", log);
            free(log);
        }
        fprintf(stderr, "nvrtcCompileProgram failed: %d (%s)\n", (int)nr, nvrtcGetErrorString(nr));
        return 11;
    }
    size_t ptx_sz = 0;
    nr = nvrtcGetPTXSize(prog, &ptx_sz);
    if (nr != NVRTC_SUCCESS || ptx_sz == 0) {
        fprintf(stderr, "nvrtcGetPTXSize failed: %d (%s)\n", (int)nr, nvrtcGetErrorString(nr));
        return 12;
    }
    char* ptx = (char*)calloc(ptx_sz + 1, 1);
    if (!ptx) {
        return 2;
    }
    nr = nvrtcGetPTX(prog, ptx);
    if (nr != NVRTC_SUCCESS) {
        fprintf(stderr, "nvrtcGetPTX failed: %d (%s)\n", (int)nr, nvrtcGetErrorString(nr));
        return 13;
    }
    nvrtcDestroyProgram(&prog);

    CUresult cr;
    CUdevice dev = 0;
    CUcontext ctx = NULL;
    CUmodule mod = NULL;
    CUfunction fn = NULL;
    if ((cr = cuInit(0)) != CUDA_SUCCESS ||
        (cr = cuDeviceGet(&dev, 0)) != CUDA_SUCCESS) {
        fprintf(stderr, "cuInit/cuDeviceGet failed: %d\n", (int)cr);
        return 14;
    }
#if CUDA_VERSION >= 13000
    cr = cuCtxCreate(&ctx, NULL, 0, dev);
#else
    cr = cuCtxCreate(&ctx, 0, dev);
#endif
    if (cr != CUDA_SUCCESS) {
        fprintf(stderr, "cuCtxCreate failed: %d\n", (int)cr);
        return 15;
    }
    if ((cr = cuModuleLoadData(&mod, ptx)) != CUDA_SUCCESS ||
        (cr = cuModuleGetFunction(&fn, mod, "jit_mul_add")) != CUDA_SUCCESS) {
        fprintf(stderr, "cuModuleLoadData/GetFunction failed: %d\n", (int)cr);
        return 16;
    }
    free(ptx);

    const int n = 64;
    float h_x[64], h_y[64];
    for (int i = 0; i < n; ++i) {
        h_x[i] = (float)i * 0.5f;
        h_y[i] = 0.0f;
    }
    CUdeviceptr d_x = 0, d_y = 0;
    if ((cr = cuMemAlloc(&d_x, sizeof(h_x))) != CUDA_SUCCESS ||
        (cr = cuMemAlloc(&d_y, sizeof(h_y))) != CUDA_SUCCESS ||
        (cr = cuMemcpyHtoD(d_x, h_x, sizeof(h_x))) != CUDA_SUCCESS) {
        fprintf(stderr, "cuMemAlloc/HtoD failed: %d\n", (int)cr);
        return 17;
    }
    float a = 2.0f;
    int n_arg = n;
    void* params[] = { &d_x, &d_y, &a, &n_arg };
    if ((cr = cuLaunchKernel(fn, 1, 1, 1, 64, 1, 1, 0, NULL, params, NULL)) != CUDA_SUCCESS ||
        (cr = cuCtxSynchronize()) != CUDA_SUCCESS ||
        (cr = cuMemcpyDtoH(h_y, d_y, sizeof(h_y))) != CUDA_SUCCESS) {
        fprintf(stderr, "cuLaunchKernel/DtoH failed: %d\n", (int)cr);
        return 18;
    }

    double sum = 0.0;
    for (int i = 0; i < n; ++i) {
        sum += (double)h_y[i];
    }
    printf("PROGRAM=nvrtc_jit\n");
    printf("N=%d\n", n);
    printf("SAMPLE_0=%.6f\n", h_y[0]);
    printf("SAMPLE_63=%.6f\n", h_y[63]);
    printf("SUM=%.6f\n", sum);

    cuMemFree(d_x);
    cuMemFree(d_y);
    cuModuleUnload(mod);
    cuCtxDestroy(ctx);
    return 0;
}
