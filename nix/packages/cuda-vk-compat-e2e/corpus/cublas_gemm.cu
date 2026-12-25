#include <cublas_v2.h>
#include <cuda_fp16.h>
#include <cuda_runtime.h>
#include <stdio.h>

int main(void) {
    const int m = 4, n = 4, k = 4;
    float h_a[16], h_b[16], h_c[16], h_c_ex[16];
    __half h_ah[16], h_bh[16];
    for (int i = 0; i < 16; ++i) {
        h_a[i] = (float)(i + 1) * 0.25f;
        h_b[i] = (float)((i * 3) % 7 + 1) * 0.5f;
        h_c[i] = 0.0f;
        h_c_ex[i] = 0.0f;
        h_ah[i] = __float2half(h_a[i]);
        h_bh[i] = __float2half(h_b[i]);
    }

    float *d_a = NULL, *d_b = NULL, *d_c = NULL, *d_c_ex = NULL;
    __half *d_ah = NULL, *d_bh = NULL;
    cudaError_t cerr;
    if ((cerr = cudaMalloc((void**)&d_a, sizeof(h_a))) != cudaSuccess ||
        (cerr = cudaMalloc((void**)&d_b, sizeof(h_b))) != cudaSuccess ||
        (cerr = cudaMalloc((void**)&d_c, sizeof(h_c))) != cudaSuccess ||
        (cerr = cudaMalloc((void**)&d_c_ex, sizeof(h_c_ex))) != cudaSuccess ||
        (cerr = cudaMalloc((void**)&d_ah, sizeof(h_ah))) != cudaSuccess ||
        (cerr = cudaMalloc((void**)&d_bh, sizeof(h_bh))) != cudaSuccess) {
        fprintf(stderr, "cudaMalloc failed: %d (%s)\n", cerr, cudaGetErrorString(cerr));
        return 10;
    }
    if ((cerr = cudaMemcpy(d_a, h_a, sizeof(h_a), cudaMemcpyHostToDevice)) != cudaSuccess ||
        (cerr = cudaMemcpy(d_b, h_b, sizeof(h_b), cudaMemcpyHostToDevice)) != cudaSuccess ||
        (cerr = cudaMemcpy(d_c, h_c, sizeof(h_c), cudaMemcpyHostToDevice)) != cudaSuccess ||
        (cerr = cudaMemcpy(d_c_ex, h_c_ex, sizeof(h_c_ex), cudaMemcpyHostToDevice)) != cudaSuccess ||
        (cerr = cudaMemcpy(d_ah, h_ah, sizeof(h_ah), cudaMemcpyHostToDevice)) != cudaSuccess ||
        (cerr = cudaMemcpy(d_bh, h_bh, sizeof(h_bh), cudaMemcpyHostToDevice)) != cudaSuccess) {
        fprintf(stderr, "cudaMemcpy H2D failed: %d (%s)\n", cerr, cudaGetErrorString(cerr));
        return 11;
    }

    cublasHandle_t handle = NULL;
    cublasStatus_t st = cublasCreate(&handle);
    if (st != CUBLAS_STATUS_SUCCESS) {
        fprintf(stderr, "cublasCreate failed: %d\n", (int)st);
        return 12;
    }
    const float alpha = 1.0f, beta = 0.0f;
    st = cublasSgemm(handle, CUBLAS_OP_N, CUBLAS_OP_N,
                     m, n, k, &alpha, d_a, m, d_b, k, &beta, d_c, m);
    if (st != CUBLAS_STATUS_SUCCESS) {
        fprintf(stderr, "cublasSgemm failed: %d\n", (int)st);
        return 13;
    }
    st = cublasGemmEx(handle, CUBLAS_OP_N, CUBLAS_OP_N,
                      m, n, k, &alpha,
                      d_ah, CUDA_R_16F, m,
                      d_bh, CUDA_R_16F, k,
                      &beta,
                      d_c_ex, CUDA_R_32F, m,
                      CUBLAS_COMPUTE_32F, CUBLAS_GEMM_DEFAULT);
    if (st != CUBLAS_STATUS_SUCCESS) {
        fprintf(stderr, "cublasGemmEx failed: %d\n", (int)st);
        return 14;
    }
    if ((cerr = cudaDeviceSynchronize()) != cudaSuccess ||
        (cerr = cudaMemcpy(h_c, d_c, sizeof(h_c), cudaMemcpyDeviceToHost)) != cudaSuccess ||
        (cerr = cudaMemcpy(h_c_ex, d_c_ex, sizeof(h_c_ex), cudaMemcpyDeviceToHost)) != cudaSuccess) {
        fprintf(stderr, "D2H failed: %d (%s)\n", cerr, cudaGetErrorString(cerr));
        return 15;
    }

    double sgemm_sum = 0.0, gemmex_sum = 0.0;
    for (int i = 0; i < 16; ++i) {
        sgemm_sum += (double)h_c[i];
        gemmex_sum += (double)h_c_ex[i];
    }
    printf("PROGRAM=cublas_gemm\n");
    printf("SGEMM_C0=%.6f\n", h_c[0]);
    printf("SGEMM_C15=%.6f\n", h_c[15]);
    printf("SGEMM_SUM=%.6f\n", sgemm_sum);
    printf("GEMMEX_C0=%.6f\n", h_c_ex[0]);
    printf("GEMMEX_SUM=%.6f\n", gemmex_sum);

    cublasDestroy(handle);
    cudaFree(d_a);
    cudaFree(d_b);
    cudaFree(d_c);
    cudaFree(d_c_ex);
    cudaFree(d_ah);
    cudaFree(d_bh);
    return 0;
}
