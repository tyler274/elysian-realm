#include <cuda_fp16.h>
#include <cuda_runtime.h>
#include <stdio.h>

__global__ void fp16_fma_kernel(const __half* a, const __half* b, const __half* c, float* out, int n) {
    int idx = blockIdx.x * blockDim.x + threadIdx.x;
    if (idx < n) {
        __half res = __hfma(a[idx], b[idx], c[idx]);
        out[idx] = __half2float(res);
    }
}

int main(void) {
    const int n = 64;
    __half h_a[64], h_b[64], h_c[64];
    float h_out[64];
    for (int i = 0; i < n; ++i) {
        h_a[i] = __float2half((float)(i % 8) * 0.5f + 1.0f);
        h_b[i] = __float2half(1.5f);
        h_c[i] = __float2half((float)(i % 4) * 0.25f);
        h_out[i] = -1.0f;
    }

    __half *d_a = NULL, *d_b = NULL, *d_c = NULL;
    float* d_out = NULL;
    cudaError_t err;
    if ((err = cudaMalloc((void**)&d_a, sizeof(h_a))) != cudaSuccess ||
        (err = cudaMalloc((void**)&d_b, sizeof(h_b))) != cudaSuccess ||
        (err = cudaMalloc((void**)&d_c, sizeof(h_c))) != cudaSuccess ||
        (err = cudaMalloc((void**)&d_out, sizeof(h_out))) != cudaSuccess) {
        fprintf(stderr, "cudaMalloc failed: %d (%s)\n", err, cudaGetErrorString(err));
        return 10;
    }
    if ((err = cudaMemcpy(d_a, h_a, sizeof(h_a), cudaMemcpyHostToDevice)) != cudaSuccess ||
        (err = cudaMemcpy(d_b, h_b, sizeof(h_b), cudaMemcpyHostToDevice)) != cudaSuccess ||
        (err = cudaMemcpy(d_c, h_c, sizeof(h_c), cudaMemcpyHostToDevice)) != cudaSuccess) {
        fprintf(stderr, "cudaMemcpy H2D failed: %d (%s)\n", err, cudaGetErrorString(err));
        return 11;
    }

    fp16_fma_kernel<<<1, 64>>>(d_a, d_b, d_c, d_out, n);
    if ((err = cudaGetLastError()) != cudaSuccess ||
        (err = cudaDeviceSynchronize()) != cudaSuccess) {
        fprintf(stderr, "launch/sync failed: %d (%s)\n", err, cudaGetErrorString(err));
        return 12;
    }
    if ((err = cudaMemcpy(h_out, d_out, sizeof(h_out), cudaMemcpyDeviceToHost)) != cudaSuccess) {
        fprintf(stderr, "cudaMemcpy D2H failed: %d (%s)\n", err, cudaGetErrorString(err));
        return 13;
    }

    double sum = 0.0;
    for (int i = 0; i < n; ++i) {
        sum += (double)h_out[i];
    }
    printf("PROGRAM=fp16_math\n");
    printf("N=%d\n", n);
    printf("SAMPLE_0=%.6f\n", h_out[0]);
    printf("SAMPLE_7=%.6f\n", h_out[7]);
    printf("SUM=%.6f\n", sum);

    cudaFree(d_a);
    cudaFree(d_b);
    cudaFree(d_c);
    cudaFree(d_out);
    return 0;
}
