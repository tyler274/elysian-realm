#include <cuda_runtime.h>
#include <stdio.h>
#include <stdlib.h>

__global__ void vector_add_kernel(const float* a, const float* b, float* c, int n) {
    int idx = blockIdx.x * blockDim.x + threadIdx.x;
    if (idx < n) {
        c[idx] = a[idx] + b[idx];
    }
}

int main(void) {
    const int n = 256;
    const size_t bytes = (size_t)n * sizeof(float);
    float* h_a = (float*)malloc(bytes);
    float* h_b = (float*)malloc(bytes);
    float* h_c = (float*)malloc(bytes);
    if (!h_a || !h_b || !h_c) {
        fprintf(stderr, "host malloc failed\n");
        return 2;
    }
    for (int i = 0; i < n; ++i) {
        h_a[i] = (float)i * 0.5f;
        h_b[i] = (float)(n - i) * 0.25f;
        h_c[i] = -1.0f;
    }

    float *d_a = NULL, *d_b = NULL, *d_c = NULL;
    cudaError_t err;
    if ((err = cudaMalloc((void**)&d_a, bytes)) != cudaSuccess) {
        fprintf(stderr, "cudaMalloc(a) failed: %d (%s)\n", err, cudaGetErrorString(err));
        return 10;
    }
    if ((err = cudaMalloc((void**)&d_b, bytes)) != cudaSuccess) {
        fprintf(stderr, "cudaMalloc(b) failed: %d (%s)\n", err, cudaGetErrorString(err));
        return 11;
    }
    if ((err = cudaMalloc((void**)&d_c, bytes)) != cudaSuccess) {
        fprintf(stderr, "cudaMalloc(c) failed: %d (%s)\n", err, cudaGetErrorString(err));
        return 12;
    }
    if ((err = cudaMemcpy(d_a, h_a, bytes, cudaMemcpyHostToDevice)) != cudaSuccess ||
        (err = cudaMemcpy(d_b, h_b, bytes, cudaMemcpyHostToDevice)) != cudaSuccess) {
        fprintf(stderr, "cudaMemcpy H2D failed: %d (%s)\n", err, cudaGetErrorString(err));
        return 13;
    }

    vector_add_kernel<<<(n + 63) / 64, 64>>>(d_a, d_b, d_c, n);
    if ((err = cudaGetLastError()) != cudaSuccess) {
        fprintf(stderr, "launch failed: %d (%s)\n", err, cudaGetErrorString(err));
        return 14;
    }
    if ((err = cudaDeviceSynchronize()) != cudaSuccess) {
        fprintf(stderr, "sync failed: %d (%s)\n", err, cudaGetErrorString(err));
        return 15;
    }
    if ((err = cudaMemcpy(h_c, d_c, bytes, cudaMemcpyDeviceToHost)) != cudaSuccess) {
        fprintf(stderr, "cudaMemcpy D2H failed: %d (%s)\n", err, cudaGetErrorString(err));
        return 16;
    }

    double sum = 0.0;
    for (int i = 0; i < n; ++i) {
        sum += (double)h_c[i];
    }
    printf("PROGRAM=vector_add\n");
    printf("N=%d\n", n);
    printf("SAMPLE_0=%.6f\n", h_c[0]);
    printf("SAMPLE_17=%.6f\n", h_c[17]);
    printf("SAMPLE_255=%.6f\n", h_c[255]);
    printf("SUM=%.6f\n", sum);

    cudaFree(d_a);
    cudaFree(d_b);
    cudaFree(d_c);
    free(h_a);
    free(h_b);
    free(h_c);
    return 0;
}
