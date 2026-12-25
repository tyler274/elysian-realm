#include <cuda_runtime.h>
#include <stdio.h>
#include <stdlib.h>

__global__ void saxpy_kernel(float alpha, const float* x, float* y, int n) {
    int idx = blockIdx.x * blockDim.x + threadIdx.x;
    if (idx < n) {
        y[idx] = fmaf(alpha, x[idx], y[idx]);
    }
}

int main(void) {
    const int n = 256;
    const float alpha = 2.5f;
    const size_t bytes = (size_t)n * sizeof(float);
    float* h_x = (float*)malloc(bytes);
    float* h_y = (float*)malloc(bytes);
    if (!h_x || !h_y) {
        return 2;
    }
    for (int i = 0; i < n; ++i) {
        h_x[i] = (float)(i - 128) * 0.125f;
        h_y[i] = (float)i * 0.5f;
    }

    float *d_x = NULL, *d_y = NULL;
    cudaError_t err;
    if ((err = cudaMalloc((void**)&d_x, bytes)) != cudaSuccess ||
        (err = cudaMalloc((void**)&d_y, bytes)) != cudaSuccess) {
        fprintf(stderr, "cudaMalloc failed: %d (%s)\n", err, cudaGetErrorString(err));
        return 10;
    }
    if ((err = cudaMemcpy(d_x, h_x, bytes, cudaMemcpyHostToDevice)) != cudaSuccess ||
        (err = cudaMemcpy(d_y, h_y, bytes, cudaMemcpyHostToDevice)) != cudaSuccess) {
        fprintf(stderr, "cudaMemcpy H2D failed: %d (%s)\n", err, cudaGetErrorString(err));
        return 11;
    }

    saxpy_kernel<<<(n + 63) / 64, 64>>>(alpha, d_x, d_y, n);
    if ((err = cudaGetLastError()) != cudaSuccess ||
        (err = cudaDeviceSynchronize()) != cudaSuccess) {
        fprintf(stderr, "launch/sync failed: %d (%s)\n", err, cudaGetErrorString(err));
        return 12;
    }
    if ((err = cudaMemcpy(h_y, d_y, bytes, cudaMemcpyDeviceToHost)) != cudaSuccess) {
        fprintf(stderr, "cudaMemcpy D2H failed: %d (%s)\n", err, cudaGetErrorString(err));
        return 13;
    }

    double sum = 0.0;
    for (int i = 0; i < n; ++i) {
        sum += (double)h_y[i];
    }
    printf("PROGRAM=saxpy\n");
    printf("N=%d\n", n);
    printf("SAMPLE_0=%.6f\n", h_y[0]);
    printf("SAMPLE_128=%.6f\n", h_y[128]);
    printf("SAMPLE_255=%.6f\n", h_y[255]);
    printf("SUM=%.6f\n", sum);

    cudaFree(d_x);
    cudaFree(d_y);
    free(h_x);
    free(h_y);
    return 0;
}
