#include <cuda_runtime.h>
#include <stdio.h>
#include <stdlib.h>

__global__ void scale_kernel(const float* in, float* out, float factor, int n) {
    int idx = blockIdx.x * blockDim.x + threadIdx.x;
    if (idx < n) {
        out[idx] = in[idx] * factor + 1.0f;
    }
}

int main(void) {
    const int n = 128;
    const size_t bytes = (size_t)n * sizeof(float);
    float* h_in = (float*)malloc(bytes);
    float* h_out = (float*)malloc(bytes);
    if (!h_in || !h_out) {
        return 2;
    }
    for (int i = 0; i < n; ++i) {
        h_in[i] = (float)i * 0.5f;
        h_out[i] = -1.0f;
    }

    cudaStream_t stream = NULL;
    cudaEvent_t start = NULL, stop = NULL;
    float *d_in = NULL, *d_out = NULL;
    cudaError_t err;
    if ((err = cudaStreamCreate(&stream)) != cudaSuccess ||
        (err = cudaEventCreate(&start)) != cudaSuccess ||
        (err = cudaEventCreate(&stop)) != cudaSuccess) {
        fprintf(stderr, "stream/event create failed: %d (%s)\n", err, cudaGetErrorString(err));
        return 10;
    }
    if ((err = cudaMalloc((void**)&d_in, bytes)) != cudaSuccess ||
        (err = cudaMalloc((void**)&d_out, bytes)) != cudaSuccess) {
        fprintf(stderr, "cudaMalloc failed: %d (%s)\n", err, cudaGetErrorString(err));
        return 11;
    }
    if ((err = cudaEventRecord(start, stream)) != cudaSuccess ||
        (err = cudaMemcpyAsync(d_in, h_in, bytes, cudaMemcpyHostToDevice, stream)) != cudaSuccess) {
        fprintf(stderr, "event/H2D async failed: %d (%s)\n", err, cudaGetErrorString(err));
        return 12;
    }
    scale_kernel<<<2, 64, 0, stream>>>(d_in, d_out, 3.0f, n);
    if ((err = cudaGetLastError()) != cudaSuccess ||
        (err = cudaMemcpyAsync(h_out, d_out, bytes, cudaMemcpyDeviceToHost, stream)) != cudaSuccess ||
        (err = cudaEventRecord(stop, stream)) != cudaSuccess ||
        (err = cudaEventSynchronize(stop)) != cudaSuccess ||
        (err = cudaStreamSynchronize(stream)) != cudaSuccess) {
        fprintf(stderr, "async pipeline failed: %d (%s)\n", err, cudaGetErrorString(err));
        return 13;
    }

    float elapsed_ms = -1.0f;
    if ((err = cudaEventElapsedTime(&elapsed_ms, start, stop)) != cudaSuccess) {
        fprintf(stderr, "cudaEventElapsedTime failed: %d (%s)\n", err, cudaGetErrorString(err));
        return 14;
    }

    double sum = 0.0;
    for (int i = 0; i < n; ++i) {
        sum += (double)h_out[i];
    }
    printf("PROGRAM=streams_events\n");
    printf("N=%d\n", n);
    printf("ELAPSED_NONNEG=%d\n", elapsed_ms >= 0.0f ? 1 : 0);
    printf("SUM=%.6f\n", sum);

    cudaEventDestroy(start);
    cudaEventDestroy(stop);
    cudaStreamDestroy(stream);
    cudaFree(d_in);
    cudaFree(d_out);
    free(h_in);
    free(h_out);
    return 0;
}
