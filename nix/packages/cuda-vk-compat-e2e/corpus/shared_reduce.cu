#include <cuda_runtime.h>
#include <stdio.h>
#include <stdlib.h>

__global__ void shared_reduce_kernel(const float* input, float* out, int n) {
    __shared__ float sdata[64];
    int tid = threadIdx.x;
    sdata[tid] = (tid < n) ? input[tid] : 0.0f;
    __syncthreads();

    for (int stride = 32; stride > 0; stride >>= 1) {
        if (tid < stride) {
            sdata[tid] += sdata[tid + stride];
        }
        __syncthreads();
    }
    if (tid == 0) {
        out[0] = sdata[0];
    }
}

int main(void) {
    const int n = 64;
    const size_t bytes = (size_t)n * sizeof(float);
    float h_in[64];
    float h_out = -1.0f;
    for (int i = 0; i < n; ++i) {
        h_in[i] = (float)(i + 1);
    }

    float *d_in = NULL, *d_out = NULL;
    cudaError_t err;
    if ((err = cudaMalloc((void**)&d_in, bytes)) != cudaSuccess ||
        (err = cudaMalloc((void**)&d_out, sizeof(float))) != cudaSuccess) {
        fprintf(stderr, "cudaMalloc failed: %d (%s)\n", err, cudaGetErrorString(err));
        return 10;
    }
    if ((err = cudaMemcpy(d_in, h_in, bytes, cudaMemcpyHostToDevice)) != cudaSuccess) {
        fprintf(stderr, "cudaMemcpy H2D failed: %d (%s)\n", err, cudaGetErrorString(err));
        return 11;
    }

    shared_reduce_kernel<<<1, 64>>>(d_in, d_out, n);
    if ((err = cudaGetLastError()) != cudaSuccess ||
        (err = cudaDeviceSynchronize()) != cudaSuccess) {
        fprintf(stderr, "launch/sync failed: %d (%s)\n", err, cudaGetErrorString(err));
        return 12;
    }
    if ((err = cudaMemcpy(&h_out, d_out, sizeof(float), cudaMemcpyDeviceToHost)) != cudaSuccess) {
        fprintf(stderr, "cudaMemcpy D2H failed: %d (%s)\n", err, cudaGetErrorString(err));
        return 13;
    }

    printf("PROGRAM=shared_reduce\n");
    printf("N=%d\n", n);
    printf("SUM=%.6f\n", h_out);

    cudaFree(d_in);
    cudaFree(d_out);
    return 0;
}
