#include <cuda_runtime.h>
#include <stdio.h>

__global__ void warp_shuffle_reduce_kernel(const float* input, float* out) {
    int tid = threadIdx.x;
    float val = input[tid];
    for (int offset = 16; offset > 0; offset >>= 1) {
        val += __shfl_down_sync(0xffffffffu, val, offset);
    }
    if (tid == 0) {
        out[0] = val;
    }
}

int main(void) {
    const int n = 32;
    float h_in[32];
    float h_out = -1.0f;
    for (int i = 0; i < n; ++i) {
        h_in[i] = (float)(i + 1) * 1.5f;
    }

    float *d_in = NULL, *d_out = NULL;
    cudaError_t err;
    if ((err = cudaMalloc((void**)&d_in, sizeof(h_in))) != cudaSuccess ||
        (err = cudaMalloc((void**)&d_out, sizeof(float))) != cudaSuccess) {
        fprintf(stderr, "cudaMalloc failed: %d (%s)\n", err, cudaGetErrorString(err));
        return 10;
    }
    if ((err = cudaMemcpy(d_in, h_in, sizeof(h_in), cudaMemcpyHostToDevice)) != cudaSuccess) {
        fprintf(stderr, "cudaMemcpy H2D failed: %d (%s)\n", err, cudaGetErrorString(err));
        return 11;
    }

    warp_shuffle_reduce_kernel<<<1, 32>>>(d_in, d_out);
    if ((err = cudaGetLastError()) != cudaSuccess ||
        (err = cudaDeviceSynchronize()) != cudaSuccess) {
        fprintf(stderr, "launch/sync failed: %d (%s)\n", err, cudaGetErrorString(err));
        return 12;
    }
    if ((err = cudaMemcpy(&h_out, d_out, sizeof(float), cudaMemcpyDeviceToHost)) != cudaSuccess) {
        fprintf(stderr, "cudaMemcpy D2H failed: %d (%s)\n", err, cudaGetErrorString(err));
        return 13;
    }

    printf("PROGRAM=warp_shuffle_reduce\n");
    printf("N=%d\n", n);
    printf("SUM=%.6f\n", h_out);

    cudaFree(d_in);
    cudaFree(d_out);
    return 0;
}
