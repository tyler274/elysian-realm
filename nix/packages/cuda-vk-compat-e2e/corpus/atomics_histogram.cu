#include <cuda_runtime.h>
#include <stdio.h>

__global__ void histogram_kernel(const unsigned int* data, unsigned int* bins, int n, int num_bins) {
    int idx = blockIdx.x * blockDim.x + threadIdx.x;
    if (idx < n) {
        unsigned int bin = data[idx] % (unsigned int)num_bins;
        atomicAdd(&bins[bin], 1u);
    }
}

int main(void) {
    const int n = 256;
    const int num_bins = 16;
    unsigned int h_data[256];
    unsigned int h_bins[16];
    for (int i = 0; i < n; ++i) {
        h_data[i] = (unsigned int)((i * 7 + 3) % 256);
    }
    for (int i = 0; i < num_bins; ++i) {
        h_bins[i] = 0u;
    }

    unsigned int *d_data = NULL, *d_bins = NULL;
    cudaError_t err;
    if ((err = cudaMalloc((void**)&d_data, sizeof(h_data))) != cudaSuccess ||
        (err = cudaMalloc((void**)&d_bins, sizeof(h_bins))) != cudaSuccess) {
        fprintf(stderr, "cudaMalloc failed: %d (%s)\n", err, cudaGetErrorString(err));
        return 10;
    }
    if ((err = cudaMemcpy(d_data, h_data, sizeof(h_data), cudaMemcpyHostToDevice)) != cudaSuccess ||
        (err = cudaMemset(d_bins, 0, sizeof(h_bins))) != cudaSuccess) {
        fprintf(stderr, "cudaMemcpy/Memset failed: %d (%s)\n", err, cudaGetErrorString(err));
        return 11;
    }

    histogram_kernel<<<4, 64>>>(d_data, d_bins, n, num_bins);
    if ((err = cudaGetLastError()) != cudaSuccess ||
        (err = cudaDeviceSynchronize()) != cudaSuccess) {
        fprintf(stderr, "launch/sync failed: %d (%s)\n", err, cudaGetErrorString(err));
        return 12;
    }
    if ((err = cudaMemcpy(h_bins, d_bins, sizeof(h_bins), cudaMemcpyDeviceToHost)) != cudaSuccess) {
        fprintf(stderr, "cudaMemcpy D2H failed: %d (%s)\n", err, cudaGetErrorString(err));
        return 13;
    }

    printf("PROGRAM=atomics_histogram\n");
    printf("BINS=");
    for (int i = 0; i < num_bins; ++i) {
        printf("%s%u", i == 0 ? "" : ",", h_bins[i]);
    }
    printf("\n");

    cudaFree(d_data);
    cudaFree(d_bins);
    return 0;
}
