#include <cuda_runtime.h>
#include <stdio.h>

__global__ void sass_only_kernel(float* out, int n) {
    int idx = blockIdx.x * blockDim.x + threadIdx.x;
    if (idx < n) {
        out[idx] = (float)idx + 42.0f;
    }
}

int main(void) {
    const int n = 32;
    float* d_out = NULL;
    cudaError_t err = cudaMalloc((void**)&d_out, (size_t)n * sizeof(float));
    if (err != cudaSuccess) {
        fprintf(stderr, "FAIL_CLOSED_INIT=%d (%s)\n", (int)err, cudaGetErrorString(err));
        return 20;
    }
    sass_only_kernel<<<1, 32>>>(d_out, n);
    err = cudaGetLastError();
    if (err != cudaSuccess) {
        printf("PROGRAM=sass_only_fail_closed\n");
        printf("FAIL_CLOSED_ERROR=%d\n", (int)err);
        printf("FAIL_CLOSED_NAME=%s\n", cudaGetErrorName(err));
        cudaFree(d_out);
        return 0;
    }
    err = cudaDeviceSynchronize();
    if (err != cudaSuccess) {
        printf("PROGRAM=sass_only_fail_closed\n");
        printf("FAIL_CLOSED_ERROR=%d\n", (int)err);
        printf("FAIL_CLOSED_NAME=%s\n", cudaGetErrorName(err));
        cudaFree(d_out);
        return 0;
    }
    fprintf(stderr, "UNEXPECTED_SUCCESS: SASS-only kernel launched without PTX\n");
    cudaFree(d_out);
    return 1;
}
