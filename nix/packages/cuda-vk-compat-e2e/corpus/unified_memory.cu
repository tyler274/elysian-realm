#include <cuda_runtime.h>
#include <stdio.h>

__global__ void double_kernel(float* buf, int n) {
    int idx = blockIdx.x * blockDim.x + threadIdx.x;
    if (idx < n) {
        buf[idx] = buf[idx] * 2.0f + 0.5f;
    }
}

int main(void) {
    const int n = 128;
    const size_t bytes = (size_t)n * sizeof(float);
    float* buf = NULL;
    cudaError_t err;
    int dev = 0;
    if ((err = cudaGetDevice(&dev)) != cudaSuccess) {
        fprintf(stderr, "cudaGetDevice failed: %d (%s)\n", err, cudaGetErrorString(err));
        return 10;
    }
    if ((err = cudaMallocManaged((void**)&buf, bytes, cudaMemAttachGlobal)) != cudaSuccess) {
        fprintf(stderr, "cudaMallocManaged failed: %d (%s)\n", err, cudaGetErrorString(err));
        return 11;
    }
    for (int i = 0; i < n; ++i) {
        buf[i] = (float)i;
    }

#if CUDART_VERSION >= 13000
    struct cudaMemLocation dev_loc = { cudaMemLocationTypeDevice, dev };
    cudaMemAdvise(buf, bytes, cudaMemAdviseSetPreferredLocation, dev_loc);
    cudaMemPrefetchAsync(buf, bytes, dev_loc, 0, NULL);
#else
    cudaMemAdvise(buf, bytes, cudaMemAdviseSetPreferredLocation, dev);
    cudaMemPrefetchAsync(buf, bytes, dev, NULL);
#endif

    double_kernel<<<2, 64>>>(buf, n);
    if ((err = cudaGetLastError()) != cudaSuccess ||
        (err = cudaDeviceSynchronize()) != cudaSuccess) {
        fprintf(stderr, "launch/sync failed: %d (%s)\n", err, cudaGetErrorString(err));
        return 12;
    }

    double sum = 0.0;
    for (int i = 0; i < n; ++i) {
        sum += (double)buf[i];
    }
    printf("PROGRAM=unified_memory\n");
    printf("N=%d\n", n);
    printf("SAMPLE_0=%.6f\n", buf[0]);
    printf("SAMPLE_127=%.6f\n", buf[127]);
    printf("SUM=%.6f\n", sum);

    cudaFree(buf);
    return 0;
}
