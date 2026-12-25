#include <cuda_runtime.h>
#include <stdio.h>

int main(void) {
    int count = 0;
    cudaError_t err = cudaGetDeviceCount(&count);
    if (err != cudaSuccess || count < 1) {
        fprintf(stderr, "cudaGetDeviceCount failed: %d (%s) count=%d\n",
                err, cudaGetErrorString(err), count);
        return 10;
    }
    struct cudaDeviceProp prop;
    err = cudaGetDeviceProperties(&prop, 0);
    if (err != cudaSuccess) {
        fprintf(stderr, "cudaGetDeviceProperties failed: %d (%s)\n",
                err, cudaGetErrorString(err));
        return 11;
    }
    printf("PROGRAM=device_props\n");
    printf("DEVICE_COUNT=%d\n", count);
    printf("NAME=%s\n", prop.name);
    printf("MAJOR=%d\n", prop.major);
    printf("MINOR=%d\n", prop.minor);
    printf("TOTAL_GLOBAL_MEM=%zu\n", prop.totalGlobalMem);
    printf("SHARED_MEM_PER_BLOCK=%zu\n", prop.sharedMemPerBlock);
    printf("REGS_PER_BLOCK=%d\n", prop.regsPerBlock);
    printf("WARP_SIZE=%d\n", prop.warpSize);
    printf("MAX_THREADS_PER_BLOCK=%d\n", prop.maxThreadsPerBlock);
    printf("MULTI_PROCESSOR_COUNT=%d\n", prop.multiProcessorCount);
    return 0;
}
