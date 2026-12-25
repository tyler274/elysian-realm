#include <cuda_runtime.h>
#include <stdio.h>

__global__ void graph_add_kernel(float* data, float delta, int n) {
    int idx = blockIdx.x * blockDim.x + threadIdx.x;
    if (idx < n) {
        data[idx] += delta;
    }
}

int main(void) {
    const int n = 64;
    float h_data[64];
    for (int i = 0; i < n; ++i) {
        h_data[i] = (float)i;
    }

    float* d_data = NULL;
    cudaStream_t stream = NULL;
    cudaGraph_t graph = NULL;
    cudaGraphExec_t graph_exec = NULL;
    cudaError_t err;

    if ((err = cudaMalloc((void**)&d_data, sizeof(h_data))) != cudaSuccess ||
        (err = cudaMemcpy(d_data, h_data, sizeof(h_data), cudaMemcpyHostToDevice)) != cudaSuccess ||
        (err = cudaStreamCreate(&stream)) != cudaSuccess) {
        fprintf(stderr, "setup failed: %d (%s)\n", err, cudaGetErrorString(err));
        return 10;
    }

    if ((err = cudaStreamBeginCapture(stream, cudaStreamCaptureModeGlobal)) != cudaSuccess) {
        fprintf(stderr, "cudaStreamBeginCapture failed: %d (%s)\n", err, cudaGetErrorString(err));
        return 11;
    }
    graph_add_kernel<<<1, 64, 0, stream>>>(d_data, 2.0f, n);
    graph_add_kernel<<<1, 64, 0, stream>>>(d_data, 5.0f, n);
    if ((err = cudaStreamEndCapture(stream, &graph)) != cudaSuccess) {
        fprintf(stderr, "cudaStreamEndCapture failed: %d (%s)\n", err, cudaGetErrorString(err));
        return 12;
    }

#if CUDART_VERSION >= 12000
    err = cudaGraphInstantiate(&graph_exec, graph, 0);
#else
    err = cudaGraphInstantiate(&graph_exec, graph, NULL, NULL, 0);
#endif
    if (err != cudaSuccess) {
        fprintf(stderr, "cudaGraphInstantiate failed: %d (%s)\n", err, cudaGetErrorString(err));
        return 13;
    }
    if ((err = cudaGraphLaunch(graph_exec, stream)) != cudaSuccess ||
        (err = cudaGraphLaunch(graph_exec, stream)) != cudaSuccess ||
        (err = cudaStreamSynchronize(stream)) != cudaSuccess) {
        fprintf(stderr, "cudaGraphLaunch/sync failed: %d (%s)\n", err, cudaGetErrorString(err));
        return 14;
    }
    if ((err = cudaMemcpy(h_data, d_data, sizeof(h_data), cudaMemcpyDeviceToHost)) != cudaSuccess) {
        fprintf(stderr, "cudaMemcpy D2H failed: %d (%s)\n", err, cudaGetErrorString(err));
        return 15;
    }

    double sum = 0.0;
    for (int i = 0; i < n; ++i) {
        sum += (double)h_data[i];
    }
    printf("PROGRAM=cuda_graphs\n");
    printf("N=%d\n", n);
    printf("SAMPLE_0=%.6f\n", h_data[0]);
    printf("SAMPLE_63=%.6f\n", h_data[63]);
    printf("SUM=%.6f\n", sum);

    cudaGraphExecDestroy(graph_exec);
    cudaGraphDestroy(graph);
    cudaStreamDestroy(stream);
    cudaFree(d_data);
    return 0;
}
