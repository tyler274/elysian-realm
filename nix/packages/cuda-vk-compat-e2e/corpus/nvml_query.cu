#include <nvml.h>
#include <stdio.h>

int main(void) {
    nvmlReturn_t rc = nvmlInit_v2();
    if (rc != NVML_SUCCESS) {
        fprintf(stderr, "nvmlInit_v2 failed: %d (%s)\n", (int)rc, nvmlErrorString(rc));
        return 10;
    }
    unsigned int count = 0;
    rc = nvmlDeviceGetCount_v2(&count);
    if (rc != NVML_SUCCESS || count < 1) {
        fprintf(stderr, "nvmlDeviceGetCount_v2 failed: %d (%s) count=%u\n",
                (int)rc, nvmlErrorString(rc), count);
        return 11;
    }
    nvmlDevice_t dev = NULL;
    rc = nvmlDeviceGetHandleByIndex_v2(0, &dev);
    if (rc != NVML_SUCCESS) {
        fprintf(stderr, "nvmlDeviceGetHandleByIndex_v2 failed: %d (%s)\n",
                (int)rc, nvmlErrorString(rc));
        return 12;
    }
    char name[96] = {0};
    char uuid[96] = {0};
    char drv[80] = {0};
    nvmlMemory_t mem = {0, 0, 0};
    if ((rc = nvmlDeviceGetName(dev, name, sizeof(name))) != NVML_SUCCESS ||
        (rc = nvmlDeviceGetUUID(dev, uuid, sizeof(uuid))) != NVML_SUCCESS ||
        (rc = nvmlDeviceGetMemoryInfo(dev, &mem)) != NVML_SUCCESS ||
        (rc = nvmlSystemGetDriverVersion(drv, sizeof(drv))) != NVML_SUCCESS) {
        fprintf(stderr, "nvml query failed: %d (%s)\n", (int)rc, nvmlErrorString(rc));
        return 13;
    }
    printf("PROGRAM=nvml_query\n");
    printf("DEVICE_COUNT=%u\n", count);
    printf("NAME=%s\n", name);
    printf("UUID=%s\n", uuid);
    printf("MEM_TOTAL=%llu\n", (unsigned long long)mem.total);
    printf("DRIVER_VERSION=%s\n", drv);
    nvmlShutdown();
    return 0;
}
