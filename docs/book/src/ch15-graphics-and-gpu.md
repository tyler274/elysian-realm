# Chapter 15. Graphics, Wayland Display & Open GPU Stack

Desktop and compute workloads in Elysia rely on Wayland compositors, clean
DRM/KMS buffer sharing, and explicit synchronization fences.

## Display & Compute Pipeline

- **DRM Buffer & Sync Model:** GEM object lifecycles, `drm_gpuvm`,
  wound-wait mutex ordering (`drm_exec`), timeline `drm_syncobj` fences, and
  PRIME `dma-buf` import/export coordinate CPU, display, and GPU queues.
- **Headless Wayland Assurance:** Automated browser and desktop oracles
  validate rendering, sandbox isolation, and `zswap` memory-reclaim behavior
  under strict security profiles.
