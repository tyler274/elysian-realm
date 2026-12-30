# elysian-vk-hw-accel-runner

Zero-external-dependency live Vulkan probe and compute execution harness for
`elysian-vk-hw-accel-core` (`DAB-750`). Loads `libvulkan.so.1` dynamically at
runtime using `dlopen`.

## Subcommands

- `dump-spv <dir>`: writes `coop_matrix_gemm.spv` and `ray_query_trace.spv`.
- `probe`: enumerates physical devices, driver metadata, all 29 Tensor/Matrix
  and Ray Tracing extensions, `VK_KHR_cooperative_matrix` tile properties, and
  `VK_KHR_acceleration_structure` limits as JSON.
- `run-live [--device-index N]`: executes real `VK_KHR_cooperative_matrix`
  FP16->FP32 GEMM (`D = A * B + C`) and real `VK_KHR_acceleration_structure`
  plus `VK_KHR_ray_query` BLAS/TLAS hit/miss tracing against CPU reference
  oracles from `elysian-vk-hw-accel-core`.

## License

Dual-licensed under `MIT OR Apache-2.0`.
