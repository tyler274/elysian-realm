# elysian-pytorch-cuda-conformance

Pure-safe (`#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`) conformance harness
for PyTorch CUDA semantics (`test_cuda`, `test_nn`, `test_linalg`, `test_ops`) and
Triton/cuTile PTX-to-SPIR-V 1.5 lowering compatibility (`DAB-1085`, `DAB-1081`).

## Modules

- `allocator`: caching allocator arena reuse, splitting, coalescing, and
  segment reclamation modeled over `elysian_cuda_vk_core::state::AddressTable`.
- `streams`: async stream/event dependency ordering, CUDA Graph capture/replay
  DAG cycle rejection, and lock-free `AtomicSuiteLatch`.
- `numerics`: `test_nn`, `test_linalg`, and `test_ops` numerical tolerance checks
  over `elysian_cuda_ml_libs` reference evaluators and
  `elysian_cuda_ecosystem::tolerance`.
- `triton_cutile`: PTX parsing, NVRTC bridge validation, and SPIR-V 1.5 lowering
  checks for Triton and cuTile kernel patterns.
- `report`: deterministic monotonic JSON conformance report emitter and
  basis-point ratchet check.

Zero C/C++ sources and zero proprietary NVIDIA headers are included.
