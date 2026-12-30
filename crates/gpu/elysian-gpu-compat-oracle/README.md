# elysian-gpu-compat-oracle

Pure-safe (`#![forbid(unsafe_code)]`), zero-dependency, `#![no_std]`-compatible
oracle for multi-vendor GPU driver selection and ABI compatibility:

- **Driver Selector Policy Engine** (`src/selector.rs`): selects safe drivers
  for NVIDIA (`0x10DE`), AMD (`0x1002`), Intel (`0x8086`), and Qualcomm
  (`0x17CB` / `0x5143`) PCI devices across `x86_64`, `aarch64`, and `riscv64`,
  enforcing Secure Boot signature verification and IOMMU quarantine before
  admitting any hardware driver (failing closed to `GenericSoftware`).
- **NVIDIA Device & Procfs ABI Probe Suite** (`src/nvidia_abi.rs`): validates
  `/dev/nvidia*`, `/dev/nvidia-uvm*`, and `/proc/driver/nvidia/*` node paths,
  minor-number bounds, GSP-RM version floors, and ioctl encoding limits without
  panics.
- **Vulkan/`wgpu` Cooperative-Matrix Fallback Ladder** (`src/coop_matrix.rs`):
  deterministic, monotone fallback across `CooperativeMatrixNv`,
  `CooperativeMatrixKhr`, `SubgroupSimd`, and `ScalarFallback` with tile-shape
  and dtype validation.

## License

Dual-licensed under `MIT OR Apache-2.0`.

## Verification

- Host tests: `cargo +1.100.1 test --target x86_64-unknown-linux-gnu`
- Miri (Tree Borrows, strict provenance, leaks enabled):
  `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test --target x86_64-unknown-linux-gnu`
- Kani (zero `kani::assume`):
  `RUSTUP_TOOLCHAIN=1.100.1-x86_64-unknown-linux-gnu cargo kani --solver cadical`
- Verus (unbounded invariants):
  `formal/verus/gpu_driver_selector_invariants.rs`
