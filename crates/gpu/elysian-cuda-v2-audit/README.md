# elysian-cuda-v2-audit

Independent Purple-Team `#![no_std]` (`+ alloc`), `#![forbid(unsafe_code)]` security auditor for Milestone M31 CUDA-over-Vulkan v2 (`DAB-1561`, `DAB-1213`).

Covers the merged Wave 87 surface across `elysian-cuda-vk-core`, `elysian-cuda-vk`, `elysian-cuda-ml-libs`, `elysian-zluda-oracle`, and `nix/pkgs/zluda-oracle.nix`.

## Modules

- `bda_audit`: overflow-safe `VK_KHR_buffer_device_address` range checks and fail-closed `CompileCapabilities` negotiation.
- `dark_api_audit`: strict 32-hex UUID validation, `cuGetExportTable` registry uniqueness/size checks, and `unsafe_lines` ratchet bounds.
- `shader_cache_audit`: `ELYSPV16` header/size (`16 MiB`), 64-lowercase-hex key, symlink/traversal rejection, and SPIR-V framing / `MAX_STRUCTURED_CFG_DEPTH` checks.
- `zluda_isolation`: zero LLVM/ROCm/C++ linkage policy, strict `env_blocked`/`hardware_blocked` honesty, poison handle rejection, and API symbol validation.
- `latch`: single-word lock-free absorbing `AtomicM31AuditLatch`.

## Verification

- Host tests: `cargo test --locked -p elysian-cuda-v2-audit`
- Kani (zero `kani::assume`): `cargo kani --manifest-path crates/elysian-cuda-v2-audit/Cargo.toml --solver cadical`
- Loom DPOR: `RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS=2 cargo test --release --locked -p elysian-cuda-v2-audit --lib loom_`
- Miri (leak-ON): `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test --locked -p elysian-cuda-v2-audit`
- Verus standalone: `verus formal/verus/w92b1_cuda_v2_audit.rs`

## License

Dual-licensed under `MIT OR Apache-2.0`.
