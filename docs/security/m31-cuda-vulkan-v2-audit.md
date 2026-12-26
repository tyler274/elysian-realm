# Milestone M31 Independent Purple-Team Security Audit

`Refs DAB-1561`, `Refs DAB-1213`.

Independent security audit of the merged Wave 87 Milestone M31 CUDA-over-Vulkan v2 stack on `tyler274/elysian-realm` `main`, paired with the pure-safe `#![no_std]` (`+ alloc`), `#![forbid(unsafe_code)]` auditor crate `crates/elysian-cuda-v2-audit/` and standalone Verus proof `formal/verus/w92b1_cuda_v2_audit.rs`.

## Audited Deliverables

| Track | PR | Scope | Merge SHA |
| --- | --- | --- | --- |
| `87A` | `#312` | Pure-Rust PTX 7-9 frontend, `ptx_norm.rs`, `cuda_types.rs`, `cuGetExportTable` registry | `8bbb59f3` |
| `87B` | `#318` | SPIR-V 1.6 lowering, `VK_KHR_buffer_device_address`, subgroup ops, `ELYSPV16` disk shader cache | `36da13fb` |
| `87C` | `#311` | `elysian-cuda-ml-libs` Vulkan 1.3 SPIR-V ML kernel descriptors and CPU fallback | `10f0d52f` |
| `87D` | `#316` | Opt-in userspace `nix/pkgs/zluda-oracle.nix`, `elysian-zluda-oracle`, differential baseline | `d7f3c83a` |

## Findings Summary

All four tracks passed independent security review with zero open blocking defects:

1. **Buffer Device Address (`VK_KHR_buffer_device_address`) and Capability Gating (`87B`, `#318`)**:
   - `is_bda_access_in_bounds` rejects zero `base_va`, `size_bytes`, `ptr`, and `access_bytes`, checks both `base_va.checked_add(size_bytes)` and `ptr.checked_add(access_bytes)`, and verifies `ptr >= base_va && access_end <= end`.
   - `negotiate_compile_caps` gates `buffer_device_address` on `vulkan_1_3`; `VulkanDeviceInfo::recommended_compile_caps` conservatively sets `buffer_device_address: false`.
   - `vote.sync` / `redux.sync` fail closed when `subgroup_ballot` / `subgroup_arithmetic` are disabled.
   - `validate_structured_cfg_depth` bounds `OpSelectionMerge` / `OpLoopMerge` nesting to `MAX_STRUCTURED_CFG_DEPTH = 64`.
   - `validate_coop_mat_stride` enforces layout-specific minimum stride and `MAX_COOP_TILE_DIM`.
2. **Dark-API `cuGetExportTable` and `unsafe_lines` Ratchet (`87A`, `#312`)**:
   - Caught and resolved during review: initial `#312` head `1fa276d9` regressed `unsafe_lines` by `+4` (`4180 > 4176`). Amended head `25788318` extracted safe `is_supported_export_table` outside `unsafe extern "C" fn cuGetExportTable`, restoring `ln=4175 <= 4176`.
   - `cuGetExportTable` rejects null pointers, validates registry entries (non-empty name, `size_bytes >= size_of::<usize>()`, unique UUIDs), matches `UUID_CUDART_INTERFACE` explicitly, and nulls `*pp_export_table` returning `CUDA_ERROR_NOT_SUPPORTED` for unknown UUIDs.
   - `parse_uuid_hex` enforces exactly 32 ASCII hexadecimal bytes.
   - `parse_params` enforces power-of-two `.align` in `1..=4096` and rejects dangling `.align`; `ptx_norm.rs` invalidates all `dst.split('|')` names in `const_preds`.
3. **Content-Addressed Disk Shader Cache (`87B`, `#318`) and ML Shaders (`87C`, `#311`)**:
   - `shader_cache.rs` (`#![forbid(unsafe_code)]`) uses clean-room FIPS 180-4 SHA-256 with constant-time-style XOR-fold digest comparison, `ELYSPV16` magic/version checks, `16 MiB` caps across encode/decode/`meta.len()`, strict 64-lowercase-hex keys, `..`/empty root rejection, symlink rejection before and after `create_dir_all`, and atomic `.tmp.<pid>.<seq>` `create_new(true)` + `sync_all()` + `rename()` writes.
   - `vk_shaders.rs` `validate_spirv_words` checks `5 <= len <= 16_384`, `SPV_MAGIC`, version `1.0..=1.6`, non-zero ID bound, and overflow-free word-count framing.
4. **ZLUDA Userspace Isolation (`87D`, `#316`)**:
   - Zero C++, ROCm/HIP, or LLVM dependencies are linked into kernel or core `elysian-cuda-*` crates.
   - `nix/pkgs/zluda-oracle.nix` is strictly opt-in (`zludaBinDir ? null`) with `lib.escapeShellArg`, direct `exec python3 "$@"`, zero unverified downloads, and honest `env_blocked` status when absent.
   - `elysian-zluda-oracle` caps `MAX_TRACE_EVENTS = 10_000` and `MAX_SYMBOL_LEN = 128`, rejects `CUDA_POISON_HANDLE` (`u64::MAX`), checks strict monotonic `seq == idx`, restricts symbols to `[A-Za-z_][A-Za-z0-9_]{0,127}`, and restricts ICD names to `[A-Za-z0-9_.-]{1,64}` without `..`.

## Residual Non-Blocking Hardening Items

- `shader_cache.rs`: uses pure-safe `std::fs` `symlink_metadata` on leaf root and entry paths (standard POSIX path-based TOCTOU vs `openat2(RESOLVE_NO_SYMLINKS)` and intermediate ancestor symlinks in `root`).
- `elysian-cuda-ml-libs/src/fft.rs`: `fft_stage_plan_vk` casts `(n / 2).max(1) as u32`; optional `u32::try_from` hardening.
- `elysian-zluda-oracle/src/latch.rs`: `OracleLatchState::from_bits` maps reserved bit values `5..=7` to `Idle` (unreachable through public pack helpers; fail-closed mapping to `RegressionDetected` is optional hardening).
- `scripts/run-zluda-differential-oracle.py`: `validate_baseline` defaults missing `"failed"` keys to `0`; requiring an explicit integer `"failed"` tightens schema checking.

## Unverified / Hardware-Blocked Scope

- `[hardware-blocked]`: live multi-ICD BDA and `VK_KHR_cooperative_matrix` execution on physical RTX 4090 (`10de:2684`, intentionally untouched without explicit user opt-in per isolation policy).
- `[env-blocked]`: live `vosen/ZLUDA` (`zluda_trace*`, `cuda_check`) differential execution when user-supplied binaries are absent.
