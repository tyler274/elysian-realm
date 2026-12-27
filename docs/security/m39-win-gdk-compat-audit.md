# Milestone M39 Purple-Team Security Audit: Native Windows & GDK Compat Stack

- **Ticket**: `DAB-1721` / `DAB-1213` (Wave 98 Track `98F`, `M39.6`)
- **Audited Commits**:
  - `98A`: `tyler274/Elysia#206` (`3f93178e`, 6 pure-safe `#![forbid(unsafe_code)]` kernel modules)
  - `98B`: `tyler274/elysian-realm#370` (`72483bd9`, `elysian-win-abi` + `nix/modules/win-compat-runtime.nix`)
  - `98C`: `tyler274/elysian-realm#372` (`c0d947dc`, `elysian-dx12-runtime`)
  - `98D`: `tyler274/elysian-realm#371` (`c6df2a9f`, `elysian-win-io-haptics`)
  - `98E`: `tyler274/elysian-realm#374` (`2d3e5129`, `elysian-win-gdk-oracle` + `scripts/run-win-gdk-oracle.py`)
- **Companion crate**: `crates/elysian-win-gdk-audit` (`#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, `MIT OR Apache-2.0`)
- **Verus spec**: `formal/verus/w98f_win_gdk_audit.rs` (standalone `fn main() {}`, `0` escapes)

## Executive Summary

All Milestone M39 modules across both `tyler274/Elysia` and
`tyler274/elysian-realm` are clean-room `MIT OR Apache-2.0` implementations with
zero new `unsafe` blocks and zero GPL-3.0/LGPL contamination. No critical or
high-severity vulnerabilities were found in the merged pure-safe cores.

Two medium-severity hardening items from `#5879` (`M39-8`: Mode-2 `/dev`, `/proc`,
`/sys` case-insensitive denial and `/./` / trailing `/.` prefix rejection) are
**fixed in this PR** with regression tests. Three medium-severity follow-on
hardening requirements (`M39-1`, `M39-3`, `M39-5`) and four low-severity items
(`M39-2`, `M39-4`, `M39-6`, `M39-7`) are documented below for live kernel and
daemon wiring.

## Findings Matrix

| ID | Severity | Location | Finding | Mitigation / Status |
| --- | --- | --- | --- | --- |
| `M39-1` | Medium | `Elysia` `crates/core/cpu/src/fast_veh.rs:78, 168` | Fast-VEH `validate_veh_restore` bounds `nested_depth < 16`, canonical user `IP`/`SP`, and 16-byte stack alignment (blocking stack-pivot to kernel/unaligned VAs), but silently masks privileged `RFLAGS` bits (`IOPL`/`NT`/`VM`/`IF`) instead of returning `Err(VehError::PrivilegedFlagsViolation)`. | Follow-on live trampoline must reject privileged bits fail-closed (or log attempts) and scrub volatile GPR/XMM/YMM/ZMM registers on context switch (`check_fast_veh_restore_strict`). |
| `M39-2` | Low | `Elysia` `crates/core/cpu/src/fast_veh.rs:109-143` | Dual-GS `validate_dual_teb_switch` blocks kernel `GS_BASE` aliasing (`CVE-2019-1125` class), non-canonical, and unaligned bases, with `aarch64` `TPIDR_EL0`/`TPIDRRO_EL0` parity. Does not reject `fs_base == gs_base` (or `tpidr_el0 == tpidrro_el0`). | Add non-aliasing check (`check_dual_gs_swapgs_isolation`) and emit `LFENCE` after `SWAPGS` in live x86-64 entry/exit asm. |
| `M39-3` | Medium | `Elysia` `crates/core/proc-vm/src/write_watch.rs:10-12, 61-149, 179-192` | `PlaceholderTable` caps count at `512` and `WriteWatchBitmap` caps pages at `4096` (16 MiB window). `reserve_placeholder` checks page alignment/overflow/overlap, but does not enforce `USER_VA_LIMIT_48` or an aggregate per-process byte cap. | Reject kernel VAs and enforce aggregate placeholder byte cap (`check_placeholder_quota_and_user_va`) before wiring live VMAs. |
| `M39-4` | Low | `Elysia` `crates/drivers/dmabuf-nvme/src/directstorage.rs:81-108` | `DirectStorageQueue::enqueue` enforces non-zero range, overflow check, queue cap `256`, and 4 KiB P2P alignment (falling back to `io_uring`), but accepts a bare `p2p_capable: bool` without an IOMMU domain or host-storage denylist token. | Bind live P2P submissions to IOMMU-isolated domains excluding PCI class `0x01` host/boot disks (`check_directstorage_iommu_and_denylist`). |
| `M39-5` | Medium | `Elysia` `crates/drivers/dmabuf-nvme/src/directstorage.rs:57-65` | `validate_win_prefix_case_policy` fails closed on `Sensitive`/`Mixed` ZFS modes. Case-insensitive path folding creates a symlink/dot-segment escape hazard against case-sensitive confinement checks. | Resolve components with `O_NOFOLLOW` and perform ASCII case-insensitive prefix confinement rejecting `..`, `//`, `/./`, `/.`, `\` (`check_case_insensitive_confined_path`). |
| `M39-6` | Low | `Elysia` `crates/drivers/input/src/dualsense.rs:7-72` | Input report length (`64`), queue depth (`64`), and trigger modes (`<= 6`) are enforced; `DUALSENSE_OUTPUT_REPORT_BYTES` (`48`) has no validator function and BT CRC32 is deferred to live `hidraw`. | Enforce both `64`-byte input and `48`-byte output lengths plus mode bounds (`check_dualsense_hidraw_report`); verify BT CRC32 in live transport. |
| `M39-7` | Low | `Elysia` `crates/drivers/drm/src/d3dkmt_pacing.rs:38-53`, `crates/core/ntsync/src/iocp.rs:42-89` | `validate_direct_scanout_present` enforces monotonic `present_id`, non-decreasing `target_flip_ns`, VRR `[1ms, 41.67ms]`, and HDR10 `<= 10_000` nits; `IocpPort` bounds `concurrency <= 256`, `entries <= 1024`, `spin <= 64`. `acquire_point` monotonicity is unchecked against prior presents. | Track and validate monotonic `acquire_point` in live DRM commit wiring. |
| `M39-8` | Medium (Fixed) | `elysian-realm` `scripts/run-win-gdk-oracle.py:72`, `crates/elysian-win-gdk-oracle/src/mode2.rs:51-62` | Mode-2 path checks lacked case-insensitive `/dev`, `/proc`, `/sys` denial on `resolved_str` and allowed `/./` / trailing `/.` in `is_confined_prefix` (`#5879`). | **Fixed in this PR** with regression tests in `run-win-gdk-oracle.py --self-test` and `win_gdk_oracle_tests.rs` (`check_mode2_protected_root_denied`). |
| `M39-9` | Info (Pass) | `tyler274/Elysia` (`6075249b`), `tyler274/elysian-realm` (`2d3e5129`) | Automated license scan across all `Cargo.toml` manifests and source trees. | **0 GPL/LGPL/AGPL `Cargo.toml` licenses** in both repos. **0 GPL text hits in `Elysia`**. **1 doc-comment reference in `elysian-realm`** (`scripts/run-win-gdk-oracle.py:9` documenting opt-in external binary oracle; zero bundled code or assets). Repo `unsafe-ratchet.json` preserved (`blk=497, fn=155, impl=4, ln=4176, nosaf=209`). |

## Residual Scope

- Live bare-metal DualSense USB/BT fuzzing, NVMe-to-VRAM P2P IOMMU DMA testing,
  GPU silicon HDR10/VRR scanout, and opt-in Mode-2 unmodified binary execution
  remain `[hardware-blocked: DAB-638]` / `[env-blocked]` and are outside this
  pure-safe audit crate PR.
