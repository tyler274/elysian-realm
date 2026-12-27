# Milestone M40 Purple-Team Security Audit: Clean-Room Rust vGSP & VFIO-mdev

- **Ticket**: `DAB-1834` / `DAB-1213` (Wave 99 Track `99E`, `M40.5`)
- **Audited Commits**:
  - `99A`: `tyler274/Elysia#209` (`6075249b`, `elysia-vgsp` RPC framing, allowlist, handle table, TSG scheduler)
  - `99B`: `tyler274/Elysia#210` (`6efc7e5d`, `elysia-vgsp` VRAM partitioning, GMMU/BAR isolation, guest handle uniformity, tenant TSG caps)
  - `99C`: `tyler274/Elysia#211` (`89d1e48c`, `elysia-vfio-mdev` bus lifecycle, virtual PCIe/MSI-X, M28.6 vGPU policy)
  - `99D`: `tyler274/elysian-realm#378` (`893c2e8c`, `elysian-vgsp-ctl`, `nix/modules/elysian-vgsp.nix`, `tests/test_vgsp_conformance.py`)
- **Companion crate**: `crates/elysian-vgsp-audit` (`#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, `MIT OR Apache-2.0`)
- **Verus spec**: `formal/verus/w99e_vgsp_audit.rs` (standalone `fn main() {}`, `0` escapes)

## Executive Summary

All Milestone M40 crates across `tyler274/Elysia` and `tyler274/elysian-realm`
are clean-room `#![forbid(unsafe_code)]` `MIT OR Apache-2.0` implementations with
zero new `unsafe` blocks and zero GPL-2.0 / `open-iov` / Linux `vfio`/`mdev`
source contamination. No critical or high-severity vulnerabilities were found.

One medium-severity hardening item from `#5910` (`M40-8`: `isSafeAbsPath` on
non-empty `cfg.backingMount` + case-insensitive root checks in
`nix/modules/elysian-vgsp.nix`) is **fixed in this PR**. Two medium-severity
parity tightenings (`M40-1`, `M40-2`), four low-severity items (`M40-3`..`M40-6`),
and two clean-pass findings (`M40-7`, `M40-9`) are recorded below.

## Findings Matrix

| ID | Severity | Location | Finding | Mitigation / Status |
| --- | --- | --- | --- | --- |
| `M40-1` | Medium | `Elysia` `crates/drivers/vgsp/src/gmmu.rs:44-46` | `validate_gmmu_pte` allows `GMMU_PTE_WRITABLE (2)` without `GMMU_PTE_PRESENT (1)`, whereas `99D`'s baseline enforces `gmmu_writable_requires_present: true`. | Reject `(flags & WRITABLE != 0) && (flags & PRESENT == 0)` in `elysia-vgsp` (`check_gmmu_pte_strict`). |
| `M40-2` | Medium | `Elysia` `crates/drivers/vfio-mdev/src/policy.rs:69-84` | `check_vgpu_attach` denies `144d:a80a`, `144d:a80c`, PCI class `0x01`, `rpool`, and `/boot`, and gates RTX 4090, but falls through to `Ok(AttachDecision::Allow)` for arbitrary non-display classes (e.g. NIC `0x02`, USB `0x0C`). `99D` requires `mediated_attach_requires_display_class: true`. | Switch to allow-display-only (`base_class == 0x03` or RTX 4090 audio `10de:22ba`) in `elysia-vfio-mdev` (`check_mdev_attach_strict`). |
| `M40-3` | Low | `Elysia` `crates/drivers/vfio-mdev/src/pci_cfg.rs:149-164, 264-275` | `MsixTable::write_entry` stores unvalidated `msg_addr` (alignment / APIC window unchecked), and virtual BARs expose only 32-bit `size_mask_lo()`. | Validate MSI-X `msg_addr` against IOMMU/APIC window and add 64-bit BAR pair tracking before live RTX 4090 wiring (`check_bar0_and_bar1_bounds`). |
| `M40-4` | Low | `Elysia` `crates/drivers/vgsp/src/vram.rs:140-149, 210-262` | `VramAllocator` strictly gates reuse on `VramSliceState::Free` (after full `scrubbed_bytes >= size_bytes`), quarantines `Faulted` permanently, and uses `checked_add`. `begin_teardown` retains `owner` during scrub (good for telemetry; `lookup_tenant_slice` still visible to old owner until `Free`). | Optionally hide `PendingScrub`/`Scrubbing` slices from guest queries (`check_vram_disjoint_and_scrubbed`). |
| `M40-5` | Low | `Elysia` `crates/drivers/vgsp/src/handle_table.rs:176-226`, `vfio-mdev/src/lifecycle.rs:121-209` | `lookup_guest`/`remove_guest` cleanly map `CrossTenantAccess` to uniform `HandleNotFound` (no cross-tenant probing oracle). `MdevBus` enforces exclusive attach, rejects destroying `Attached`, and quarantines `Faulted` (`epoch` uses `saturating_add(1)`). | Preserved; fail closed if `epoch == u64::MAX` in long-lived buses (`check_guest_handle_uniform_err`). |
| `M40-6` | Low | `Elysia` `crates/drivers/vgsp/src/scheduler.rs:187-204` | `TsgScheduler::register_tsg` enforces `MAX_TSGS=64`, `MAX_TSGS_PER_TENANT=8`, `MAX_TENANT_QUOTA_US=10s`, and `MAX_TENANT_AGG_QUOTA_US=20s`. `charge_runtime` does not require `state == TsgState::Running`, so charging a `TornDown` TSG could return it to `Preempted`. | Reject `charge_runtime` unless `state == TsgState::Running` (`check_tsg_charge_running_only`). |
| `M40-7` | Info (Pass) | `Elysia` `crates/drivers/vgsp/src/{rpc,allowlist}.rs` | 24-byte LE header (`VGSP`, v1), single-bit flags, `payload_len <= 64 KiB`, exact frame length (rejects trailing/truncated bytes), strict default-deny allowlist (`0x0001..=0x000A`; blocks `0x1000..=0x5FFF` and all unknown opcodes). | Verified in `check_rpc_frame_and_allowlist`. |
| `M40-8` | Medium (Fixed) | `elysian-realm` `nix/modules/elysian-vgsp.nix:31-51, 167` | Non-empty `cfg.backingMount` only checked `isProtectedBootMount` instead of full `isSafeAbsPath` (`#5910`); `isSafeAbsPath` compared prefixes case-sensitively. | **Fixed in this PR**: `isSafeAbsPath` now lowercases prefixes and rejects trailing `/.`, and `backingMount` assertion requires `isSafeAbsPath cfg.backingMount`. Verified via `test_vgsp_conformance.py`. |
| `M40-9` | Info (Pass) | `tyler274/Elysia` (`89d1e48c`), `tyler274/elysian-realm` (`893c2e8c`) | Automated provenance scan across all `Cargo.toml` manifests and source trees. | **0 GPL/LGPL/AGPL `Cargo.toml` licenses** in both repos; **0 `open-iov`/`vgsp.ko`/`MODULE_LICENSE("GPL"` hits** in `elysian-realm`; **1 clean-room disclaimer** in `Elysia` (`crates/drivers/vfio-mdev/README.md:12`); **0 legacy-brand hits** across M40 files. Repo `unsafe-ratchet.json` preserved (`blk=497, fn=155, impl=4, ln=4176, nosaf=209`). |

## Residual Hardware Scope

- Live RTX 4090 (`10de:2684` + `10de:22ba`) mediated passthrough, hardware
  GMMU TLB shootdown, VRAM scrub DMA, BAR0/BAR1 trap latency, and physical PCIe
  FLR rollback remain `[hardware-blocked: DAB-638]`.
