# M40 Clean-Room Rust vGSP & VFIO-mdev GPU Sharing Benchmarks (Zen 5)

Measured on **AMD Ryzen 9 9950X3D 16-Core Processor** (`Linux 7.3.8 x86_64`, `cargo 1.100.1`, `--release --test-threads=1`) on `elysian-realm` commit `15a27c4` for Wave 99 Track `99F` (`DAB-1835`, Milestone `M40.6`).

## 1. Wave 99 / Milestone `M40` Merged Track Matrix

| Track | Ticket | PR / Commit | Scope |
| --- | --- | --- | --- |
| `99A` | `DAB-1830` | `Elysia#209` (`6075249b`) | `elysia-vgsp` RPC framing, strict default-deny allowlist, per-tenant handle table, and bounded TSG scheduler |
| `99B` | `DAB-1831` | `Elysia#210` (`6efc7e5d`) | `elysia-vgsp` VRAM partitioning, scrub-before-reuse, GMMU/BAR isolation, uniform guest handle errors, tenant TSG caps |
| `99C` | `DAB-1832` | `Elysia#211` (`89d1e48c`) | `elysia-vfio-mdev` bus lifecycle, virtual PCIe/MSI-X, M28.6 vGPU attach policy, FLR-before-rebind |
| `99D` | `DAB-1833` | `er#378` (`893c2e8c`) | `crates/elysian-vgsp-ctl/`, `nix/modules/elysian-vgsp.nix`, `tests/test_vgsp_conformance.py` |
| `99E` | `DAB-1834` | `er#380` (`15a27c46`) | `crates/elysian-vgsp-audit/`, `docs/security/m40-rust-vgsp-security-audit.md`, `nix/modules/elysian-vgsp.nix` hardening (`M40-8`) |
| `99F` | `DAB-1835` | This PR | This report, `DAB-638` sync, and Living Book Chapter 54 |

All five preceding `M40` tracks are merged and verified across `tyler274/Elysia` and `tyler274/elysian-realm`.

## 2. Independent Zen 5 `--release` M40 Crate Benchmarks (`3` runs each)

Clean release build time across both `elysian-realm` `M40` crates: **`0.97 s`**.

| Crate | Target | Kind | Tests | Run 1 | Run 2 | Run 3 | 3-Run Median |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| `elysian-vgsp-ctl` | `elysian_vgsp_ctl` | `lib` | `7/7` | `12.88 ms` | `13.02 ms` | `12.84 ms` | `12.88 ms` |
| `elysian-vgsp-audit` | `elysian_vgsp_audit` | `lib` | `3/3` | `9.77 ms` | `7.11 ms` | `9.44 ms` | `9.44 ms` |

Summed median across both executable `elysian-realm` `M40` suites: **`22.32 ms`** (`12.88 + 9.44 ms`, **`10/10` passed**, `0` failed, `0` ignored).

*Cross-repo kernel crate note*: `tyler274/Elysia` hosts the companion pure-safe `#![no_std]` `#![forbid(unsafe_code)]` suites `elysia-vgsp` (`99A` `6075249b`, `99B` `6efc7e5d`) and `elysia-vfio-mdev` (`99C` `89d1e48c`), which are not part of the `elysian-realm` Cargo workspace and are verified independently in `tyler274/Elysia` CI. No cross-repo runtime timings are extrapolated here.

## 3. `DAB-638` Hardware-Blocked Silicon Gate Reconciliation

| Gate | Status | Reason |
| --- | --- | --- |
| Live RTX 4090 (`10de:2684` + `10de:22ba`) GSP-RM mailbox & RPC | **`[hardware-blocked: DAB-638]`** | Requires bare-metal NVIDIA Ada silicon and opt-in host-restore arming. |
| Hardware GMMU TLB shootdown & BAR0/BAR1 trap latency | **`[hardware-blocked: DAB-638]`** | Requires bare-metal IOMMU/vGPU hardware page-table invalidation measurements. |
| Physical VRAM scrub DMA throughput & latency | **`[hardware-blocked: DAB-638]`** | Requires live GPU VRAM controller timing on bare-metal RTX 4090. |
| Physical PCIe FLR rollback & rebind timing | **`[hardware-blocked: DAB-638]`** | Requires bare-metal PCIe root-port Function Level Reset cycle. |
| Host storage (`144d:a80a`, `144d:a80c`, `rpool`, `/boot`) mediated attach | **Always denied** | Unconditionally rejected by M28.6 policy (`99C`/`99D`/`99E`). |

## 4. Security-Invariant Preservation Audit (`#4318`)

1. **Zero GPL-2.0 / `open-iov` Contamination & Zero New `unsafe`**: All `M40` crates across both repositories are clean-room `#![forbid(unsafe_code)]` `MIT OR Apache-2.0` implementations with zero GPL/LGPL/AGPL `Cargo.toml` dependencies, zero `open-iov`/`vgsp.ko` code copied (`M40-9` in `docs/security/m40-rust-vgsp-security-audit.md`), and zero `unsafe-ratchet.json` growth (`blk=497, fn=155, impl=4, ln=4176, nosaf=209`).
2. **Nix Backing-Mount Hardening Closed (`M40-8` Fixed)**: Track `99E` (`15a27c46`) updated `nix/modules/elysian-vgsp.nix` so `isSafeAbsPath` compares protected prefixes case-insensitively and rejects trailing `/.`, and enforced `isSafeAbsPath cfg.backingMount` on non-empty mounts.
3. **Residual Parity & Hardening Items Tracked**: Medium items `M40-1` (reject `GMMU_PTE_WRITABLE` without `GMMU_PTE_PRESENT` in `elysia-vgsp`) and `M40-2` (display-class allowlist in `elysia-vfio-mdev::check_vgpu_attach`) plus low items `M40-3`..`M40-6` remain transparently tracked in `docs/security/m40-rust-vgsp-security-audit.md` ahead of live RTX 4090 wiring.
4. **Honesty & Artifact Hygiene**: Bare-metal RTX 4090 mailbox, GMMU, VRAM scrub DMA, and FLR gates are tagged `[hardware-blocked: DAB-638]`. Zero secrets, zero drive serials, zero AI attribution, zero legacy key names, and zero em/en dashes.
