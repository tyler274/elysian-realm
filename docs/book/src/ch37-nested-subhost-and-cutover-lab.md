# Chapter 37. Nested Sub-Host Validation and Pre-Cutover Lab (`M28`)

> **Status:** `[In Progress]` across Milestone `M28` (`DAB-1475` through `DAB-1480`).
> Physical host-storage and bare-metal cutover validation remain
> `[hardware-blocked: DAB-638]` until operator sign-off.

Milestone `M28` turns `Cyrene` (`AMD Ryzen 9 9950X3D`, `AMD-V`, `kvm_amd.nested=1`,
`1.74 TiB` free on `agents`) into a reproducible nested virtualization lab:
`L0` (NixOS host) runs an isolated `L1` Elysia sub-host VM whose backing disks
live strictly on ZFS CoW clones under `agents/elysian/vms`, and `L1` in turn
runs `L2` nested guests and chaotic storage/fault experiments without ever
touching `rpool`, `/tmp`, `/boot`, or host NVMe devices.

## 37.1. Architecture and Track Separation

Each `M28` workstream owns a disjoint slice with independent Purple-Team and
performance verification:

| Track | Ticket | Scope | Primary Artifacts |
| --- | --- | --- | --- |
| `80A` | `DAB-1475` | Opt-in `L1` sub-host VM lifecycle & ZFS CoW clone manager | `modules/services/elysian-subhost-vm.nix`, `crates/elysian-subhost-ctl/` |
| `80B` | `DAB-1476` | Nested fault lab (`blkdebug` NVMe chaos, power cut, surprise pull, `L2` runner) | `crates/elysian-fault-lab/`, `scripts/run-nested-fault-lab.py` |
| `80C` | `DAB-1477` | Scoped Host-to-`L1` MCP bridge & operator workflow skill | `crates/elysian-subhost-mcp/`, `.agents/skills/elysia-subhost-lab/SKILL.md` |
| `80D` | `DAB-1478` | Native `L1` dogfooding harness (CLI/IDE/ACP/toolchain) | `crates/elysian-dogfood-harness/`, `nix/subhost-dev-profile.nix` |
| `80E-PT` | `DAB-1479` | Independent `L2 -> L1 -> L0` escape & threat audit | `crates/elysian-subhost-audit/`, `docs/security/m28-nested-escape-audit.md` |
| `80E-Perf` | `DAB-1479` | Independent Zen 5 nested overhead profile & Living Book chapter | `docs/benchmarks/m28-nested-zen5-profile.md`, this chapter |
| `80F` | `DAB-1480` | Fail-closed passthrough denylist, 3-device stub matrix & cutover gate | `crates/elysian-cutover-gate/`, `modules/hardware/elysian-vfio-passthrough.nix` |

## 37.2. Storage Isolation and `DAB-1474` Runner Cutover

All `M28` development clones, build caches, scratch directories, and VM disks
reside strictly on the dedicated `agents` ZFS pool (`1.74 TiB` available):

- Clones: `/agents/elysian/host/work/<track>`
- Build caches and scratch: `/agents/elysian/host/cache` and `/agents/elysian/host/tmp`
- VM disk images and CoW snapshots: `/agents/elysian/vms`
- GitHub Actions self-hosted runners (live on `Cyrene` NixOS gen-100): per-slot
  `RUSTUP_HOME` and `TMPDIR` under `/agents/elysian/cache/github-runners/{rustup,tmp}-<slot>`

This eliminates shared `rustup` directory races, protects `rpool` from
transient build bloat, and keeps every `L1`/`L2` disk mutation instantly
reversible via ZFS rollback.

## 37.3. Zen 5 Nested Overhead Profile Summary

The live hardware capabilities and `--release` microbenchmark baseline for
`crates/elysian-nested-virt-oracle` are recorded in
[`docs/benchmarks/m28-nested-zen5-profile.md`](../../benchmarks/m28-nested-zen5-profile.md):

- **Host SVM capabilities:** `KVM_API_VERSION=12` on Linux `7.3.8` with
  `nested=1`, `npt=Y`, `avic=Y`, `sev=N`, plus `x2avic`, `vgif`, `vnmi`,
  `tsc_scale`, `nrip_save`, `decodeassists`, `flushbyasid`, and `vmcb_clean`.
- **Oracle latency (`--release`, `200,000` ops):**
  - `AtomicL2VcpuLatch` `enter_guest -> vm_exit -> resume_ready`: `p50=12 ns`,
    `p99=12 ns` (`83.1M ops/s`).
  - `check_l1_l2_dma_isolation` + `check_nested_mmio_read_u64`: `p50=3 ns`,
    `p99=3 ns` (`331.5M ops/s`).
  - `negotiate_l2_caps` (`AMD SVM` `L0 -> L1 -> L2`): `p50=2 ns`, `p99=2 ns`
    (`397.1M ops/s`).
- **Pending live guest measurements:** `L1` KVM boot latency, `L1 -> L2` SVM
  VM-exit cycles, and `QMP blkdebug` NVMe fault replay latencies remain
  `[env-blocked]` pending Tracks `80A` and `80B`. Bare-metal GPU/USB/Wi-Fi
  passthrough timings remain `[hardware-blocked: DAB-638]`.

## 37.4. Pre-Cutover Denylist and Exit Criteria

Before any operator considers bare-metal cutover on `Cyrene`, the `M28`
readiness gate (`80F`, `DAB-1480`) enforces:

1. **Fail-closed host-storage denylist:** block host NVMe controllers
   (`144d:a80a`, `144d:a80c`) and any PCI BDF or USB block device backing
   `rpool`, `agents`, or `/boot`. No personal drive serials are committed to
   source, fixtures, or documentation.
2. **Honest baseline separation:** `tests/cutover-readiness-{cyrene,laptop,tablet}.json`
   separates `passed_real_hw_passthrough`, `passed_emulated_stub`, and
   `remaining_bare_metal_only` so emulated passes can never mask unverified
   physical hardware.
3. **Independent verification:** every `M28` Rust crate enforces
   `#![forbid(unsafe_code)]`, drop-in `formal/proof-manifest.d/*.toml`
   (`unbound=0`), standalone `fn main() {}` Verus proofs (`N verified (0 errors)`,
   zero escapes), zero-`kani::assume` Kani proofs, Loom DPOR where atomic, and
   Miri Tree Borrows strict-provenance leak-ON checks.

## 37.5. Cross-References

- [Chapter 14. Virtualization, Nested VMM & Confidential Computing](ch14-virtualization.md)
- [Chapter 36. Post-Cross-Pollination Zen 5 Comparative Report](ch36-post-cross-pollination-zen5-report.md)
- [Future Horizons (`M23`-`M28`)](future-horizons.md)
- [M28 Nested Zen 5 Performance Profile](../../benchmarks/m28-nested-zen5-profile.md)
