# Elysian Realm Roadmap

Public execution across the five standalone **Elysian Realm** repositories is
tracked on **[GitHub Project V2 #1](https://github.com/users/tyler274/projects/1)**.

## Public Tracking Issues

### `tyler274/elysian-realm`

| Stage / Track | Issue | Focus |
| --- | --- | --- |
| Stage 1 | [#38](https://github.com/tyler274/elysian-realm/issues/38) | Read-only preflight, encrypted `rpool` boot, xHCI/HID/FB console, `elysia-zfs` smoke |
| Stage 2 | [#39](https://github.com/tyler274/elysian-realm/issues/39) | Headless QEMU/OVMF/`swtpm` networked workstation, `net-fw`, WireGuard, PQ SSH |
| Stage 3 (VM) | [#40](https://github.com/tyler274/elysian-realm/issues/40) | Full Cyrene VM end-to-end LiveUSB install, CLI wiring, Wayland GUI, offline AI TUI, `rkmod` & `elysian-relibc` |
| Stage 4 (Bare-Metal) | [#41](https://github.com/tyler274/elysian-realm/issues/41) | Cyrene bare-metal safe bring-up kit, secondary-ESP/LiveUSB rollback, crash-bundle collection |
| Multi-Device Matrix | [#42](https://github.com/tyler274/elysian-realm/issues/42) | ThinkPad P16 Gen 2 (`21FA002TUS`) and Surface Pro 11 (`X1E80100`, `denali-oled`) oracles |
| Governance & Release | [#43](https://github.com/tyler274/elysian-realm/issues/43) | DCO 1.1 enforcement, governance docs, Issue Forms, SemVer 2.0.0 & `crates.io` OIDC publishing |

### Companion Repositories

| Repository | Tracking Issue | Focus |
| --- | --- | --- |
| `tyler274/Elysia` | [Elysia#1](https://github.com/tyler274/Elysia/issues/1) | Standalone kernel cutover, domain-grouped workspace, formal ratchets, and Cyrene bring-up |
| `tyler274/PhiLia093` | [PhiLia093#3](https://github.com/tyler274/PhiLia093/issues/3) | Graphical bootmenu, `EFI_RNG_PROTOCOL` handoff, driver autoload, DCO & release publishing |
| `tyler274/ElyLD` | [ElyLD#3](https://github.com/tyler274/ElyLD/issues/3) | DCO, governance, SemVer release publishing, and incremental complexity bounds |
| `tyler274/ElyMalloc` | [ElyMalloc#3](https://github.com/tyler274/ElyMalloc/issues/3) | DCO, governance, SemVer release publishing, and allocator worst-case bounds |

## Reference Hardware Matrix

| Device | Architecture & Silicon | Role |
| --- | --- | --- |
| **Cyrene** | AMD Zen 5 + Radeon 610M iGPU + NVIDIA RTX 5090 | Primary workstation reference host |
| **ThinkPad P16 Gen 2** (`21FA002TUS`) | `x86_64` mobile workstation | Laptop / hybrid-GPU / docking target |
| **Surface Pro 11** (`X1E80100`, `denali-oled`) | `aarch64` Snapdragon X Elite | ARM64 UEFI / OLED / power-scaling target |

## Companion Documentation

- Book: *The Design and Implementation of the Elysian Realm Operating System - As I've Written* ([`docs/book/src/SUMMARY.md`](docs/book/src/SUMMARY.md), `72` chapter files across `ch01`-`ch71` on `main`, including `ch14-hardware-matrix.md` and `ch14-virtualization.md`).
- Research papers: P1-P8 (`8` preprints in [`docs/papers/`](docs/papers/), manifest [`docs/papers/preprints-p1-p8-manifest.json`](docs/papers/preprints-p1-p8-manifest.json)).

## Current Stack Releases

| Repository | Published Release | Next / Active Release |
| --- | --- | --- |
| `tyler274/elysian-realm` | `v0.1.0-alpha.2` | Active `main` (`xtask` `31` commands, `24` non-test scripts) |
| `tyler274/Elysia` | `v0.1.0-alpha.4` | Active `master` (XFS v5 `11/11` slices merged, `125.4x` syscall fast path) |
| `tyler274/PhiLia093` | `v0.1.0-alpha.5` | `v1.0.0` release bump in progress |
| `tyler274/ElyLD` | `v1.2.0` | `v1.3.0` releasing via [ElyLD#57](https://github.com/tyler274/ElyLD/pull/57) |
| `tyler274/ElyMalloc` | `v3.8.5` | Published |

## Milestone Roadmap (`M1`-`M68`)

### Completed Foundations

- **`M1`-`M52`**: Core kernel, UEFI Boot-on-ZFS (`PhiLia093`), OpenZFS storage, networking (`net-fw`, WireGuard, PQ SSH), pure-Rust VMM parity, typed `elynix` frontends, pure-Rust `systemd` stack, direct zero-`libc` syscalls, Rattle/AnTT machine models, RISC-V 64 parity + `simpipe` oracle, and L1 dev-environment self-update/rollback.
- **`M63` (5-repo reorg & pure-Rust `xtask`)**: Standalone proof colocation under `crates/**/proofs/` (`204` colocated manifests on `main`, `0` detached `formal/verus/*.rs` files) and `xtask` burn-down reducing non-test scripts in `scripts/` from `45` to `24` (`19` `.py` + `4` `.sh` + `stale-brand-allowlist.txt`).
- **`M64.1` (formal debt closure)**: `DAB-3495` complete with `0` `kani::assume(` sites and `0` Verus proof escapes (`verus=1,495`, `kani=1,095`, `loom=303` on `elysian-realm@390e9c70`).
- **XFS v5 (`DAB-3707`)**: Complete `11/11` decomposition slices merged plus torture/chaos and purple-team composition suites.
- **Autonomous nested-L1 EFI deploy & syscall fast path**: Zero-sudo L1 EFI deployment and guarded synchronous `x86_64` syscall fast path achieving `c_getpid = 60.9 ns` (`125.4x`), `c_raw_getpid = 76.3 ns` (`100.1x`), and `c_stat_proc_self_stat = 19,106.1 ns` (`2.01x`) inside a virtualized nested L1 QEMU/KVM guest.

### Active & Upcoming Public Tracks

- **`M54` / `M55`**: Pure-Rust PipeWire and Systemd live integration.
- **`M56`**: Rattle / `simpipe` end-to-end machine model verification.
- **`M57`**: ThinkPad P16 Gen 2 and Surface Pro 11 LiveUSB bring-up and validation.
- **`M65`**: Pure-Rust SDDM greeter.
- **`M66`**: Pure-Rust Vulkan KWin Wayland compositor.
- **`M67`**: Pure-Rust C-library drop-ins.
- **`M68`**: Upstream C-ABI conformance, L1+ dogfooding, and Firefox golden oracle.

## Standing Engineering Standards

- **Quad-Pillar Wave Composition Rule (`DAB-1209`):** Every wave executes (1) Feature / Linear backlog tracks, (2) dedicated Purple-Team audit tracks, (3) independent Performance profiling & optimization tracks with mandatory Security-Invariant Preservation Audits, and (4) Docs, benchmarks, READMEs, and book (`docs/book/`) sync tracks.
- **Faulty & Malicious Hardware Threat Model (`DAB-1213`):** External/peripheral hardware, DMA engines, PCIe/USB/Thunderbolt devices, and firmware tables are treated as potentially faulty or malicious (bounded MMIO polling rejecting `0xFFFF_FFFF`/`0xFFFF_FFFF_FFFF_FFFF`, copy-once DMA bounce checks, strict default-deny IOMMU/BAR/ECAM/ACPI/FDT validation, IRQ storm rate-limiting, MCE/ECC poison quarantine, 5-tool formal verification gates).
