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

- Book: *The Design and Implementation of the Elysian Realm Operating System - As I've Written* (`docs/book/`, Chapters 1-26 on `main`, `ch27`-`ch28` in progress under `DAB-586`/`DAB-1212`).
- Research papers: P1-P8 (`docs/papers/`).

## Wave 66-68 Execution & Standing Standards

- **Quad-Pillar Wave Composition Rule (`DAB-1209`):** Every wave executes (1) Feature / Linear backlog tracks, (2) dedicated Purple-Team audit tracks, (3) independent Performance profiling & optimization tracks with mandatory Security-Invariant Preservation Audits, and (4) Docs, benchmarks, READMEs, and book (`docs/book/`) sync tracks.
- **Faulty & Malicious Hardware Threat Model (`DAB-1213`):** External/peripheral hardware, DMA engines, PCIe/USB/Thunderbolt devices, and firmware tables are treated as potentially faulty or malicious (bounded MMIO polling rejecting `0xFFFF_FFFF`/`0xFFFF_FFFF_FFFF_FFFF`, copy-once DMA bounce checks, strict default-deny IOMMU/BAR/ECAM/ACPI/FDT validation, IRQ storm rate-limiting, MCE/ECC poison quarantine, 4-tool proofs).
- **Published companion releases:** `ElyMalloc v3.8.2` (`19.0x-20.7x` Zen 5, EM-1/EM-2 hardening), `ElyLD v1.1.1` (`9.08x`/`10.5x` vs `ld.bfd` on `mono_kernel --emit-relocs`, PT-3 parser hardening merged on `main`).
- **Open Wave 66-67 tracks (pending merge):** Self-host ladder `1/9` & `87.876%` ElyLD coverage (`#208`), CUDA-over-Vulkan `3.05x` RADV / `90.6%` descriptor-update skips (`#206`), PT-4 parser hardening (`#207`), and `[M22]` ZFS agent sandboxes (`#209`-`#212`).
