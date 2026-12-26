# Chapter 40. Dynamic Hot-Swap, FPGA Reconfiguration, and Rust `uutils` Coreutils (`M23`/`M24`)

Wave 83 completes the `M23` dynamic hardware hot-swap milestone, establishes the `M24` FPGA/MPSoC foundation, and introduces tiered opt-in Rust `uutils` coreutils conformance without overriding `stdenv`.

## 40.1 Hot-Swap Control Plane (`elysia-hotswap-ctrl`)

`Elysia/crates/drivers/elysia-hotswap-ctrl` (`#![forbid(unsafe_code)]`, `#![no_std]` with `alloc`, `MIT OR Apache-2.0`) implements the pure-safe control plane coordinating CPU (`83A`), PCIe/Thunderbolt/NVMe/CXL (`83B`), and adversarial chaos testing (`83C`):

- **Fault-absorbing phase machine**: `Idle -> Quiescing -> Offline -> Removing -> Idle` (and `Online <-> Quiescing/Offline`), with `HotswapPhase::Faulted` strictly absorbing and unreachable from invalid tags.
- **Poison & traversal rejection (`DAB-1213`)**: rejects `0xFFFF_FFFF` and `0xFFFF_FFFF_FFFF_FFFF` MMIO poison markers, rejects `seq == 0` and `seq == u64::MAX`, enforces strictly monotonic `SEQNUM` ordering, and rejects `..`, `//`, NUL, whitespace, and control bytes in `devpath` and `subsystem` tokens.
- **Lock-free quiesce fence**: `AtomicHotswapFence` packs the monotonic quiesce epoch and absorbing `FENCE_FAULTED_BIT` (`1 << 63`) into a single `AtomicU64` verified by Loom DPOR.
- **Bounded uevent framing**: `HotswapEventQueue` retains at most `MAX_HOTSWAP_EVENTS = 64` entries with saturating drop accounting and emits NUL-delimited Linux uevent netlink payloads (`ACTION`, `DEVPATH`, `SUBSYSTEM`, `SEQNUM`, `QUIESCE_US`).

## 40.2 M24 FPGA & Ultra96-V2 Foundation

- **FPGA Manager (`83E`, `DAB-1432`)**: pure-safe partial reconfiguration (PR/DFX) decoupler state machine, Ed25519 + SHA-384 signed bitstream envelope with monotonic anti-rollback, TPM2 PCR measurement handoff in `PhiLia093`, and IOMMU-isolated PR regions.
- **Ultra96-V2 BSP (`83F`, `DAB-1433`)**: `aarch64` `Zynq UltraScale+ MPSoC ZU3EG` board descriptor, bounded CSU/PCAP DMA loader gated by decoupler state, coherent AXI-DMA/ACP ring invariants, and mock-CSU/PCAP verification harness (physical silicon gates tagged `[hardware-blocked: DAB-638]`).

## 40.3 Tiered Rust `uutils` Coreutils (`83H`, `DAB-1502`)

`nix/modules/uutils-coreutils.nix` (`nixosModules.uutilsCoreutils`) layers `lib.hiPrio pkgs.uutils-coreutils-noprefix` cleanly without modifying `stdenv`, supporting progressive modes (`path-override`, `elysian-services`, `strict-l1-vm`), opt-in `enableFindutils`/`enableDiffutils`, and Nix-store-only `fallbackToGnu`. Byte-exact differential verification (including non-UTF-8 sequences and symlinks) is provided by `crates/elysian-hotswap-bench::uutils_diff`.

## 40.4 Zen 5 Benchmark Summary

Full data and the `#4318` 4-point Security-Invariant Preservation Audit live in [M23 Hot-Swap & Coreutils Zen 5 Benchmarks](../../benchmarks/m23-hotswap-and-uutils-zen5.md) (`AMD Ryzen 9 9950X3D`, `Linux 7.3.8 x86_64`, `--release`):

| Metric | `p50` | `p95` | `p99` | Status |
| --- | ---: | ---: | ---: | --- |
| `hotswap_uevent_frame_10k` | `1,870 ns` | `2,380 ns` | `2,720 ns` | Within `1,000 us` budget (`367x` headroom) |
| `gnu_sha256sum_7k9b` (`n=31`) | `3.06 ms` | `4.43 ms` | `4.69 ms` | Baseline measured (`uutils`: `[env-blocked]`) |
| `gnu_sort_1280l` (`n=31`) | `3.32 ms` | `4.15 ms` | `4.16 ms` | Baseline measured (`uutils`: `[env-blocked]`) |
| `gnu_wc_l_1280l` (`n=31`) | `3.22 ms` | `4.58 ms` | `4.63 ms` | Baseline measured (`uutils`: `[env-blocked]`) |

Physical PCIe/NVMe/TB4/CXL hotplug silicon timings remain `[hardware-blocked: DAB-638]`.

## 40.5 Companion Chapters Linked in This Wave

- [Chapter 38. IronTomb and `elygit` Shadow Dogfood](ch38-irontomb-elygit-dogfood.md) (`M29`)
- [Chapter 39. Flake Consolidation and NFSv4.2-over-RDMA](ch39-flake-consolidation-and-nfs-rdma.md) (`M30`)
