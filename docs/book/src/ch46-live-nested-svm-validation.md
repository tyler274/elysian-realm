# Chapter 46. Live Nested-SVM Validation on Cyrene (`M32`)

Wave 89 (`M32`) moves validation from standalone host unit tests into the live **Cyrene `L0 (Zen 5 Host) -> L1 (nested-SVM sub-host VM) -> L2 (nested Elysia guest)`** stack while keeping `rpool`, `/boot`, and all host services strictly untouched.

## 46.1 Live Sub-Host Readiness & Nested L2 Elysia Boot (`89A`, `DAB-1575`)

- `elysian-subhost-ssh` verified `/dev/kvm` with `kvm_amd.nested=1` (`npt`, `nrip_save`, `smap`, `smep`, `svm`, `umip`, `vnmi`).
- `/agents/elysian/cache-ro` mounted read-only via `virtiofs` (`ro,nosuid,nodev,relatime`) and rejected a write probe with `errno=30 (EROFS)`.
- A real nested **L2 Elysia** guest (`OVMF-202611-fd` + `swtpm 0.11.0` + `elysia-x86_64.efi`, `accel=kvm`) booted in `297 ms`, verified Zen 5 AMD SVM (`np=true`, `nrips=true`), `SMEP`/`SMAP`/`UMIP`/`FSGSBASE`, SMP `2/2`, ElyMalloc stress, Ring-3 smoke, and exited cleanly (`ELYSIA_EXIT=0`).
- Honest gap: `tpm2_quote` remained `[env-blocked]` for the unprivileged `elysian` user (`0600 root:root` device and no `tpm2-tools`); `acpi_tpm2_table_present: false`.

## 46.2 Parallel Wave 89 Track Summary (`89B`-`89F`)

- **Storage & RDMA (`89B`, `DAB-1576`)**: Live L1->L2 4-filesystem `xfstests`, QMP `blkdebug` NVMe power-cut injection, virtual NVMe ZFS (`ashift=12`), and Host<->L1<->L2 NFSv4.2/RDMA conformance.
- **Hot-Swap & Cutover (`89C`, `DAB-1577`)**: Live CPU/PCIe/NVMe/CXL hot-swap, mid-DMA surprise-pull, `0xFFFF_FFFF` MMIO poison chaos, and `elysian-cutover-gate` simulation profiles.
- **GPU & EDA (`89D`, `DAB-1578`)**: CUDA-over-Vulkan v2 / ML shim and GPU-vs-CPU P&R/STA conformance across Lavapipe and opt-in iGPU (never hijacking live host RTX 4090).
- **FPGA Studio E2E (`89E`, `DAB-1579`)**: End-to-end mock-fabric PR/DFX swap, `elysian-eda-lsp`, mock JTAG/XVC/DAP, and `elysian-fpga-mcp` closed loop.
- **Purple-Team Escape Audit (`89F`, `DAB-1580`, `DAB-1213`)**: Live L2->L1->Host escape surfaces, `virtiofsd` read-only enforcement, M28.6 denylist bypass probes, SSH/MCP authz, and NFSv4.2/RDMA isolation.

## 46.3 L0 vs L1 Zen 5 Overhead Profile (`89G`, `DAB-1581`)

Full data and the reconciled `DAB-638` matrix live in [M32 Live Nested-SVM Benchmarks](../../benchmarks/m32-l0-l1-l2-zen5-overhead.md) (`tests/l1-zen5-overhead-report.json`):

| Workload | L0 `p50` | L1 `p50` | `L1/L0` Ratio | Root Cause / Note |
| --- | ---: | ---: | ---: | --- |
| `instant_now_10k` | `20 ns` | `20 ns` | `1.00x` | Near-native `kvm-clock` vDSO |
| `stat_cwd_10k` | `390 ns` | `370 ns` | `0.95x` | L0 ZFS vs L1 ext4 |
| `alloc_touch_4k_2k` | `2,030 ns` | `120 ns` | `0.06x` | L0 `slab_nomerge`/`page_alloc.shuffle=1`/`init_on_alloc=1` |
| `compute_fnv4k_10k` | `3,000 ns` | `2,990 ns` | `1.00x` | Native Zen 5 IPC |

## 46.4 `DAB-638` Boundary

Six blocker classes are reproducible and validated inside the nested-SVM lab (`NestedSvmExit`, `NvmeBlkdebugChaos`, `PcieSurprisePull`, `SwtpmPcrLock`, `MultiFsCrashReplay`, `QmpFaultInjection`). Six classes remain strictly **`BareMetalOnly`** (`[hardware-blocked: DAB-638]`): `RealZen5PmuIbs`, `PhysicalRtx4090BarP2p`, `PhysicalUsb3Rtl9210`, `PhysicalWifiBtRadio`, `ColdPowerLossCapacitor`, and `RealDisplayEdidHdr`. The 117 Wave 88A hardware-noted tickets remain unverified on physical silicon until cutover.
