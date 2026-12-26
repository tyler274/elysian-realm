# Appendix A. Crate & Companion Paper Index

This appendix summarizes the clean Elysia / `PhiLia093` crate layout and links
every companion arXiv-ready research paper (**P1–P8**) to the chapters that
introduce its design.

## A.1. Companion Papers (P1–P8)

All eight papers live under `docs/papers/` using the shared shell-escape-free
style `elysia-paper.sty` and are packaged deterministically by
`docs/papers/arxiv-package.sh`.

| Paper | Directory | Title | Related Chapters |
| --- | --- | --- | --- |
| **P1** | `p1-tcb-minimization/` | Minimizing the Unsafe Trusted Computing Base and Enforcing Monotonic Formal Verification in a Multi-Architecture Rust Kernel {{cite:chen2025asterinas}} | Ch. 1, Ch. 2 |
| **P2** | `p2-formal-ratchets/` | Monotonic Proof-Hygiene Ratchets Across Verus, Kani, Loom, and Strict-Provenance Miri {{cite:lattuada2023verus}} | Ch. 2, Ch. 7, Ch. 17, Ch. 23 |
| **P3** | `p3-elysia-zfs/` | Pure-Safe Copy-on-Write Storage with Differential OpenZFS Verification {{cite:bonwick2003zfs}} | Ch. 9, Ch. 10, Ch. 20, Ch. 24 |
| **P4** | `p4-asym-sched-rt/` | Firmware-Assisted Asymmetric Scheduling Under Hard Real-Time Determinism Locks {{cite:abeni1998cbs}} | Ch. 6, Ch. 7 |
| **P5** | `p5-atg-pricing/` | Finite-Dimensional Convex-Hull and Cut-Rank Pricing for Heterogeneous Kernel Placement {{cite:necula1997pcc}} | Ch. 6, Ch. 17 |
| **P6** | `p6-sovereign-net/` | Composable Sovereign Networking: Atomic Netfilter, `Noise_IKpsk2`, and Post-Quantum SSH {{cite:donenfeld2017wireguard}} {{cite:nist2024fips203}} | Ch. 12 |
| **P7** | `p7-dmabuf-p2p/` | Memory-Safe DMA-BUF Peer-to-Peer Pipelines with IOMMU Quarantine {{cite:villani2025treeborrows}} | Ch. 8, Ch. 11, Ch. 15, Ch. 22, Ch. 24 |
| **P8** | `p8-rootless-oci-zfs/` | Zero-SUID Container Sandboxes with Crash-Safe Delegated ZFS Leases {{cite:watson2010capsicum}} | Ch. 13, Ch. 16, Ch. 19 |

## A.2. Five Standalone Repositories & Reference Hardware Matrix

All five standalone repositories enforce PR-only default branches, automated
upstream sync (`upstream-sync.yml`), and Release-tied SemVer 2.0.0 `crates.io`
publishing, with `tyler274/nixos` acting as the slim downstream host consumer:

| Repository | Role | Domain Layout / Scope |
| --- | --- | --- |
| `tyler274/elysian-realm` | Control plane & tooling | `src/{oci,oci_edera,ctr,ctr_gui,ssh,privilege,ocap,rkmod,isolation_audit,live_ai,elysian_ai,tui,zero_c,oracle}`, 64 crates under `crates/` (incl. `elygit{,-core,-merge,-tap-harness,-transport}`, `elysian-forge-{schema,mirror,git,ci}`, `elysian-book-{citations,audiobook,director,render,web-reader}`, `elysian-cuda-{vk,vk-core,ml-abi,ml-libs,ecosystem,p2p-oracle}`, `elysian-agent-sandbox`, `elysian-assurance-gate`, `elysian-bench-suite`, `elysian-bpf-oracle`, `elysian-browser-compat-oracle`, `elysian-bt-macho`, `elysian-companion-oracle`, `elysian-cri-runtime`, `elysian-e2e-deploy-oracle`, `elysian-firstparty-gpu-conformance`, `elysian-gds-llm-oracle`, `elysian-hsrforge-oracle`, `elysian-hw-profiles`, `elysian-sandbox-policy`, `elysian-oci-oracle`, `elysian-acp-agent`, `elysian-agent-guardrails`, `elysian-llm-router`, `elysian-release-guard`, `elysian-sass-lifter`, `elysian-skydive-{a11y,overlay}`, `elysian-unsafe-audit`, `elysian-upstream-watch`, `elysian-vodka-check`), `formal/verus/`, `nix/formal-toolchain/` (unified `Lean 4.35.0`), `docs/{book,papers,adr,runbooks}` |
| `tyler274/Elysia` | Multi-arch Rust kernel | Virtual root `Cargo.toml`, `kernel/`, modular crates across `crates/{core,sched,fs,zfs,net,drivers,security,virt}/` + `crates/elysia` + `crates/zfs/elysia-zfs` (unified ZFS crate in `Elysia#39`, `aee6af77`), `elysia-partition` (`#107`), `elysia-tmr-oracle` (`#110`), `dmabuf-nvme` GDS streaming (`#115`), `tools/`, `formal/`, `scripts/` |
| `tyler274/PhiLia093` | UEFI bootloader | `boot`, `bls`, `config`, `eficore`, `parsing`, `menu-core`, `build`, `nixos-tool`; live OVMF/TPM2 PCR `5`/`11`/`12` verified (`#8`, `8d84b9c4`); PT-3 FDT/TUF hardening (`#46`, `8be81dea`) |
| `tyler274/ElyLD` | Fast Rust ELF linker | Standalone linker workspace; `v1.1.0` (`#28`, `dd4bb387`), `v1.1.1` O(N^2) scan removal (`#29`, `64e044b2`), PT-3 parser bounds (`#30`, `8b498f3d`) |
| `tyler274/ElyMalloc` | Hardened `no_std` allocator | `elymalloc-core`, `elymalloc`, `elymalloc-atg-bounds`, `elymalloc-c`, `vma-core`, `vma-c`; `v3.8.1` (`#28`, `2742c792`), `v3.8.2` EM-1/EM-2 security hardening (`#29`, `9b10c174`) |
| `tyler274/irontomb` | Control-plane forge & board | `irontomb-core`, `irontomb-service`, `irontomb-store`; shadow parity & rollback (`#71`, `fc38e616`), perf (`#73`, `ab1d7e28`), PT-4 hardening (`#74`, `a5fe4fb5`) |
| `tyler274/nixos` | Downstream host config | Imports `inputs.elysian-realm.nixosModules.*`; self-hosted KVM runners (`#155`-`#162`), multi-host `elyos-forge` (`#161`, `e3bb7639`), `agents/elysian` migration (`#165`, in flight) |

**Three-Device Reference Hardware Matrix:**

| Device | Architecture & Silicon | Role |
| --- | --- | --- |
| **Cyrene** | AMD Zen 5 + Radeon 610M iGPU + NVIDIA RTX 5090 | Primary workstation reference host |
| **ThinkPad P16 Gen 2** (`21FA002TUS`) | `x86_64` mobile workstation | Laptop / hybrid-GPU / docking oracle target (`thinkpad-p16-oracle`, `#55`) |
| **Surface Pro 11** (`X1E80100`, `denali-oled`) | `aarch64` Snapdragon X Elite | ARM64 UEFI / OLED / power-scaling oracle target (`PhiLia093#5`, `DAB-668`, DTB validator/handoff pack) |

## A.3. Representative Crate Map by Architectural Layer

| Layer | Tier | Representative Crates |
| --- | --- | --- |
| Boot & Trust Root | UEFI `no_std` | `PhiLia093` (`boot`, `bls`, `config`, `eficore`, `parsing`, `menu-core`, `build`, `nixos-tool`), `elysia` (`ELYSIA_BOOT_MAGIC`) |
| Audited Hardware TCB | Audited `unsafe` | `elysia-ostd` (`3,961` LOC), `arch`, `memory`, `sync`, `elysia-core`, `elysia-macros`, `uefi-stub` |
| Allocators & VM | Safe / TCB | `ElyMalloc` (`elymalloc-core`, `elymalloc-c`, `vma-core`), `zswap`, `userfaultfd` |
| Tasks & IPC | `#![forbid(unsafe_code)]` | `proc`, `clone`, `exit-state`, `fd-table`, `wait`, `futex`, `ptrace`, `prctl`, `uts`, `pipe`, `iov`, `epoll`, `timerfd`, `inotify`, `flock`, `ntsync` |
| Scheduling & RT | `#![forbid(unsafe_code)]` | `asym-sched`, `sched-policy`, `sched-state`, `rt`, `ftmr`, `cpufreq`, `cpufreq-arm`, `atg-sched` |
| Storage & VFS | `#![forbid(unsafe_code)]` | `vfs`, `mount`, `open-flags`, `seek`, `stat`, `stat-abi`, `statfs-abi`, `copy-range`, `xattr`, `partition`, `fs-*`, `elysia-zfs`, `elysia-zfs-cli`, `elysia-zfs-ioctl` |
| Devices & GPU | `#![forbid(unsafe_code)]` | `nvme-core`, `nvme`, `dm-crypt`, `pci`, `iommu`, `usb`, `input`, `tty`, `wireless`, `rtl8126`, `rdma`, `media`, `drm`, `drm-amd`, `drm-intel`, `drm-msm` |
| Networking & Security | `#![forbid(unsafe_code)]` | `net-fw`, `net-msg`, `net-sockopt`, `net-unix`, `net-wg`, `security`, `caps`, `macho`, `recover` |
| Virtualization | `#![forbid(unsafe_code)]` | `vmm`, `nested-svm`, `vbs`, `elysia-bhyve` |
| Control Plane & Tooling | Pure Rust | `elysian-realm` (`elygit*`, `elynix*`, `elysian-acp-agent`, `elysian-agent-guardrails`, `elysian-agent-sandbox`, `elysian-ai-copilot`, `elysian-assurance-gate`, `elysian-bench-suite`, `elysian-book-*`, `elysian-bpf-oracle`, `elysian-browser-compat-oracle`, `elysian-bt-macho`, `elysian-companion-oracle`, `elysian-cri-runtime`, `elysian-cuda-*`, `elysian-e2e-deploy-oracle`, `elysian-firstparty-gpu-conformance`, `elysian-forge-*`, `elysian-gds-llm-oracle`, `elysian-gpu-*`, `elysian-hsrforge-oracle`, `elysian-hw-profiles`, `elysian-install-gui`, `elysian-llm-router`, `elysian-media-verify`, `elysian-oci-oracle`, `elysian-onnx-cuda-conformance`, `elysian-proof-referee`, `elysian-pytorch-cuda-conformance`, `elysian-recovery-ctl`, `elysian-release-guard`, `elysian-relibc*`, `elysian-rtm-fuzz`, `elysian-sandbox-policy`, `elysian-sass-lifter`, `elysian-skydive-*`, `elysian-stage4-bench`, `elysian-unsafe-audit`, `elysian-upstream-watch`, `elysian-vk-hw-accel`, `elysian-vodka-check`, `elysian-zpool-compat`) |

## A.4. Reproducible Verification Commands

```sh
# Offline book checks, citation crate tests & HTML build
cargo test --manifest-path crates/elysian-book-citations/Cargo.toml
python3 -W error -B scripts/sync-metrics.py --check
python3 -W error -B scripts/sync-citations.py
python3 -W error -B scripts/mdbook-cite.py --check
python3 -W error -B -m unittest -v tests/test_m12_docs.py
mdbook build docs/book

# Deterministic arXiv-safe tarball for any paper P1-P8
./docs/papers/arxiv-package.sh docs/papers/p1-tcb-minimization /tmp/p1.tar.gz
```

## A.5. M7.8f Exploit-Mitigation & CVE Defense Matrix

The monotonic security profile lattice (`Off < Baseline < Hardened < Maximum`)
and red-team exploit-probe assertions are implemented in
`crates/elysian-redteam-wcet` (`DAB-138`) and tracked alongside the kernel's
`security-ratchet.json` baseline in `tyler274/Elysia` (not duplicated in this
control-plane repository).

| Mitigation | Profile Floor | Primary Defense / CVE Class | Oracle Probe |
| --- | --- | --- | --- |
| `mseal` | `Baseline` | Immutable VMA sealing against ROP/data-only `mprotect`/`munmap` attacks | `VmaUnsealAttempt` |
| `pinsyscalls` | `Baseline` | Per-site syscall entry pinning blocking arbitrary libc/gadget syscalls | `UnregisteredSyscallSite` |
| `KCFI` | `Baseline` | Indirect-branch type-hash integrity defeating C/C++ type-confusion hijacks | `KcfiTypeMismatch` |
| `XOM` | `Hardened` | Execute-only text mappings defeating JIT/code-disclosure reads | `XomDataRead` |
| `CET SHSTK` | `Hardened` | Hardware shadow stack preventing return-oriented programming (`ROP`) | `ShadowStackMismatch` |
| `Rand-KVA` | `Hardened` | Kernel virtual address randomization (`FG-KASLR` / `KARL` relinking) | `KvaBleedRead` |
| `PKU` | `Hardened` | Protection-key domain separation (`WRPKRU`) for in-process sandboxing | `PkuKeyMismatch` |
| `ASI` | `Maximum` | Address-space isolation limiting speculative secret-page leakage | `AsiSecretLeak` |
| `PAC/BTI/MTE` | `Maximum` | `aarch64` pointer authentication, branch targets, and memory tagging | `PacBtiMteFault` |

Live ON-vs-OFF WCET measurements and hardware-enforced fault probes remain
gated on physical Cyrene / ThinkPad / Surface Pro 11 hardware (`DAB-638`).

## A.6. Faulty and Malicious Hardware Safeguards (`DAB-1213`)

External devices, DMA engines, PCIe/USB/Thunderbolt endpoints, and firmware
tables are treated as potentially faulty or actively malicious (Chapter 28.6 and Chapter 29.1):
bounded MMIO polling rejecting `0xFFFF_FFFF` / `0xFFFF_FFFF_FFFF_FFFF` fault
reads, copy-once DMA descriptor validation (`CWE-367`), default-deny
overflow-free IOMMU/BAR/ECAM/ACPI/FDT disjointness checks, IRQ storm
rate-limiting, and fail-closed MCE/ECC poison-page quarantine.
