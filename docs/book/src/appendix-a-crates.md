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
| **P2** | `p2-formal-ratchets/` | Monotonic Proof-Hygiene Ratchets Across Verus, Kani, Loom, and Strict-Provenance Miri {{cite:lattuada2023verus}} | Ch. 2, Ch. 7, Ch. 17 |
| **P3** | `p3-elysia-zfs/` | Pure-Safe Copy-on-Write Storage with Differential OpenZFS Verification {{cite:bonwick2003zfs}} | Ch. 9, Ch. 10 |
| **P4** | `p4-asym-sched-rt/` | Firmware-Assisted Asymmetric Scheduling Under Hard Real-Time Determinism Locks {{cite:abeni1998cbs}} | Ch. 6, Ch. 7 |
| **P5** | `p5-atg-pricing/` | Finite-Dimensional Convex-Hull and Cut-Rank Pricing for Heterogeneous Kernel Placement {{cite:necula1997pcc}} | Ch. 6, Ch. 17 |
| **P6** | `p6-sovereign-net/` | Composable Sovereign Networking: Atomic Netfilter, `Noise_IKpsk2`, and Post-Quantum SSH {{cite:donenfeld2017wireguard}} {{cite:nist2024fips203}} | Ch. 12 |
| **P7** | `p7-dmabuf-p2p/` | Memory-Safe DMA-BUF Peer-to-Peer Pipelines with IOMMU Quarantine {{cite:villani2025treeborrows}} | Ch. 8, Ch. 11, Ch. 15 |
| **P8** | `p8-rootless-oci-zfs/` | Zero-SUID Container Sandboxes with Crash-Safe Delegated ZFS Leases {{cite:watson2010capsicum}} | Ch. 13, Ch. 16 |

## A.2. Representative Crate Map by Architectural Layer

| Layer | Tier | Representative Crates |
| --- | --- | --- |
| Boot & Trust Root | UEFI `no_std` | `PhiLia093` / Sprout (`boot`, `bls`, `config`, `eficore`, `parsing`, `build`, `nixos-tool`), `elysia` (`ELYSIA_BOOT_MAGIC`) |
| Audited Hardware TCB | Audited `unsafe` | `elysia-ostd` (`3,961` LOC), `arch`, `memory`, `sync`, `elysia-core`, `elysia-macros`, `uefi-stub` |
| Allocators & VM | Safe / TCB | `ElyMalloc` (`elymalloc-core`, `elymalloc-c`, `vma-core`), `zswap`, `userfaultfd` |
| Tasks & IPC | `#![forbid(unsafe_code)]` | `proc`, `clone`, `exit-state`, `fd-table`, `wait`, `futex`, `ptrace`, `prctl`, `uts`, `pipe`, `iov`, `epoll`, `timerfd`, `inotify`, `flock`, `ntsync` |
| Scheduling & RT | `#![forbid(unsafe_code)]` | `asym-sched`, `sched-policy`, `sched-state`, `rt`, `ftmr`, `cpufreq`, `cpufreq-arm`, `atg-sched` |
| Storage & VFS | `#![forbid(unsafe_code)]` | `vfs`, `mount`, `open-flags`, `seek`, `stat`, `stat-abi`, `statfs-abi`, `copy-range`, `xattr`, `partition`, `fs-*`, `elysia-zfs`, `elysia-zfs-cli`, `elysia-zfs-ioctl` |
| Devices & GPU | `#![forbid(unsafe_code)]` | `nvme-core`, `nvme`, `dm-crypt`, `pci`, `iommu`, `usb`, `input`, `tty`, `wireless`, `rtl8126`, `rdma`, `media`, `drm`, `drm-amd`, `drm-intel`, `drm-msm` |
| Networking & Security | `#![forbid(unsafe_code)]` | `net-fw`, `net-msg`, `net-sockopt`, `net-unix`, `net-wg`, `security`, `caps`, `macho`, `recover` |
| Virtualization | `#![forbid(unsafe_code)]` | `vmm`, `nested-svm`, `vbs`, `elysia-bhyve` |
| Control Plane | Pure Rust | `elysian-realm` (`oci`, `ctr`, `ssh`, `privilege`, `provision`, `install`, `live_ai`, `cpu`, `guest_agent`, `zero_c`, `oracle`) |

## A.3. Reproducible Verification Commands

```sh
# Offline book checks & HTML build
python3 -W error -B scripts/sync-metrics.py --check
python3 -W error -B scripts/sync-citations.py
python3 -W error -B scripts/mdbook-cite.py --check
python3 -W error -B -m unittest -v tests/test_m12_docs.py
mdbook build docs/book

# Deterministic arXiv-safe tarball for any paper P1-P8
./docs/papers/arxiv-package.sh docs/papers/p1-tcb-minimization /tmp/p1.tar.gz
```
