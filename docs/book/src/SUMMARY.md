# Summary

[Foreword: Amphoreus, Epoch Cycles, and the Names We Carry](foreword.md)
[Preface - The Design and Implementation of the Elysian Realm Operating System - As I've Written](preface.md)

# Part I - Foundations & Architecture

- [Chapter 1. Introduction & Architecture Overview](ch01-introduction.md)
- [Chapter 2. Kernel Organization & TCB Minimization](ch02-kernel-organization.md)
- [Chapter 3. Boot Chain, PhiLia093 UEFI & Measured Handoff](ch03-boot-and-handoff.md)

# Part II - Memory, Processes & Scheduling

- [Chapter 4. Memory Management & ElyMalloc](ch04-memory-management.md)
- [Chapter 5. Processes, Threads & Structured Concurrency](ch05-processes-and-threads.md)
- [Chapter 6. Asymmetric Scheduling & sched_ext](ch06-asymmetric-scheduling.md)
- [Chapter 7. Hard Real-Time Partitions & Determinism Locks](ch07-realtime-determinism.md)

# Part III - IPC, Storage & Filesystems

- [Chapter 8. IPC, Signals & io_uring](ch08-ipc-and-io-uring.md)
- [Chapter 9. Virtual File System, Naming & Access Control](ch09-vfs-and-acls.md)
- [Chapter 10. Elysia-ZFS: CoW Storage & Integrity](ch10-elysia-zfs.md)
- [Chapter 11. Device Architecture, NVMe & DMA-BUF P2P](ch11-devices-and-p2p.md)
- [Chapter 33. RW XFS v5, `xfstests`, `bcachefs-tools`, and Filesystem Profiling](ch33-rw-xfs-xfstests-and-bcachefs-tools.md)
- [Chapter 34. Clean-Room RW F2FS, `xfstests` Burn-Down, and XLOG Performance](ch34-f2fs-and-xfstests-burndown.md)
- [Chapter 35. Unified Four-Filesystem Zen 5 Comparative Benchmarks](ch35-four-fs-unified-zen5-bench.md)
- [Chapter 36. Post-Cross-Pollination Zen 5 Comparative Report](ch36-post-cross-pollination-zen5-report.md)

# Part IV - Networking, Security & Virtualization

- [Chapter 12. Networking, Netfilter, WireGuard & PQ SSH](ch12-networking-and-pq-ssh.md)
- [Chapter 13. Capabilities, Landlock & Exploit Mitigations](ch13-security-architecture.md)
- [Chapter 14. Virtualization, Nested VMM & Confidential Computing](ch14-virtualization.md)
- [Chapter 14b. Workstation Hardware Matrix](ch14-hardware-matrix.md)
- [Chapter 37. Nested Sub-Host Validation and Pre-Cutover Lab (`M28`)](ch37-nested-subhost-and-cutover-lab.md)

# Part V - Graphics, Gaming & AI Runtime

- [Chapter 15. Graphics, Wayland Display & Open GPU Stack](ch15-graphics-and-gpu.md)
- [Chapter 21. Hardened Gaming Stack (`elysian.gaming.vodka`)](ch21-vodka-gaming-stack.md)
- [Chapter 22. Vulkan Tensor Cores, XMX, WMMA, and Ray Tracing Cores](ch22-vulkan-rt-tensor-cores.md)
- [Chapter 24. Swap-on-ZFS, NVMe-GPU P2P DMA, and Protected Media Playback](ch24-swap-p2p-media-hdcp.md)
- [Chapter 27. CUDA-over-Vulkan and the Cross-Vendor AI Runtime](ch27-cuda-over-vulkan-and-ai-runtime.md)

# Part VI - Containers, Toolchain & Self-Hosted Ecosystem

- [Chapter 16. Rootless Containers, Delegation & elysian-realm](ch16-containers-and-tooling.md)
- [Chapter 18. Pure-Rust Offline AI LiveUSB Co-Pilot](ch18-ai-copilot.md)
- [Chapter 19. ElyNix Clean-Room Architecture](ch19-elynix-architecture.md)
- [Chapter 20. ZFS CoW Cargo CAS, NVMe DMA Transfer Path, LSP Bridge, and MCP Server](ch20-cargo-zfs-cas-mcp.md)
- [Chapter 25. ElyOS Toolchain and Self-Hosting Architecture](ch25-elyos-toolchain-and-selfhosting.md)
- [Chapter 26. Self-Hosted Rust Forge Schema and Anti-Loop Mirroring](ch26-selfhosted-rust-forge.md)
- [Chapter 32. Zero-Touch Multi-Host Redeploy and Desktop Showcase](ch32-zero-touch-redeploy-and-desktop-showcase.md)
- [Chapter 38. IronTomb and `elygit` Shadow Dogfood](ch38-irontomb-elygit-dogfood.md)
- [Chapter 39. Flake Consolidation and NFSv4.2-over-RDMA](ch39-flake-consolidation-and-nfs-rdma.md)
- [Chapter 40. Dynamic Hot-Swap, FPGA Reconfiguration, and Rust `uutils` Coreutils (`M23`/`M24`)](ch40-hotswap-fpga-and-uutils.md)
- [Chapter 41. FPGA Fabric Transport, Accelerator Offload, and Pure-Rust EDA (`M24`/`M25`)](ch41-fpga-fabric-and-rust-eda.md)
- [Chapter 42. GPU-Accelerated P&R, MCMM STA, Formal LEC, and Timing Simulation (`M25`/`M26`)](ch42-gpu-pnr-sta-and-sim.md)
- [Chapter 43. Multi-Vendor FPGA Backends and Elysian FPGA Studio for Zed (`M27`)](ch43-multi-vendor-fpga-and-zed-studio.md)
- [Chapter 44. Agentic FPGA MCP, Hardware Debugging, and Composed Conformance Corpus (`M27`)](ch44-fpga-mcp-hwdbg-and-corpus.md)
- [Chapter 45. CUDA-over-Vulkan v2, Buffer Device Address, and Multi-ICD Performance (`M31`)](ch45-cuda-vulkan-v2-and-dark-api.md)
- [Chapter 46. Live Nested-SVM Validation on Cyrene (`M32`)](ch46-live-nested-svm-validation.md)
- [Chapter 47. SASS Binary Translation and CUDA Parity (`M33`)](ch47-sass-binary-translation-and-cuda-parity.md)
- [Chapter 48. Dual-Elysia Bare-Metal Lab and `DAB-638` Reconciliation (`M34`)](ch48-dual-elysia-bare-metal-lab.md)
- [Chapter 49. Self-Hosted L1 CI, Degraded Soak, and Cutover Readiness (`M35`)](ch49-selfhosted-l1-ci-and-cutover-readiness.md)
- [Chapter 50. Workstation Gaming, Real-Time Audio, and Cross-Milestone Hardening (`M36`)](ch50-workstation-gaming-audio-and-hardening.md)
- [Chapter 51. Pure-Rust PipeWire, ALSA mmap, and JACK Audio (`M37`)](ch51-pure-rust-pipewire-and-jack-audio.md)
- [Chapter 52. Drop-In PipeWire & JACK ABI Shims and Differential Oracle (`M38`)](ch52-dropin-pipewire-abi-and-oracle.md)
- [Chapter 53. Native Windows, DX12, and GDK Compatibility Stack (`M39`)](ch53-native-windows-dx12-compat-and-oracle.md)
- [Chapter 54. Clean-Room Rust vGSP & VFIO-mdev GPU Sharing (`M40`)](ch54-clean-room-rust-vgsp-gpu-sharing.md)
- [Chapter 55. Turnkey Nested-Virt Developer Environment (`M45`)](ch55-turnkey-nested-dev-environment.md)
- [Chapter 56. Pure-Rust VMM Parity, Control Plane, and Audit (`M46`)](ch56-pure-rust-vmm-parity-and-audit.md)
- [Chapter 57. Typed `elynix` Frontends, Dependent Types, and Zed LSP (`M48`)](ch57-typed-elynix-frontends-and-lsp.md)
- [Chapter 58. Pure-Rust Systemd Stack, ABI Facades, and Audit (`M47`)](ch58-pure-rust-systemd-stack.md)
- [Chapter 59. Zero-`libc` Direct Syscalls and Cross-OS Binary Oracles (`M49`)](ch59-zero-libc-direct-syscalls-and-cross-os-oracles.md)
- [Chapter 60. Rattle, AnTT, and Formal Machine Models (`M50`)](ch60-rattle-antt-and-formal-machine-models.md)
- [Chapter 61. RISC-V 64 Parity, Formal Machine Model, and Confined `simpipe` Oracle (`M51`)](ch61-riscv64-parity-and-simpipe-oracle.md)
- [Chapter 62. L1 Dev-Environment Optimization, Self-Update, and Rollback (`M52`)](ch62-l1-dev-env-optimization.md)
- [Chapter 63. Developer QA, Conformance, and Platform Parity (`M53`)](ch63-m53-toolchain-and-platform-parity.md)
- [Chapter 64. Production PipeWire, Pulse, ALSA, and JACK Stack (`M54`)](ch64-pipewire-production-stack.md)
- [Chapter 65. Pure-Rust Systemd Purple-Team Audit & Constrained-RAM Gates (`M55.3`)](ch65-systemd-purple-team-and-ram-gates.md)
- [Chapter 66. Unified End-to-End Machine-Model Certificate (`M56.3`)](ch66-unified-machine-model-certificate.md)
- [Chapter 67. ThinkPad P16 Gen 2 & Surface Pro 11 LiveUSB Hardening (`M57`)](ch67-thinkpad-surface-liveusb-hardening.md)
- [Chapter 68. M58 Core-Wiring Purple-Team Audit & Live Benchmark Spec (`M58.5`)](ch68-m58-core-wiring-audit-and-benchmarks.md)
- [Chapter 69. M59 Cutover Purple-Team Audit, Benchmarks & Dogfood Corpus (`M59`)](ch69-m59-cutover-audit-and-dogfood.md)
- [Chapter 70. M61 Workstation Purple-Team Audit & Zen 5 ZFS SIMD Gates (`M61`)](ch70-m61-workstation-audit-and-simd-gates.md)
- [Chapter 71. M62 Conformance, Nested-Virt Cutover & Assurance Audit (`M62`)](ch71-m62-conformance-nested-virt-and-assurance.md)

# Part VII - Formal Verification, Assurance & Purple Team

- [Chapter 17. Formal Verification, Oracles & Metrics](ch17-verification-and-epilogue.md)
- [Chapter 23. Independent Multi-Kernel Proof Refereeing](ch23-proof-refereeing.md)
- [Chapter 28. ZFS Agent Sandboxes, Purple-Team Assurance, and Hardware Threat Modeling](ch28-zfs-agent-sandboxes-and-purple-team.md)
- [Chapter 29. Hardware Safeguards and Desktop Showcase](ch29-hardware-safeguards-and-desktop-showcase.md)
- [Chapter 30. Proof Narration, Citation Tooltips, and the Ecosystem Matrix](ch30-proof-narration-and-ecosystem-matrix.md)
- [Chapter 31. Formal Telemetry, Hardening, and Proof-Citation Standards (Waves 68-73)](ch31-formal-telemetry-and-hardening-w68-73.md)
- [Verified Zen 5 Benchmarks Compendium (Waves 68-73)](benchmarks-w68-73.md)

# Part VIII - Future Horizons

- [Future Horizons (`M23`-`M28`)](future-horizons.md)

---

[Appendix A - Crate & Paper Index](appendix-a-crates.md)
[Appendix B - Verification Playbook & Hardware Gates](appendix-b-verification.md)
[Subject & Subsystem Index](index.md)
[Glossary](glossary.md)
[Citation Index](citation-index.md)
[Verification Metrics Snapshot](metrics-snapshot.md)
[Colophon](colophon.md)
