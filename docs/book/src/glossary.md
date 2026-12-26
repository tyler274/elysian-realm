# Glossary

Key terms, architectural acronyms, and invariants used throughout
*The Design and Implementation of the Elysian Realm Operating System - As I've Written*.

| Term | Definition |
| --- | --- |
| **ACS** | PCIe Access Control Services; hardware routing controls preventing unauthorized peer-to-peer DMA escapes between sibling endpoints. |
| **ASI** | Address Space Isolation; maintaining separate `FullKernel` and `ReducedUntrusted` page-table views so secrets are unmapped during untrusted execution. |
| **BLS** | Boot Loader Specification; declarative text format parsed and deterministically sorted by `PhiLia093`. |
| **Capsicum** | Object-capability security model pairing irreversible capability mode with per-descriptor `FdRights` masks {{cite:watson2010capsicum}}. |
| **CBS** | Constant Bandwidth Server; resource-reservation algorithm over EDF guaranteeing bounded temporal isolation {{cite:abeni1998cbs}}. |
| **CoW** | Copy-on-Write; deferring frame or block duplication until modification so snapshots, clones, and forks share immutable state safely. |
| **`DatasetLease`** | Kernel-enforced lease handle binding delegated `Elysia-ZFS` snapshots and clones to a container owner descriptor for crash-safe atomic reclamation. |
| **`dma-buf`** | Kernel buffer-sharing abstraction coordinating zero-copy peer-to-peer transfers among `io_uring`, NVMe, and GPU pipelines. |
| **`DRR_*`** | ZFS send/receive stream record types enabling incremental and raw encrypted replication. |
| **Elysia** | Multi-architecture, Linux-ABI-compatible Rust operating system targeting `x86_64`, `aarch64`, and `riscv64`. |
| **`elysia-ostd`** | Audited 3,961-line hardware-abstraction TCB wrapping DMA, MMIO, typed frames, MSR/port I/O, exception fixups, `uaccess`, and FPU/SIMD guards. |
| **ElyMalloc** | Hardened `no_std`, no-`alloc` Rust allocator inspired by mimalloc {{cite:leijen2019mimalloc}} with always-on encoded freelists, canary trailers, and `PROT_NONE` guards. |
| **Framekernel** | Kernel architecture keeping fast monolithic call paths while confining `unsafe` operations to a small audited framework crate {{cite:chen2025asterinas}}. |
| **GMET** | AMD Guest Mode Execute Trap; hardware virtualization feature enforcing execute-only / supervisor-vs-user NPT restrictions for HVCI. |
| **IOMMU** | Input-Output Memory Management Unit (e.g., AMD-Vi); enforces device-scoped DMA address translation and domain quarantine. |
| **Kani / CBMC** | Rust bounded model checker lowering MIR to CBMC SAT/SMT formulas {{cite:kroening2014cbmc}} to verify panic freedom, overflow absence, and parser bounds. |
| **Loom** | Exhaustive concurrency testing library exploring feasible atomic memory-ordering schedules on synchronization primitives. |
| **Miri / Tree Borrows** | Rust undefined-behavior interpreter enforcing Stacked Borrows {{cite:jung2020stackedborrows}} / Tree Borrows {{cite:villani2025treeborrows}} and strict provenance. |
| **ML-KEM-768** | Standardized lattice-based key-encapsulation mechanism (`FIPS 203` {{cite:nist2024fips203}}) used in hybrid post-quantum SSH key exchange. |
| **MOS / DMU** | ZFS Meta Object Set and Data Management Unit; transactional copy-on-write object layers beneath POSIX ZPL and ZVOL. |
| **`Noise_IKpsk2`** | Authenticated key-exchange handshake used by WireGuard {{cite:donenfeld2017wireguard}} providing forward secrecy, identity hiding, and optional PSK resistance. |
| **OPP** | Operating Performance Point; discrete frequency/voltage pair pinned strictly on hard-RT isolated cores. |
| **`PhiLia093`** | Standalone UEFI bootloader repository (`tyler274/PhiLia093`) performing Secure Boot, SBAT, BLS, graphical bootmenu, and TPM2 PCR-measured handoff. |
| **PKU / `XOM`** | Memory Protection Keys enabling execute-only memory (`XOM`) enforced via `WRPKRU` without altering page-table entries. |
| **Ratchet** | Machine-checked monotonic baseline (`tcb-ratchet.json`, `proof-ratchet.json`) ensuring safe-code shares and proof counts never regress. |
| **SA** | ZFS System Attribute; compact inline metadata stored inside a dnode bonus buffer, spilling oversized `xattr=sa` entries to hidden directories. |
| **SBAT** | Secure Boot Advanced Targeting; generation-based revocation metadata embedded in UEFI binaries. |
| **TCB** | Trusted Computing Base; the minimal set of audited `unsafe` crates whose soundness underpins all `#![forbid(unsafe_code)]` layers. |
| **TXG** | ZFS Transaction Group; atomic batch of copy-on-write mutations committed through a new uberblock. |
| **UKI** | Unified Kernel Image; single signed EFI binary bundling bootloader stub, kernel, initrd, and command line. |
| **Verus** | SMT-based verifier for Rust using linear ghost types {{cite:lattuada2023verus}} to prove unbounded functional invariants. |
| **`VTL0` / `VTL1`** | Virtual Trust Levels separating normal guest OS execution (`VTL0`) from an isolated security monitor domain (`VTL1`). |
| **`W^X`** | Write-XOR-Execute invariant guaranteeing memory pages are never simultaneously writable and executable. |

## Additional Terms (Parts III-V & Waves 41-45)

| Term | Definition |
| --- | --- |
| **ASI** | Address Space Isolation; restricts kernel secret pages from general speculative execution paths. |
| **CET SHSTK** | Control-flow Enforcement Technology Shadow Stack; hardware-enforced return address copy defeating ROP chains. |
| **DMA-BUF P2P** | Direct peer-to-peer DMA buffer sharing between NVMe storage and GPU memory bypassing host RAM bounce copies when ACS/IOMMU permits. |
| **ElyNix** | Clean-room pure-Rust Nix language, evaluator, derivation, NAR/NARInfo, CoW store, and CLI implementation (`crates/elynix/`). |
| **FG-KASLR / KARL** | Fine-Grained Kernel ASLR and Kernel Address Randomization by Relinking; deterministic per-generation function/section permutation implemented in `ElyLD`. |
| **GPADL** | Guest Physical Address Descriptor List; 4 KiB page-aligned Hyper-V guest memory grant validated for overflow-free bounds. |
| **IOMMU** | Input-Output Memory Management Unit enforcing device DMA isolation and quarantine. |
| **KCFI** | Kernel Control-Flow Integrity; indirect-branch type-hash check preventing type-confusion control hijacks. |
| **`leanexport` / NDJSON `3.1.0`** | Lean 4.35+ exporter emitting machine-checkable proof trees consumed by `crates/elysian-proof-referee`. |
| **Loom** | Dynamic partial-order reduction (`DPOR`) concurrency model checker for Rust `Atomic*`, lock, and ring-buffer interleavings. |
| **MGLRU** | Multi-Gen Least Recently Used page reclaim policy integrated with `zswap` cold writeback and non-swappable RT/secret opt-outs. |
| **`mseal`** | Immutable virtual memory area sealing preventing unmapping or permission weakening after initialization. |
| **NPT** | Nested Page Tables (AMD SVM two-dimensional address translation with `W^X` intersection clamping). |
| **PAC / BTI / MTE** | `aarch64` Pointer Authentication, Branch Target Identification, and Memory Tagging Extension hardware mitigations. |
| **`pinsyscalls`** | Per-site syscall-entry allowlist table preventing arbitrary gadget-initiated kernel transitions. |
| **Rand-KVA** | Randomized kernel virtual address layout reducing cross-domain kernel address predictability. |
| **RoCEv2 / UET** | RDMA over Converged Ethernet v2 and Ultra Ethernet Transport congestion/transport protocols (`DCQCN`/`ECN`). |
| **RPCSEC_GSS** | Kerberos-authenticated ONC RPC security flavor with sequence-window replay protection and constant-time MIC verification. |
| **VMBus** | Hyper-V paravirtualized lock-free single-slot-sentinel ring channel between guest and host. |

## Additional Terms (Parts III-VIII & Waves 66-79)

| Term | Definition |
| --- | --- |
| **`bcachefs`** | Modern copy-on-write Linux filesystem exercised alongside `ext4`, `xfs`, `f2fs`, and `Elysia-ZFS` under strict GPL/CDDL license isolation (`LICENSE-BOUNDARY.json`). |
| **`DAB-1213`** | Faulty and malicious hardware threat-model policy treating PCIe/USB/Thunderbolt endpoints and firmware tables as potentially hostile (bounded MMIO polling, copy-once DMA validation, half-open disjointness, IRQ rate limits, poison-page quarantine). |
| **`M23`-`M27`** | Forward-looking milestones covering hot-swap kernel/driver updates (`M23`), open FPGA/EDA tooling (`M24`), Zed Studio/MCP/hardware debugging (`M25`), IronTomb forge and `elygit` (`M26`), and Skydive/Zed/Ungate plus Audiobook Whispersync (`M27`). |
| **ML-DSA** | Standardized module-lattice digital signature algorithm (`FIPS 204` {{cite:nist2024fips204}}) used for signed `BPF_TOKEN` and firmware hint envelopes. |
| **PCC** | Proof-Carrying Code; paradigm pairing executable artifacts with independently checkable safety certificates {{cite:necula1997pcc}}. |
| **`unsafe-ratchet`** | Monotonic five-repository `unsafe` inventory (`formal/unsafe-ratchet.json`, enforced by `crates/elysian-unsafe-audit`) preventing increases in production `unsafe` blocks, lines, or missing `SAFETY:` comments. |
| **Whispersync** | Synchronized living-book narration contract enforcing strictly positive, non-overlapping segment timings paired with validated `verus://`, `kani://`, `loom://`, and `lean://` proof URIs. |
| **`xfstests`** | Standard filesystem regression test suite executed against clean-room RW XFS v5 and F2FS drivers inside isolated KVM harnesses. |
