# Chapter 1. Introduction & Architecture Overview

> **Status:** `[Shipped]` (architecture overview and eight-part map).

Welcome to *The Design and Implementation of the Elysian Realm Operating System - As I've Written* by Tyler Port.

**Elysia** (part of **ElyOS**, the **Elysian-Realm Operating System** stack;
see [`docs/MIRRORS.md`](../../MIRRORS.md) for canonical GitHub hosting and
multi-forge mirrors) is a multi-architecture, memory-safe operating system stack
targeting `x86_64`, `aarch64`, and `riscv64` with Linux ABI compatibility,
end-to-end verified storage, sovereign networking, and hard real-time
isolation. The book follows the proven subsystem-by-subsystem progression of
classic BSD operating-system texts {{cite:mckusick2014freebsd}}, moving from
boot and memory through processes, scheduling, storage, networking, and
security, while applying Rust ownership semantics, capability-based isolation,
and machine-checked verification to every layer.

This chapter introduces the goals that govern the entire stack, maps out its
architectural layers, outlines the nomenclature shared across the codebase, and
explains how quantitative claims in subsequent chapters are kept truthful.

## 1.1. Design Goals

Five engineering commitments shape every crate boundary and policy decision in
Elysia:

1. **Minimal Unsafe Trusted Computing Base (TCB):** Device drivers,
   filesystems, networking protocols, security policies, syscall validators,
   and scheduling state machines live inside `#![forbid(unsafe_code)]` crates.
   Hardware register access, page-table updates, DMA descriptors, and
   exception-table fixups are confined to a compact, audited framework layer
   following the framekernel model {{cite:chen2025asterinas}}.
2. **Continuous Formal Assurance:** Correctness claims are enforced by
   monotonic ratchets rather than point-in-time audits. Verus linear-ghost-type
   proofs {{cite:lattuada2023verus}}, Kani bounded model checks backed by CBMC
   {{cite:kroening2014cbmc}}, Loom concurrency schedules, and strict-provenance
   Miri Tree Borrows execution {{cite:villani2025treeborrows}} are tracked in
   machine-checked baseline files whose counts may only rise and whose escape
   hatches require explicit justification.
3. **End-to-End Integrity:** Persistent data and metadata are protected against
   silent corruption through pooled copy-on-write storage, transactional object
   groups, and end-to-end block checksums {{cite:bonwick2003zfs}}
   {{cite:zhang2010zfs}}.
4. **Defense in Depth with Linux ABI Compatibility:** Applications compiled
   for Linux run without source modification while operating beneath modern
   hardening primitives: Address Space Isolation (ASI), `memfd_secret(2)`,
   `mseal(2)`, Capsicum descriptor capabilities {{cite:watson2010capsicum}},
   Landlock, `seccomp`, and execute-only memory (`XOM`) where hardware supports
   it.
5. **Sovereign Deployment & Reproducibility:** Five standalone repositories
   (`tyler274/elysian-realm`, `tyler274/PhiLia093`, `tyler274/Elysia`,
   `tyler274/ElyLD`, and `tyler274/ElyMalloc`) plus a slim downstream
   `tyler274/nixos` host repo enforce PR-only default branches, automated
   upstream syncs, Release-tied SemVer 2.0.0 `crates.io` publishing, and
   Nix-reproducible `elysian-*` assurance oracles.

## 1.2. System Architecture Overview

Rather than treating the kernel as a single monolithic compilation unit, Elysia
composes roughly a hundred focused crates beneath a thin architectural facade.
Pure-safe crates encode Linux ABI parsing, flag validation, state machines, and
data structures as `#![no_std]` Rust modules that compile and run directly on
a developer host under Miri, Loom, and Kani without booting a virtual machine.

```text
+-----------------------------------------------------------------------+
| Userspace & Declarative Control Plane                                 |
|   elysian-realm   elysian-sshd   rootless OCI   CLI / MCP tooling     |
+-----------------------------------------------------------------------+
                                   |
                         Linux ABI / ioctl / Netlink
                                   v
+-----------------------------------------------------------------------+
| Kernel Facade (src/)                                                  |
|   arch  bpf  clock  console  drivers  fs  interrupts  kernel          |
|   memory  net  process  sched  sync  testing                          |
+-----------------------------------------------------------------------+
         |                                                |
         v                                                v
+--------------------------------------+  +-----------------------------+
| Pure-Safe Subsystem Crates           |  | Audited Hardware TCB        |
| #![forbid(unsafe_code)]              |  | #![deny(undocumented_...)]  |
|                                      |  |                             |
|  elysia, clone, exit-state, fd-table |  |  elysia-ostd (3,961 LOC)    |
|  futex, wait, proc, vfs, fs-*,       |  |  arch, memory, sync,        |
|  elysia-zfs, zswap, userfaultfd,     |  |  elysia-core,               |
|  net-*, caps, rt, asym-sched, ...    |  |  uefi-stub                  |
+--------------------------------------+  +-----------------------------+
                                   |
                                   v
+-----------------------------------------------------------------------+
| Boot & Hardware Root of Trust                                         |
|   PhiLia093 UEFI  ->  Secure Boot / SBAT / TPM2 PCRs                  |
|   Cyrene (Zen 5 + RTX 5090) | ThinkPad P16 Gen 2 | Surface Pro 11     |
+-----------------------------------------------------------------------+
```

Two properties make this layering unusually amenable to verification:

- **Host-side execution:** Because a subsystem crate such as `fd-table` or
  `exit-state` carries zero raw pointers and zero inline assembly, its exact
  production state machine runs inside host `cargo test`, Miri, Loom, and Kani
  unchanged.
- **Explicit hardware seams:** Whenever safe code must read an MSR, map a DMA
  buffer, copy bytes across the user/kernel boundary, or enter an FPU/SIMD
  section, it crosses a typed interface provided by `elysia-ostd` (described in
  [Chapter 2](ch02-kernel-organization.md)).

## 1.3. Subsystem Map

| Layer | Representative Subsystems & Crates | Primary Assurance Mechanism |
| --- | --- | --- |
| Boot & Root of Trust | `PhiLia093` UEFI (`boot`, `bls`, `config`, `eficore`, `parsing`, `menu-core`), `elysia` boot contract, TPM2 PCR measurement | OVMF + `swtpm` smoke harness, SBAT checks |
| Core Framework (TCB) | `elysia-ostd`, `arch`, `memory`, `sync`, `elysia-core` | Documented `SAFETY:` invariants, Verus, Miri |
| Memory & Allocators | `memory`, `zswap`, `userfaultfd`, `ElyMalloc` (`elymalloc-core`, `elymalloc-c`, `vma-core`) | Tree Borrows, strict provenance, Kani |
| Processes & Execution | `proc`, `clone`, `exit-state`, `fd-table`, `wait`, `futex`, `ptrace`, `prctl`, `epoll` | Verus transition proofs, Loom, Kani |
| Scheduling & Real-Time | `asym-sched`, `sched-policy`, `sched-state`, `rt`, `cpufreq`, `ftmr` | Deterministic lock checks, CBS/EDF bounds |
| Storage & VFS | `vfs`, `mount`, `fs-ext4`, `fs-fat32`, `fs-overlay`, `fs-squashfs`, `fs-tmpfs`, `elysia-zfs` | CoW checksums, Kani format decoders |
| Devices & Virtualization | `nvme`, `pci`, `iommu`, `usb`, `input`, `tty`, `vmm`, `nested-svm`, `elysia-bhyve`, `vbs` | Typed DMA/MMIO wrappers, QEMU oracles |
| Networking & Security | `net-fw`, `net-msg`, `net-sockopt`, `net-unix`, `net-wg`, `caps`, `landlock`, `seccomp`, `capsicum` | Differential oracles, PQ SSH (`FIPS 203`) |
| Userspace & Containers | `elysian-realm`, `elysian-sshd`, rootless OCI sandboxes, `ttd` time-travel replay | End-to-end Firecracker/QEMU oracles |

## 1.4. Recorded Baseline Metrics

Quantitative figures across this book are synchronized directly from the
kernel's monotonic ratchet manifests rather than hand-edited. At the recorded
baseline, Elysia enforces:

- <!-- METRIC:forbid_crate_count -->110<!-- /METRIC:forbid_crate_count -->
  crates compiled with `#![forbid(unsafe_code)]`
  (<!-- METRIC:forbid_crate_pct -->94.0%<!-- /METRIC:forbid_crate_pct --> crate
  share) and <!-- METRIC:forbid_loc_pct -->72.1%<!-- /METRIC:forbid_loc_pct -->
  line share, progressing toward the
  <!-- METRIC:tcb_target_pct -->88%<!-- /METRIC:tcb_target_pct --> LOC target.
- <!-- METRIC:verus_proof_fns -->417<!-- /METRIC:verus_proof_fns --> Verus proof
  functions, <!-- METRIC:kani_harnesses -->726<!-- /METRIC:kani_harnesses -->
  Kani bounded model-checking harnesses,
  <!-- METRIC:loom_tests -->57<!-- /METRIC:loom_tests --> Loom concurrency
  tests, <!-- METRIC:miri_tests -->1513<!-- /METRIC:miri_tests --> Miri Tree
  Borrows tests, and
  <!-- METRIC:miri_doctests -->24<!-- /METRIC:miri_doctests --> Miri doctests.

See [Verification Metrics Snapshot](metrics-snapshot.md) for the exact source
commit and complete table.

## 1.5. How This Book Is Organized

The remaining chapters are divided into eight parts:

- **Part I - Foundations & Architecture (Chapters 1-3):** Overall system goals,
  intra-kernel TCB separation and the vertical syscall slice, and the measured
  UEFI boot chain into kernel main.
- **Part II - Memory, Processes & Scheduling (Chapters 4-7):** Virtual and
  physical memory, `ElyMalloc`, process/thread lifecycle, asymmetric scheduling,
  and hard real-time partitions.
- **Part III - IPC, Storage & Filesystems (Chapters 8-11, 33-35):**
  Inter-process communication, `io_uring`, VFS and ACL semantics, `elysia-zfs`,
  DMA-safe device stacks, clean-room RW XFS v5 and F2FS, `xfstests`, and Zen 5
  comparative filesystem benchmarks.
- **Part IV - Networking, Security & Virtualization (Chapters 12-14, 14b):**
  Packet filtering, WireGuard, post-quantum SSH, capability confinement, nested
  virtualization, and the workstation hardware matrix.
- **Part V - Graphics, Gaming & AI Runtime (Chapters 15, 21, 22, 24, 27):**
  Display and open GPU drivers, hardened gaming (`elysian.gaming.vodka`),
  Vulkan tensor/RT cores, swap-on-ZFS with P2P DMA and HDCP, and
  CUDA-over-Vulkan.
- **Part VI - Containers, Toolchain & Self-Hosted Ecosystem (Chapters 16, 18-20, 25, 26, 32):**
  Rootless containers, offline AI co-pilot, `ElyNix`, ZFS CoW Cargo CAS and MCP,
  self-hosting toolchain, IronTomb/`elygit` forge schema, and zero-touch
  redeploy.
- **Part VII - Formal Verification, Assurance & Purple Team (Chapters 17, 23, 28-31, Benchmarks):**
  Four-tool formal verification, independent proof refereeing, ZFS agent
  sandboxes, faulty/malicious hardware safeguards (`DAB-1213`), proof narration,
  formal telemetry, and verified Zen 5 benchmarks.
- **Part VIII - Future Horizons (`M23`-`M27`):** Hot-swap updates, open
  FPGA/EDA, Zed Studio/MCP/hardware debugging, IronTomb/`elygit`,
  Skydive/Zed/Ungate, and Audiobook Whispersync.

Each chapter carries a concise status banner distinguishing `[Shipped]`
codebase surfaces, `[In Progress]` active integrations, `[Planned]` roadmap
items, and `[hardware-blocked: DAB-638]` bare-metal gates.

Eight companion arXiv-ready research papers (**P1–P8**) live alongside the book
under `docs/papers/`. In particular, **P1** expands on the framekernel TCB
separation and monotonic ratchet methodology introduced in
[Chapter 2](ch02-kernel-organization.md).

## 1.6. Conventions & Evidence Discipline

Throughout this book, three disciplines apply:

1. **Original engineering prose:** Structural organization follows classic
   operating-system pedagogy {{cite:mckusick2014freebsd}}, with zero copied
   textbook passages. Every citation resolves to an offline popover carrying
   authorship, license metadata, and either a verified DOI or an explicit
   pre-DOI waiver.
2. **Honest verification boundaries:** Where a property has been verified only
   under simulation (such as OVMF + `swtpm`, QEMU, or Firecracker) rather than
   bare-metal Zen 5 hardware, the text states that boundary plainly.
3. **Clean Elysia naming:** Following the M10 naming plan, crate references use
   clean prefix-free Elysia names (`elysia-core`, `elysia-ostd`, `elysia-zfs`,
   `memory`, `proc`, `clone`, `exit-state`, `fd-table`, `futex`, `wait`). The
   [Foreword](foreword.md) explains the narrative origin of `Elysia`, `Cyrene`,
   `PhiLia093`, `ElyMalloc`, and `ElyLD`.
