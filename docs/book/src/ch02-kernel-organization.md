# Chapter 2. Kernel Organization & TCB Minimization

Elysia separates kernel code into two strictly bounded tiers: a compact
**audited Trusted Computing Base (TCB)** that encapsulates hardware registers,
page-table updates, interrupt frames, DMA descriptors, and exception-table
fixups, and a large **pure-safe layer** compiled with
`#![forbid(unsafe_code)]` {{cite:levy2017tock}} {{cite:chen2025asterinas}}.

This chapter serves as the book's **design overview vertical slice**. It
explains the intra-kernel privilege boundary, examines every module of the
`elysia-ostd` hardware framework, traces a single system call end to end across
safe and unsafe boundaries, and details the automated ratchets that keep the TCB
from expanding.

## 2.1. Intra-Kernel Privilege Separation

Classical formal verification demonstrated that a small C microkernel can be
proved functionally correct and secure in Isabelle/HOL {{cite:klein2009sel4}}
{{cite:klein2014sel4tocs}}, while Rust embedded kernels proved that type
safety can isolate untrusted capsules without hardware MMUs
{{cite:levy2017tock}} {{cite:levy2025tock}}. Framekernels combine those ideas
for Linux-ABI-compatible systems {{cite:chen2025asterinas}}: instead of
relying on IPC between separate user-space servers for every filesystem or
driver call, the kernel keeps fast monolithic call paths while partitioning
authority at the Rust **crate boundary**.

Three rules enforce that boundary:

1. **Pure-safe control planes:** Every parser, validator, permission check,
   arithmetic calculation, and state transition runs on typed Rust values inside
   a `#![forbid(unsafe_code)]` crate with zero raw pointers.
2. **Narrow unsafe adapters:** Low-level hardware crates translate validated
   plans into MMIO accesses, MSR writes, port I/O, or page-table modifications.
   Each crate enables `#![deny(unsafe_op_in_unsafe_fn)]` and
   `#![deny(clippy::undocumented_unsafe_blocks)]`, requiring an explicit
   `// SAFETY:` justification at every unsafe operation.
3. **Compile-time and CI gates:** Automated scripts reject any crate removed
   from the `forbid_crates` manifest, any undocumented `unsafe` block, and any
   regression in recorded safe-code shares or proof counts.

## 2.2. Anatomy of `elysia-ostd`

The centerpiece of Elysia's hardware TCB is `elysia-ostd`, which implements the
small set of typed primitives through which safe drivers and subsystems interact
with hardware. At the inspected kernel snapshot, `elysia-ostd` spans **3,961
lines** across nine source files:

| Module | Lines | Responsibility |
| --- | ---: | --- |
| `lib.rs` | 48 | Crate-level `#![no_std]`, lint gates, and re-exports |
| `extable.rs` | 138 | `x86_64` Ring-0 fault-tolerant loads returning `Option` via the exception-fixup table |
| `mmio.rs` | 217 | Bounds- and alignment-checked memory-mapped device register windows |
| `typed_frame.rs` | 252 | Page-aligned, zeroed single physical frames typed as plain-old-data (`Pod`) |
| `dma.rs` | 316 | Physically contiguous, zeroed DMA buffers backed by the buddy frame allocator |
| `dma_typed.rs` | 507 | Typestate DMA ownership wrappers and descriptor-ring index tracking |
| `uaccess.rs` | 803 | Pure-safe user-range validation and trait-based copy backends |
| `typed_io.rs` | 823 | Compile-time permission- and bounds-checked register, MSR, port I/O, and counter wrappers |
| `fpu_simd.rs` | 857 | Non-`Send`/`!Sync` RAII kernel FPU/SIMD guard and `simd_dispatch!` macro |
| **Total** | **3,961** | **Audited hardware-abstraction TCB** |

Notice that `fpu_simd.rs` requires every SIMD fast path declared with
`simd_dispatch!` to supply a scalar reference twin, allowing differential tests
and host-side Miri runs to compare SIMD and scalar semantics directly.
Similarly, `uaccess.rs` factors range validation and sequential slice parsing
behind a mockable trait so malformed user pointers can be exercised in pure-safe
unit tests and Kani harnesses without Ring-0 hardware.

## 2.3. Vertical Slice: Anatomy of a System Call

To see how both tiers cooperate at runtime, trace a descriptor-based syscall
such as `wait4(2)` or `futex(2)` from userspace entry to return:

```text
User task executes syscall instruction
  |
  v
[1. TCB: arch trap entry]
  Saves architectural register frame, switches to kernel stack,
  dispatches syscall number + raw register arguments.
  |
  v
[2. TCB: elysia-ostd::uaccess]
  Validates user address range is canonical and below user/kernel split;
  copies fixed-size struct bytes using extable-guarded loads (returns
  EFAULT instead of panicking on #PF / #GP).
  |
  v
[3. Pure-safe: subsystem validator crate (e.g., wait / futex / clone)]
  #![forbid(unsafe_code)] — decodes bitflags, rejects unknown bits,
  checks alignment/deadline overflow, enforces Linux errno ordering.
  Returns a typed plan enum or Err(Errno).
  |
  v
[4. Pure-safe: policy & resource crates (fd-table, capsicum, exit-state)]
  Verifies descriptor reservation token and Capsicum FdRights; computes
  next state-machine transition (proved acyclic/single-shot via Verus/Kani).
  |
  v
[5. Facade + TCB: src/ + sync/ + memory/]
  Applies committed transition under interrupt-safe lock; wakes waiters;
  copies validated result back via elysia-ostd::uaccess.
  |
  v
[6. TCB: arch return path]
  Checks pending signals/resched flag; restores user frame (ret/sysret/eret).
```

This vertical slice explains why Elysia keeps both safety and velocity:

- Every **bug-prone corner case**—integer overflow in timeouts, invalid flag
  combinations, double-free of descriptor slots, stale wait status—lives in
  steps 3 and 4, completely outside `unsafe`.
- Hardware-facing steps 1, 2, 5, and 6 stay small, auditable, and generic over
  traits (`CpuOps`, mockable copy backends) so even concurrency ordering inside
  `sync` is model-checked under Loom.

## 2.4. Domain-Grouped Workspace Layout & TCB Inventory

The **Elysia** kernel repository (`tyler274/Elysia`) organizes its multi-crate
workspace as a **virtual root `Cargo.toml`** grouped cleanly by domain:

```text
tyler274/Elysia/
  Cargo.toml              # virtual workspace root
  kernel/                 # thin architectural facade (trap, syscall, wiring)
  crates/
    core/                 # elysia, elysia-core, elysia-ostd, elysia-macros, memory, sync, arch
    sched/                # asym-sched, sched-policy, sched-state, cpufreq*, rt, ftmr, atg-sched
    fs/                   # vfs, mount, open-flags, seek, stat*, xattr, copy-range, fs-*
    zfs/                  # elysia-zfs, elysia-zfs-cli, elysia-zfs-ioctl
    net/                  # net-fw, net-msg, net-sockopt, net-unix, net-wg, socket-desc, iov
    drivers/              # nvme*, pci, iommu, usb, input, tty, dm-crypt, drm*, rdma, media
    security/             # security, caps, macho, recover, proc, clone, exit-state, fd-table, wait, futex
    virt/                 # vmm, nested-svm, vbs, elysia-bhyve
  tools/                  # host utilities and replay tooling
  formal/                 # proof-ratchet.json, tcb-ratchet.json, Verus & Lean specs
  scripts/                # TCB audit, ratchet, and strict naming gates
```

Across this layout:

- **Core identity & framework:** `elysia` (zero-dependency `#![forbid(unsafe_code)]`
  boot contract), `elysia-core`, `elysia-lib`, `elysia-macros`, `elysia-ostd`.
- **Non-`forbid` (TCB) workspace crates (11 crates):** `arch`, `asym-sched`,
  `core` (`elysia-core`), `cpufreq`, `cpufreq-arm`, `memory`, `sync`,
  `elysia-ostd`, `elysia-macros`, `uefi-stub`, and `usertest`. Note that
  `asym-sched`, `cpufreq`, and `cpufreq-arm` appear in the audit script's
  safe-transition pipeline while still being tracked explicitly in the ratchet
  delta against `forbid_crates`.
- **Pure-safe `#![forbid(unsafe_code)]` crates:**
  <!-- METRIC:forbid_crate_count -->90<!-- /METRIC:forbid_crate_count -->
  crates in total (87 workspace members plus 3 standalone `elysia-zfs*` crates:
  `elysia-zfs`, `elysia-zfs-cli`, and `elysia-zfs-ioctl`).

> **Why crate share exceeds LOC share:** Small, focused ABI and policy crates
> (such as `open-flags`, `seek`, `stat`, `uts`, `clone`, and `exit-state`)
> rapidly lift the crate count, whereas large hardware facades (`arch`,
> `memory`, and `src/`) still hold substantial safe code that cannot carry a
> crate-level `#![forbid(unsafe_code)]` attribute until further decomposed.

## 2.5. Automated TCB & Proof-Hygiene Enforcement

Three repository scripts turn architecture rules into hard CI gates:

1. **`tcb-unsafe-audit.sh`:** Verifies every crate in `PURE_SAFE_CRATES`
   retains `#![forbid(unsafe_code)]` and contains zero `unsafe` escapes, and
   checks that audited TCB crates uphold `SAFETY:` documentation invariants.
2. **`tcb-coverage-report.sh`:** Computes two complementary metrics across
   production sources (excluding `fuzz/`, `tests/`, `benches/`, `target/`, and
   `#[cfg(test)]` modules): `crate_forbid_pct` (LOC inside
   `#![forbid(unsafe_code)]` crates) and `file_safe_pct` (LOC in files with zero
   `unsafe` tokens, capturing safe modules sharing a crate with the TCB).
3. **`proof-ratchet.sh`:** Enforces monotonic growth over both the TCB ratchet
   (`formal/tcb-ratchet.json`) and the proof-hygiene ratchet
   (`formal/proof-ratchet.json`), requiring a written justification for every
   proof escape such as `kani::assume`.

| Metric | Recorded Baseline | Notes |
| --- | ---: | --- |
| `#![forbid(unsafe_code)]` crates | <!-- METRIC:forbid_crate_count -->90<!-- /METRIC:forbid_crate_count --> | 87 workspace + 3 standalone `elysia-zfs*` |
| Crate share | <!-- METRIC:forbid_crate_pct -->92.7%<!-- /METRIC:forbid_crate_pct --> | Monotonic; no crate may leave `forbid_crates` |
| LOC share | <!-- METRIC:forbid_loc_pct -->70.2%<!-- /METRIC:forbid_loc_pct --> | Target: <!-- METRIC:tcb_target_pct -->88%<!-- /METRIC:tcb_target_pct --> |
| Verus proof functions | <!-- METRIC:verus_proof_fns -->382<!-- /METRIC:verus_proof_fns --> | Linear ghost types {{cite:lattuada2023verus}} |
| Kani harnesses | <!-- METRIC:kani_harnesses -->596<!-- /METRIC:kani_harnesses --> | CBMC backend {{cite:kroening2014cbmc}} |
| Loom concurrency tests | <!-- METRIC:loom_tests -->45<!-- /METRIC:loom_tests --> | Exhaustive interleaving checks |
| Miri Tree Borrows tests | <!-- METRIC:miri_tests -->1381<!-- /METRIC:miri_tests --> | Plus <!-- METRIC:miri_doctests -->24<!-- /METRIC:miri_doctests --> doctests {{cite:villani2025treeborrows}} |

At the same recorded baseline, `formal/proof-ratchet.json` tracks **143
approved `kani::assume` entries** (156 total sites), each annotated with its
precondition, hardware invariant, input-domain restriction, or tractability
bound. No unapproved assumption may enter the proof suite silently.

The formal justification and evaluation roadmap for this ratchet methodology
are developed further in companion paper **P1**
(`docs/papers/p1-tcb-minimization/main.tex`).
