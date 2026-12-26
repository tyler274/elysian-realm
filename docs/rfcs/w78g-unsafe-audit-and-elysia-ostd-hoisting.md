# RFC: Stack-Wide Unsafe Code Audit, Monotonic Ratchet & Phase 2 `elysia-ostd` Hoisting

- **Status:** Phase 1 Active (Read-Only Elysia Scan + Ratchet Gate); Phase 2 Planned Post-Drain
- **Tracking:** `DAB-1452` (Wave 78 Track `W78G`)
- **Tooling:** `crates/elysian-unsafe-audit` (`#![forbid(unsafe_code)]`, `MIT OR Apache-2.0`)
- **Baseline:** `formal/unsafe-ratchet.json` (`elysian-unsafe-ratchet/v1`)
- **CI Gate:** `.github/workflows/unsafe-ratchet.yml`

## 1. Executive Summary

This RFC documents the live 5-repository `unsafe` inventory measured by `elysian-unsafe-audit`
across `Elysia`, `PhiLia093`, `ElyLD`, `ElyMalloc`, and `elysian-realm`. It establishes a
monotonic fail-closed CI ratchet and defines the Phase 2 `elysia-ostd` hoisting plan for
`Elysia` (to be executed only after the active `Elysia` PR drain reaches `0` open PRs).

| Repository | Measured Commit | Crates | All-Target `forbid` | Prod LOC | Blocks | `unsafe fn` | `unsafe impl` | `unsafe trait` | `unsafe extern` | Unsafe Lines | Missing `SAFETY:` |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `Elysia` | `d6de8e44afca` | 134 | 120 | 473004 | 1201 | 166 | 125 | 2 | 21 | 11242 | 844 |
| `PhiLia093` | `4dde0e1d9488` | 17 | 13 | 37773 | 87 | 10 | 1 | 0 | 0 | 466 | 8 |
| `ElyLD` | `59c403d74b6d` | 22 | 13 | 144884 | 72 | 8 | 7 | 0 | 3 | 283 | 80 |
| `ElyMalloc` | `169b24eb9680` | 12 | 1 | 45600 | 357 | 1063 | 35 | 3 | 7 | 16676 | 1307 |
| `elysian-realm` | `f95cb7c03029` | 77 | 71 | 163993 | 496 | 155 | 4 | 0 | 3 | 4371 | 230 |

## 2. Category Breakdown

Each audited `unsafe` item may match more than one domain category (for example, an `unsafe`
MMIO helper that also performs a pointer cast).

| Repository | `inline_asm` | `mmio_register` | `dma_phys_frame` | `ffi_abi` | `raw_allocator` | `send_sync` | `ptr_slice_cast` | `other` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `Elysia` | 138 | 115 | 88 | 593 | 23 | 72 | 279 | 412 |
| `PhiLia093` | 10 | 5 | 0 | 18 | 0 | 1 | 27 | 51 |
| `ElyLD` | 0 | 0 | 0 | 42 | 7 | 6 | 18 | 22 |
| `ElyMalloc` | 15 | 16 | 0 | 581 | 513 | 12 | 258 | 454 |
| `elysian-realm` | 0 | 0 | 0 | 198 | 3 | 4 | 100 | 386 |

## 3. Per-Crate Breakdown (Crates with Production `unsafe`)

### 3.1 `Elysia` (`d6de8e44afca`, 12 of 134 crates contain `unsafe`)

| Crate | Blocks | `unsafe fn` | `unsafe impl` | `unsafe trait` | `unsafe extern` | Unsafe Lines | Missing `SAFETY:` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `usertest` | 587 | 26 | 0 | 0 | 1 | 6685 | 554 |
| `crates/kernel` | 325 | 87 | 79 | 1 | 15 | 2574 | 201 |
| `crates/core/memory` | 86 | 18 | 15 | 0 | 0 | 852 | 5 |
| `crates/zfs/elysia-zfs-simd` | 44 | 20 | 0 | 0 | 0 | 359 | 18 |
| `crates/boot/elysia-uefi` | 44 | 3 | 0 | 0 | 0 | 246 | 46 |
| `crates/core/sync` | 47 | 9 | 13 | 0 | 1 | 133 | 6 |
| `crates/core/arch` | 13 | 0 | 0 | 0 | 0 | 121 | 0 |
| `crates/core/elysia-ostd` | 20 | 2 | 4 | 0 | 1 | 86 | 1 |
| `crates/virt/elysia-riscv64-virt` | 14 | 1 | 0 | 0 | 3 | 84 | 3 |
| `crates/virt/elysia-bhyve` | 14 | 0 | 0 | 0 | 0 | 80 | 0 |
| `crates/core/elysia-core` | 7 | 0 | 13 | 1 | 0 | 21 | 10 |
| `crates/macros` | 0 | 0 | 1 | 0 | 0 | 1 | 0 |

Note: `crates/kernel`, `crates/virt/elysia-bhyve`, and `crates/virt/elysia-riscv64-virt` carry
`#![forbid(unsafe_code)]` on `src/lib.rs`, while their binary/platform targets host audited
`unsafe`. Every single filesystem, driver (outside interrupt controllers in `crates/kernel`),
networking, scheduler, and security crate in `Elysia` is already pure safe.

### 3.2 `PhiLia093` (`4dde0e1d9488`, 3 of 17 crates contain `unsafe`)

| Crate | Blocks | `unsafe fn` | `unsafe impl` | `unsafe trait` | `unsafe extern` | Unsafe Lines | Missing `SAFETY:` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `crates/eficore-abi` | 53 | 7 | 0 | 0 | 0 | 329 | 6 |
| `crates/memtest-efi` | 29 | 1 | 0 | 0 | 0 | 88 | 0 |
| `crates/test-payload` | 5 | 2 | 1 | 0 | 0 | 49 | 2 |

### 3.3 `ElyLD` (`59c403d74b6d`, 8 of 22 crates contain `unsafe`)

| Crate | Blocks | `unsafe fn` | `unsafe impl` | `unsafe trait` | `unsafe extern` | Unsafe Lines | Missing `SAFETY:` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `crates/elyld-elf` | 48 | 2 | 6 | 0 | 2 | 153 | 56 |
| `crates/libelyld` | 6 | 3 | 0 | 0 | 0 | 87 | 7 |
| `crates/elyld` | 4 | 3 | 1 | 0 | 1 | 23 | 8 |
| `crates/elyld-fs` | 5 | 0 | 0 | 0 | 0 | 11 | 4 |
| `crates/elyld-layout` | 5 | 0 | 0 | 0 | 0 | 5 | 5 |
| `crates/elyld-util` | 2 | 0 | 0 | 0 | 0 | 2 | 0 |
| `crates/elyld-args` | 1 | 0 | 0 | 0 | 0 | 1 | 0 |
| `crates/linker-diff` | 1 | 0 | 0 | 0 | 0 | 1 | 0 |

### 3.4 `ElyMalloc` (`169b24eb9680`, 9 of 12 Rust crates contain `unsafe`)

| Crate | Blocks | `unsafe fn` | `unsafe impl` | `unsafe trait` | `unsafe extern` | Unsafe Lines | Missing `SAFETY:` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `rust/crates/elymalloc-core` | 276 | 547 | 32 | 3 | 2 | 10145 | 710 |
| `rust/crates/vma-core` | 29 | 106 | 0 | 0 | 0 | 2659 | 134 |
| `rust/crates/elymalloc-c` | 4 | 330 | 3 | 0 | 4 | 2545 | 341 |
| `rust/crates/vma-c` | 0 | 76 | 0 | 0 | 0 | 678 | 76 |
| `rust/crates/elymalloc-bench` | 31 | 1 | 0 | 0 | 0 | 290 | 26 |
| `rust/crates/elymalloc-uefi-smoke` | 2 | 2 | 0 | 0 | 0 | 142 | 3 |
| `rust/crates/elymalloc-wasm-smoke` | 7 | 0 | 0 | 0 | 0 | 93 | 7 |
| `rust/crates/elymalloc-alloc-stress` | 5 | 0 | 0 | 0 | 0 | 69 | 5 |
| `rust/crates/elymalloc-harness` | 3 | 1 | 0 | 0 | 1 | 55 | 5 |

### 3.5 `elysian-realm` (`f95cb7c03029`, 3 of 77 crates contain `unsafe`)

| Crate | Blocks | `unsafe fn` | `unsafe impl` | `unsafe trait` | `unsafe extern` | Unsafe Lines | Missing `SAFETY:` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `crates/elysian-cuda-vk` | 327 | 131 | 4 | 0 | 2 | 3089 | 76 |
| `crates/elysian-vk-hw-accel/runner` | 125 | 7 | 0 | 0 | 1 | 749 | 133 |
| `crates/elysian-cuda-ml-abi` | 44 | 17 | 0 | 0 | 0 | 533 | 21 |

Note: Three existing pure-safe crates (`crates/elysian-proof-referee`,
`crates/elysian-recovery-ctl`, `nix/packages/elysian-sandbox/ftmr-trace`) carry zero production
`unsafe` items but omit crate-root `#![forbid(unsafe_code)]`; they are tracked in the baseline
and candidates for explicit `#![forbid(unsafe_code)]` promotion in follow-up maintenance.

## 4. Ranked Top Hoisting Opportunities

1. **`Elysia/usertest` (6685 lines, 587 blocks, 554 missing `SAFETY:`)**:
   Almost all sites are repetitive inline syscall wrappers. Hoisting raw `syscall!` invocations
   into one audited `usertest::sys` module eliminates >95% of `unsafe` blocks in `usertest`.
2. **`ElyLD/crates/elyld-elf` + `elyld-layout` + `elyld-fs` (169 lines, 65 missing `SAFETY:`)**:
   Centralize validated C-string/slice FFI helpers and eliminate raw integer-to-pointer
   provenance recovery in `elf_writer/symbols/table.rs` (`find_c_string`). Document the 5 layout
   resource casts and 3 `memmap2` sites.
3. **`PhiLia093/crates/eficore-abi` (329 lines, 6 missing `SAFETY:`)**:
   Extract pure-safe checked buffer/page-range/copy-span helpers (`safe_buf.rs`) shared across
   `devicetree.rs` and `media_loader.rs`, and document all remaining `unsafe` blocks/callbacks.
4. **`Elysia/crates/kernel` (2574 lines, 325 blocks, 201 missing `SAFETY:`)**:
   Consolidate hardware primitives behind `crates/core/elysia-ostd` (Section 5).
5. **`elysian-realm/crates/elysian-cuda-vk` + `runner` + `cuda-ml-abi` (4371 lines, 230 missing `SAFETY:`)**:
   Wrap Vulkan dispatch calls behind checked handle/slice adapters so FFI pointer validation
   lives in one audited boundary module per crate.
6. **`ElyMalloc/rust/crates/elymalloc-core` (10145 lines, 547 `unsafe fn`s)**:
   Expected for a hardened allocator core; focus Phase 2 on separating safe metadata/policy
   arithmetic into pure-safe submodules and driving down `missing_safety` (`710` -> `0`).

## 5. Phase 2 RFC: `Elysia` Hoisting into `crates/core/elysia-ostd`

**Constraint:** Do not start Phase 2 edits in `tyler274/Elysia` until the active PR drain reaches
`0` open PRs.

`crates/core/elysia-ostd` already provides the following audited safe-over-unsafe building
blocks (only `86` unsafe lines total, `1` missing `SAFETY:`):

- `src/dma.rs` and `src/dma_typed.rs`
- `src/extable.rs`
- `src/fpu_simd.rs`
- `src/mmio.rs`
- `src/typed_frame.rs`
- `src/typed_io.rs`
- `src/uaccess.rs`

### 5.1 Prioritized `crates/kernel/src/` Hoisting Plan

| Priority | Kernel Hotspot(s) | Current Sites (blk / fn / impl) | Target `elysia-ostd` Surface | Expected Reduction |
| --- | --- | --- | --- | --- |
| P0 | `memory/uaccess.rs`, `arch/x86_64/memory/uaccess.rs`, `arch/arm64/memory/uaccess.rs` | 20 / 2 / 12 | Consolidate behind existing `elysia-ostd::uaccess` + `extable` | Removes duplicated user-copy bounds & exception-table code |
| P1 | `arch/x86_64/typed_io.rs`, `drivers/interrupts/arm_gic_v3.rs`, `arch/x86_64/cpufreq/intel.rs` | 26 / 3 / 0 | Route through existing `elysia-ostd::mmio` and `elysia-ostd::typed_io` | Eliminates ad-hoc `read_volatile`/`write_volatile` and port I/O blocks |
| P2 | `arch/x86_64/cpu_ops.rs` | 42 / 15 / 0 | New `elysia-ostd::cpu_regs` (CR0/CR3/CR4, MSR, fence wrappers) | Isolates privileged register `asm!` with Verus/Kani preconditions |
| P3 | `arch/x86_64/percpu.rs`, `arch/x86_64/memory/tlb.rs` | 13 / 4 / 0 | New `elysia-ostd::percpu` & `tlb` typed invalidation guards | Enforces preemption/IRQ-off and GS-base invariants at type level |
| P4 | `arch/x86_64/boot/smp.rs`, `arch/x86_64/boot/mod.rs`, `arch/x86_64/exceptions/mod.rs` | 38 / 10 / 0 | Keep arch-local trampoline/IDT entry; require `// SAFETY:` on 100% | Closes remaining undocumented `unsafe` lines in kernel TCB |
| P5 | `crates/zfs/elysia-zfs-simd` | 44 / 20 / 0 | Runtime CPU-feature dispatch guard in `elysia-ostd::fpu_simd` | Ensures SIMD intrinsic entry checks target feature once |
| P6 | `crates/boot/elysia-uefi` | 44 / 3 / 0 | Shared `safe_buf` pattern from `PhiLia093/crates/eficore-abi` | Drives `missing_safety` from `46` to `0` |

### 5.2 Phase 2 Acceptance Criteria

1. Every hoisted primitive in `crates/core/elysia-ostd` must keep `0` undocumented `unsafe`
   blocks and carry Verus + Kani (`0` `kani::assume`) + Miri (where host-runnable) coverage.
2. `crates/kernel`, `crates/core/memory`, `crates/core/sync`, and `crates/core/elysia-ostd`
   must monotonically lower both `unsafe_lines` and `missing_safety` in
   `formal/unsafe-ratchet.json`.
3. `scripts/tcb-unsafe-audit.sh` in `Elysia` and `elysian-unsafe-audit check` must both pass
   with zero regressions, and strict provenance / MMIO / DMA invariants (`DAB-1213`) must remain
   preserved across all architectures (`x86_64`, `aarch64`, `riscv64`).

## 6. Ratchet Enforcement

`elysian-unsafe-audit check` fails closed on:

1. Any crate marked `require_forbid = true` dropping `#![forbid(unsafe_code)]` on `src/lib.rs`
   or `src/main.rs`, or introducing any production `unsafe` item.
2. Any crate or repository total exceeding its recorded baseline for `unsafe_blocks`,
   `unsafe_fns`, `unsafe_impls`, `unsafe_traits`, `unsafe_externs`, `unsafe_lines`, or
   `missing_safety`.
3. Any newly introduced crate not listed in `formal/unsafe-ratchet.json` unless every target
   root carries `#![forbid(unsafe_code)]` and contains zero production `unsafe` items.

Updates to `formal/unsafe-ratchet.json` may only tighten ceilings downward unless an RFC
amendment explicitly justifies a new audited TCB boundary.
