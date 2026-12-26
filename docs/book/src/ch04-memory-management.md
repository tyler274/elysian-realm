# Chapter 4. Memory Management & ElyMalloc

> **Status:** `[Shipped]` (`ElyMalloc`, `vma-core`, and MGLRU/`zswap` models).

Memory safety inside an operating system requires more than safe syntax: it
demands disciplined physical frame ownership, strict virtual-memory boundaries,
provenance-clean aliasing, hardened allocators, and cryptographic isolation of
secret-bearing pages. Elysia divides memory management across a low-level
`memory` crate, pure-safe companion crates (`zswap`, `userfaultfd`), a thin
kernel facade (`src/memory/`), and **ElyMalloc** for hardened `no_std` and
userspace allocation.

## 4.1. Physical & Virtual Memory Architecture

The kernel `memory` crate isolates address arithmetic, page-table construction,
and physical frame allocation from syscall glue:

- **`address.rs`, `page.rs`, `region.rs`, `claimed_page.rs`:** Strongly typed
  physical and virtual address wrappers, page descriptors, contiguous region
  bounds, and RAII claimed-page ownership so frames return cleanly on error
  paths.
- **`allocators/` (`frame.rs`, `phys.rs`, `slab/`, `smalloc.rs`):** Physical
  buddy frame allocation, slab caches, and kernel small-object allocation.
- **`paging/` (`permissions.rs`, `smalloc_page_allocator.rs`, `tear_down.rs`,
  `walk.rs`):** Architecture-independent page-table walks, explicit permission
  encoding (`W^X` invariants checked at descriptor construction), and leak-free
  teardown of nested tables.
- **`address_space.rs`, `kva_arena.rs`, `kbuf.rs`:** Per-process address-space
  containers, kernel virtual-address arenas, and typed kernel buffers.

Above this layer, `src/memory/` implements the Linux virtual-memory syscall
surface: `brk`, `mmap`, `mincore`, `fault`, `shared_anon`, `shared_file`,
`process_vm`, `heap`, `kva`, `memfd_secret`, `uaccess`, and `userfaultfd`.

## 4.2. Provenance & Aliasing Discipline

Because page tables, slab freelists, and DMA buffers inevitably touch raw
addresses inside the TCB, Elysia enforces modern Rust operational aliasing
semantics continuously:

- **Stacked Borrows & Tree Borrows:** Pure-safe and mockable memory structures
  are exercised under Miri using Tree Borrows {{cite:villani2025treeborrows}},
  building on the foundational Stacked Borrows aliasing model
  {{cite:jung2020stackedborrows}}.
- **Strict Provenance:** Pointer-to-integer casts and re-materializations are
  kept explicit and tested under `-Zmiri-strict-provenance` wherever host
  execution applies, preventing accidental provenance loss during allocator or
  range-table manipulation.
- **Scale:** At the recorded baseline,
  <!-- METRIC:miri_tests -->1513<!-- /METRIC:miri_tests --> Miri unit tests and
  <!-- METRIC:miri_doctests -->24<!-- /METRIC:miri_doctests --> Miri doctests
  execute across the workspace.

## 4.3. ElyMalloc: Always-On Hardened Allocation

**ElyMalloc** (`elymalloc-core`, `elymalloc-c`, `vma-core`) is a `no_std`,
no-`alloc` Rust allocator modeled on the per-page sharded free-list design of
mimalloc {{cite:leijen2019mimalloc}}. Rather than gating exploit mitigations
behind an opt-in build flag, ElyMalloc keeps core hardening **enabled by
default**:

| Hardening Mechanism | Defense Provided |
| --- | --- |
| Encoded free-list `next` pointers | Defeats predictable freelist-pointer corruption and arbitrary-write chains |
| 8-byte `{canary, delta}` trailer (lowest canary byte cleared) | Catches heap buffer overflows and C-string overrun attacks |
| Slack-space fill (`0xDE`) | Exposes uninitialized reads and padding overwrites deterministically |
| `PROT_NONE` metadata and end-of-page guards | Traps linear overflows and adjacent metadata tampering at hardware fault time |
| Randomized local freelists & ASLR-style `mmap` gaps | Raises exploitation cost against heap-feng-shui layout spraying |
| Double-free & overflow checks | Fails closed on corrupted free transitions |

Two heavier defenses remain configurable via allocator options so workloads
can trade throughput for maximum containment: **delayed-free quarantine**
(holding freed slots temporarily to catch use-after-free accesses) and
**zero-on-free** (scrubbing recycled object payloads before reuse). Remote
cross-thread frees enqueue cleanly into a sharded `thread_free` list,
preserving cache locality without global allocator lock contention.

## 4.4. Address Space Isolation & `memfd_secret(2)`

Cryptographic keys, tenant memory, and user secrets demand stronger guarantees
than ordinary heap hardening. Elysia models Kernel Address Space Isolation (ASI)
and secret memory inside a dedicated `#![forbid(unsafe_code)]` module
(`memory::asi_secret`):

- **Dual Kernel Views (`AsiAddressSpaceModel`):** Separates
  `KernelView::FullKernel` from `KernelView::ReducedUntrusted` across explicitly
  classified frames (`FrameClass::ZfsKey`, `FrameClass::MemfdSecret`, and
  `FrameClass::TenantRam`).
- **Strict Unmapping Invariants:** `ZfsKey`, `MemfdSecret`, and sibling
  `TenantRam` frames are strictly unmapped inside `ReducedUntrusted`. Crucially,
  `MemfdSecret` frames (backing Linux syscall `447`) are **never mapped in
  `FullKernel` either**, isolating secrets from speculative kernel reads via
  direct-map teardown.
- **Zeroization on Release (`ZeroizeGuard`):** Secret backing frames are scrubbed
  deterministically before returning to the frame allocator.
- **Fail-Closed Policy Overrides:** Boot configuration (`SecurityBootConfig`)
  supports `AsiMode::{Strict, VmmOnly, Off}` and `SpecMitigationMode`, parsing
  options strictly and refusing any attempt by an untrusted partition to opt out
  of isolation even if override flags are set directly.

## 4.5. Compressed Swap (`zswap`) & `userfaultfd(2)`

Two pure-safe `#![no_std]` `#![forbid(unsafe_code)]` crates keep pressure
handling and userspace fault delivery verifiable outside the core TCB:

- **`zswap`:**
  - `zsmalloc`: size-class slab allocator issuing generation-tagged handles
    under strict page and byte quotas, eliminating dangling-slot confusion.
  - `swap_slot`: virtual swap slot table decoupling logical offsets from
    physical backing slots, with inline `same_filled` deduplication (avoiding
    storing redundant zero or constant pages) and large anonymous folio
    tracking.
  - `pool`, `codecs`, `mglru`, `shrinker`, `cgroup`: split load/store pool with
    pluggable compression and a built-in RLE fallback codec, batched freeing,
    multi-generational LRU eviction, and writeback BIO coalescing.
- **`userfaultfd`:** Implements Linux `userfaultfd(2)` ABI flags
  (`O_NONBLOCK`, `O_CLOEXEC`, user-mode-only filtering), range validation,
  interval splitting and unregistration, and bounded fault-message queue state
  with zero dependencies on `ProcVM`, page allocators, or raw `uaccess`.

## 4.6. Hardware Memory Enforcement

Where underlying silicon provides architectural support, Elysia layers hardware
controls directly atop its software invariants:

- **Strict `W^X` and `mseal(2)`:** Executable pages are never simultaneously
  writable, and sealed mappings become immutable against unmapping or
  permission relaxation.
- **Copy-on-Write & Guard Pages:** Private mappings share read-only backing
  frames until fault-time split, bounded by unmapped guard pages around stacks
  and critical arenas.
- **Control-Flow & Execute-Only Hardening:** Memory Protection Keys (`PKU`)
  enable execute-only memory (`XOM`), `x86_64` shadow stacks (`SHSTK`) protect
  return addresses, and `aarch64` pointer authentication (`PAC`) and branch
  target identification (`BTI`) harden indirect control transfers.

Per-page permission encoding invariants in `arch` and `memory` remain checked
by Kani harnesses (explicitly recording architectural preconditions such as
mutually exclusive `write` and `cow` flags inside `formal/proof-ratchet.json`).

At the allocator and toolchain boundary (Wave 32):

- **`ElyMalloc#7` (`5c2f8df2`, `DAB-672`):** Added live `elymalloc-core`
  integration (`elymalloc-core-integration/v1`, `all_ok: true`, `realloc_ok: true`,
  `calloc_zero_ok: true`) and a committed differential baseline gate
  (`frag_bps: 1427/0/0`, `ccd_cut_rank: 2`) backed by `elymalloc-atg-bounds`
  Kani `5/5` and Miri `10/10` (`5/5` `elymalloc-atg-bounds` + `5/5`
  `elymalloc-bench`).
- **`ElyLD#8` (`d2460faa`, `DAB-673`):** Verified `N=3` byte-for-byte
  reproducible linking for a 3-crate `x86_64-unknown-linux-gnu` binary
  (`413.48ms` median, `3/3` `elyld` invocations) and 2-crate `#![no_std]` UEFI
  PE32+ images for both `x86_64-unknown-uefi` (`176.4ms`, `8,704` B) and
  `aarch64-unknown-uefi` (`186.92ms`, `9,728` B).
