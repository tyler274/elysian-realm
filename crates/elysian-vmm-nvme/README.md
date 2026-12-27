# elysian-vmm-nvme

Clean-room, pure-safe `#![no_std]` (with `alloc`) virtual NVMe 2.0 PCIe
controller model for the Elysian Realm virtualization stack
(`MIT OR Apache-2.0`, zero external runtime dependencies,
`#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`).

## Scope

- **BAR0 register & doorbell model (`regs`, `controller`)**: `CAP`, `VS`
  (`2.0`), `INTMS`, `INTMC`, `CC`, `CSTS`, `NSSR`, `AQA`, `ASQ`, `ACQ`, and
  submission/completion doorbells (`SQyTDBL` / `CQyHDBL`), implementing the
  `CC.EN <-> CSTS.RDY` lifecycle, orderly `CC.SHN` shutdown, and `NSSR`
  subsystem reset.
- **Admin & I/O queue processing (`cmd`, `controller`)**: decodes 64-byte SQEs
  and encodes 16-byte CQEs with toggling phase bit (`P`), handling Admin
  (`Identify`, `Create/Delete I/O CQ/SQ`, `Get/Set Features` Number of Queues)
  and I/O (`Read`, `Write`, `Flush`, `DSM` deallocate) commands with bounded
  per-call queue draining.
- **Strict PRP & SGL DMA validation (`dma`)**: overflow-checked `PRP1`, `PRP2`,
  chained PRP-list (`MAX_PRPS_PER_CMD`, `MAX_PRP_LIST_HOPS`), and SGL
  (`Data Block`, `Bit Bucket`, `Segment`, `Last Segment`) parsers validating
  alignment, descriptor count, exact byte totals, and guest-memory bounds.
- **Pluggable block backend (`block`)**: `BlockBackend` trait compatible with
  `elysian-vmm-faultblk`, plus `MemBlockBackend` for deterministic tests.
- **Fault injection & atomic surprise-pull abort (`lifecycle`)**: single-word
  `core`/`loom` atomic state word supporting programmable `0xFFFF_FFFF` /
  `0xFFFF_FFFF_FFFF_FFFF` MMIO poison reads and an absorbing `DETACHED` state
  that prevents post-detach `begin_dma` and invalidates stale-epoch guest
  writes.

## Verification

- Verus unbounded model: `formal/verus/m46_3_vmm_nvme.rs` (`0` escapes).
- Lean 4 Core-only proof: `formal/lean/M46_3VmmNvme.lean` (`0` `sorry`/`admit`/`axiom`).
- Proof manifest: `formal/proof-manifest.d/m46-3-vmm-nvme.toml`.
- Kani bounded harnesses: `src/kani_proofs.rs` (`0` `kani::assume`).
- Loom DPOR concurrency tests: `src/loom_tests.rs` and non-test `--cfg loom`.
- Miri Tree Borrows strict-provenance leak-ON checks.

## Limitations

This crate models NVMe 2.0 controller semantics purely in software. Integration
into the live Cloud Hypervisor `elysian-vmm` loop and end-to-end guest boot
testing against `elysian-vmm-faultblk` follow in subsequent M46 phases.
Concurrent multi-threaded `GuestMemory` implementations should serialize final
guest-buffer teardown behind `lifecycle.try_drain()` so an in-flight write that
passed `is_dma_write_permitted` before `surprise_pull()` completes prior to
memory reclamation.
