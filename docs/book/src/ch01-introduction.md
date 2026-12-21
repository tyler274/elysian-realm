# Chapter 1. Introduction & Architecture Overview

Welcome to *As I've Written - The Design and Implementation of the Elysian Realm Operating System* by Tyler Port.

**Elysia** is a multi-architecture, memory-safe operating system stack
targeting `x86_64`, `aarch64`, and `riscv64` with Linux ABI compatibility,
end-to-end verified storage, sovereign networking, and hard real-time
isolation. The architecture draws on classic operating system organization
{{cite:mckusick2014freebsd}} while applying modern Rust ownership semantics
and machine-checked verification across every subsystem.

## Design Goals

1. **Minimal Unsafe Trusted Computing Base (TCB):** Keep device drivers,
   filesystems, networking, security policy, and scheduling logic inside
   `#![forbid(unsafe_code)]` crates, isolating low-level hardware operations
   within a small audited framework layer {{cite:chen2025asterinas}}.
2. **Continuous Formal Assurance:** Enforce monotonic ratchets over Verus
   proofs {{cite:lattuada2023verus}}, Kani bounded model checks, Loom
   concurrency tests, and strict-provenance Miri Tree Borrows checks
   {{cite:villani2025treeborrows}}.
3. **End-to-End Integrity:** Protect persistent data from silent corruption
   with pooled copy-on-write storage and checksummed metadata
   {{cite:bonwick2003zfs}} {{cite:zhang2010zfs}}.
4. **Sovereign Deployment & Reproducibility:** Deliver declarative boot,
   provisioning, and container management through `elysian-realm` and
   Nix-reproducible assurance oracles.

## Subsystem Map

| Layer | Representative Subsystems | Assurance Mechanism |
| --- | --- | --- |
| Boot & Root of Trust | Sprout UEFI Secure Boot, TPM2 CRB, measured handoff | OVMF + `swtpm` smoke harness |
| Core Framework (TCB) | `elysia-ostd`, architecture traps, page tables, allocators | Documented `SAFETY` audits, Verus, Miri |
| Kernel Services | VFS, Elysia-ZFS, IPC, `io_uring`, scheduler, `sched_ext` | `#![forbid(unsafe_code)]`, Kani, Loom |
| Security & Isolation | Capabilities, Landlock, `mseal`, PKU XOM, VBS/GMET | Differential red-team oracles |
| Userspace Stack | `elysian-realm`, `elysian-sshd`, rootless OCI sandboxes | End-to-end Firecracker/QEMU oracles |
