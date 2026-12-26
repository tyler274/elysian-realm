# elysian-subhost-audit

Pure-safe `#![no_std]` (`+ alloc`), `#![forbid(unsafe_code)]` L2 -> L1 -> Host
nested sub-host escape-surface auditor (`DAB-1479`, `M28.5`, `DAB-1213`).

Composes directly with `elysian-nested-virt-oracle` without duplicating
capability negotiation, MMIO poison checks, or `L0`/`L1`/`L2` DMA isolation.

## Modules

- `path_policy`: strict path containment for VM disks (`/agents/elysian/vms/`)
  and QMP sockets (`/run/elysian-subhost/`, owner-only permissions), rejecting
  traversal segments, control bytes, and protected host paths.
- `escape_surface`: fail-closed checks for VFIO host-storage denylist
  (`144d:a80a`, `144d:a80c`, pool backing, IOMMU/ACS isolation), `vsock` CID
  isolation, security-critical MSR passthrough denylist, MCP capability scoping
  and L2 host-control denial, `swtpm` PCR isolation, and composed nested
  memory/capability validation.
- `burndown`: honest `DAB-638` bare-metal blocker classifier separating
  reproducible nested-lab checks from bare-metal-only hardware validation.
- `audit_latch`: lock-free single-word monotonic `AtomicAuditLatch` verified
  with Loom DPOR so a tripped violation can never be cleared or sealed clean.

## Verification

- `cargo test -p elysian-subhost-audit`
- `RUSTFLAGS="--cfg loom" cargo test -p elysian-subhost-audit --lib --release`
- `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test -p elysian-subhost-audit --lib`
- `cargo kani -p elysian-subhost-audit`
- Standalone Verus proof: `formal/verus/nested_escape_invariants.rs`
  (manifest: `formal/proof-manifest.d/m28-5-escape-audit.toml`)
