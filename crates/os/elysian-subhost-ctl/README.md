# elysian-subhost-ctl

Pure-safe `#![no_std]` (`+ alloc`), `#![forbid(unsafe_code)]` controller library for
the opt-in L1 Elysian sub-host VM (`DAB-1475`, `M28.1`).

It composes directly with `elysian-nested-virt-oracle` instead of duplicating
nested virtualization capability negotiation, guest security posture checks, or
the L2 vCPU state latch.

## Modules

- `policy`: Fail-closed validation for ZFS datasets (`agents/` pool only, never
  `rpool`), `/agents/` backing paths (never `/tmp` or `/var/tmp`), `/run/`
  runtime sockets, `kvm_amd.nested=1` sysfs values, Secure Boot + TPM 2.0
  posture, and `L0 -> L1 -> L2` nested capability intersection via
  `elysian-nested-virt-oracle`.
- `zfs_cow`: Deterministic, shell-free `zfs` argv plan builders for creating,
  snapshotting, rolling back, and destroying L1 VM CoW clones under
  `agents/elysian/vms` while protecting the golden base dataset.
- `qmp`: Minimal QMP JSON command encoder, response status parser, and `/run/`
  socket path validator for host-to-L1 VM lifecycle control.
- `state`: Lock-free single-word epoch-tagged `AtomicSubhostState` latch
  (3-bit state + 61-bit monotonic epoch) plus `SubhostController` pairing the
  L1 VM lifecycle state with `elysian-nested-virt-oracle::AtomicL2VcpuLatch`.

## Verification

- Host unit tests: `cargo test -p elysian-subhost-ctl`
- Formal proofs:
  - Verus: `formal/verus/subhost_vm_state.rs` (manifest entry `formal/proof-manifest.d/m28-1-subhost-vm.toml`)
  - Kani: zero-`kani::assume` CBMC harnesses under `cfg(kani)`
  - Loom: DPOR concurrency tests under `cfg(all(test, loom))`
  - Miri: Tree Borrows strict-provenance leak-ON checks
