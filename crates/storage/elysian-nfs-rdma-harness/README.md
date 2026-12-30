# elysian-nfs-rdma-harness

Pure-safe `#![no_std]` (`+ alloc`), `#![forbid(unsafe_code)]` NFSv4.2 and `NFSoRDMA`/`uverbs0` storage transport validation harness for `Host <-> L1 <-> L2` topologies (`DAB-1490`, `M30.4`).

Pairs with Elysia's `crates/fs/fs-nfs` (NFSv4.2) and `/dev/infiniband/uverbs0` (`DAB-375`) contracts, composes directly with `elysian-nested-virt-oracle`, and ships the opt-in NixOS module `nix/modules/nfs-rdma-export.nix` plus `tests/nfs-rdma-conformance.json`.

## Responsibilities

- **NFSv4.2 Export Policy (`export`)**: Confines exports strictly under `/agents/elysian/`, blocks `/`, `/rpool`, `/boot`, `/efi`, `/etc/nixos`, `/var/lib/sbctl`, `/dev/`, `/tmp/`, control bytes, `.`/`..` traversal, and RW `.zfs/snapshot` exports; enforces `RootSquash`/`AllSquash` (`SQUASH_NOBODY_ID = 65534`), non-wildcard CIDRs, minor version `2` (NFSv4.2), and strict monotonic `stateid` validation.
- **NFSoRDMA / `uverbs0` Transport (`rdma_transport`)**: Validates RFC 8166 `rpcrdma` header version, credits, chunk counts, and message size caps (`1 MiB`), enforces MR revocation/PD/rkey/IOVA overflow-safe bounds checks (`MAX_MR_BYTES = 256 MiB`), and delegates MMIO poison rejection (`0xFFFF_FFFF_FFFF_FFFF`) to `elysian-nested-virt-oracle`.
- **Host/L1/L2 Topology & Fence (`topology`)**: Validates `HostL0 <-> GuestL1 <-> NestedL2` hops via `elysian-nested-virt-oracle::negotiate_l2_caps`, honestly tags `HardwareRnic` paths as hardware-blocked (`DAB-638`), and provides the lock-free absorbing `AtomicTransportFence` enforcing revoke-before-free across concurrent RPCs.

## Verification

- Host tests: `cargo test --locked -p elysian-nfs-rdma-harness --target x86_64-unknown-linux-gnu`
- Loom DPOR: `RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS=2 cargo test --release --locked -p elysian-nfs-rdma-harness --target x86_64-unknown-linux-gnu --lib loom_tests`
- Miri Tree Borrows (leak-ON): `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test --locked -p elysian-nfs-rdma-harness --target x86_64-unknown-linux-gnu`
- Kani (zero `kani::assume`): `cargo +nightly kani -p elysian-nfs-rdma-harness --solver cadical`
- Verus (standalone): `verus formal/verus/nfs_rdma_transport.rs`

## License

Dual-licensed under `MIT OR Apache-2.0`.
