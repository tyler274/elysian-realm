# elysian-vmm-usernet

Pure-Rust, `#![forbid(unsafe_code)]`, `MIT OR Apache-2.0` unprivileged userspace NAT and loopback `hostfwd` switch for the Elysian VMM stack (`DAB-1944`, Milestone M46.2). Replaces QEMU SLIRP with zero root `TAP` devices and zero C/GPL/LGPL runtime dependencies.

## Features

- **Strict loopback `hostfwd` rules**: only `127.0.0.1` host bind addresses and unprivileged ports `1024..=65535` are accepted; guest target must sit inside the configured guest `/24` subnet and not equal network, gateway, or broadcast.
- **Default-deny private/metadata CIDR guard**: blocks RFC1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), loopback (`127.0.0.0/8`), link-local and cloud metadata (`169.254.0.0/16`), CGNAT (`100.64.0.0/10`), this-network (`0.0.0.0/8`), multicast (`224.0.0.0/4`), and reserved/broadcast (`240.0.0.0/4`) outside explicit `hostfwd` rules.
- **Zero-panic Ethernet/ARP/IPv4/TCP/UDP parser**: bounded slicing across all malformed and truncated frames up to `MAX_FRAME_BYTES` (`1514` bytes), plus gateway ARP reply synthesis and overflow-free IPv4 header checksum calculation.
- **Bounded flow table with deterministic expiry**: enforces `active <= max_flows` with saturating idle-timeout eviction.
- **Lock-free atomic stats**: drop/flow counters and bounded flow-slot admission verified with Loom DPOR (`cfg(loom)`).

## Safety and Verification

- `#![forbid(unsafe_code)]` crate-wide.
- Zero external runtime dependencies (`std`-only).
- Formal verification: Verus (`formal/verus/m46_2_vmm_usernet.rs`), Lean 4 (`formal/lean/M46_2VmmUsernet.lean`), Loom DPOR (`src/stats.rs` `loom_tests`), assume-free Kani (`src/kani_proofs.rs`), and Miri Tree Borrows strict-provenance leak-ON.
- Proof manifest binding: `formal/proof-manifest.d/m46-2-vmm-usernet.toml`.
