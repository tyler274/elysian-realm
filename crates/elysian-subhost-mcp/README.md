# elysian-subhost-mcp

Pure-safe `#![no_std]` (`+ alloc`), `#![forbid(unsafe_code)]` MCP bridge policy and framing library connecting Host Antigravity and Cyrene CI runners to an L1 Elysian nested sub-host (`DAB-1477`, `M28.3`).

## Responsibilities

- **Transports (`transport`)**: Bounded length-prefixed framing (`MAX_FRAME_BYTES = 65_536`) and strict validation for `stdio`, `vsock` (CID and non-privileged port bounds), and Unix domain sockets restricted to `/run/elysian-subhost/` (`<= 107` byte `sun_path`).
- **Authentication & Kill-Switch (`auth`)**: Constant-time bearer token comparison (`32..=128` bytes), strict monotonic anti-replay nonces (`0` and `u64::MAX` rejected), and a lock-free absorbing `BridgeKillSwitch` bounding concurrent sessions (`MAX_CONCURRENT_SESSIONS = 16`).
- **Capability Scoping (`capability`)**: Least-privilege role ceilings for `HostAntigravity`, `CyreneCiRunner`, and `LocalSubhostAgent` (`Anonymous` always denied). Host-storage mutation (`CAP_HOST_STORAGE_MUTATE`) is permanently forbidden. Workspace path checks block traversal (`..`), NUL bytes, `/tmp/`, `/boot`, `/efi`, `/etc/nixos`, `/var/lib/sbctl`, `/dev/sd*`, and `/dev/nvme*`.
- **Protocol Dispatch (`protocol`)**: Composes directly with `elysian-nested-virt-oracle` (`negotiate_l2_caps`, `check_nested_mmio_read_u64`) for nested virtualization capability queries and MMIO poison rejection without duplicating oracle logic.

## Verification

- Host tests: `cargo test --locked -p elysian-subhost-mcp --target x86_64-unknown-linux-gnu`
- Loom DPOR: `RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS=2 cargo test --release --locked -p elysian-subhost-mcp --target x86_64-unknown-linux-gnu --lib loom_tests`
- Miri Tree Borrows (leak-ON): `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test --locked -p elysian-subhost-mcp --target x86_64-unknown-linux-gnu`
- Kani (zero `kani::assume`): `cargo +nightly kani -p elysian-subhost-mcp --solver cadical`
- Verus (standalone): `verus formal/verus/subhost_mcp_policy.rs`

## License

Dual-licensed under `MIT OR Apache-2.0`.
