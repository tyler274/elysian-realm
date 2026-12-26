# elysian-cutover-gate

Pure-safe `#![no_std]` (`+ alloc`), `#![forbid(unsafe_code)]` pre-cutover
hardware passthrough policy gate, 3-device stub/simulation matrix, baseline
non-regression validator, and GPU VFIO safe-restore-trap latch (`DAB-1480`,
`M28.6`).

## Responsibilities

- **Fail-closed host-storage denylist (`policy`)**: unconditionally blocks
  Samsung 980 PRO (`144d:a80a`), Samsung 990 PRO (`144d:a80c`), any device
  classified as host storage, any device backing `rpool`, `agents`, `boot`, or
  recovery pools, any matching host-backing PCI BDF, any protected USB block
  device, and any IOMMU group contaminated by a denylisted member.
- **Opt-in Cyrene passthrough allowlist (`policy`)**: admits only explicitly
  opted-in allowlisted devices: RTL9210 USB3 bridge (`0bda:9210`, only when not
  backing a protected pool), USB audio (`1235:821a`, `2972:0047`), webcam
  (`328f:00e2`), UPS (`0764:0601`), Wi-Fi/BT (`0e8d:0717`), HID (`093a:2533`,
  `3434:0b60`), and paired RTX 4090 (`10de:2684`) + HDMI audio (`10de:22ba`)
  with mandatory restore trap.
- **Composition with `elysian-nested-virt-oracle`**: reuses
  `check_nested_mmio_read_u32`, `check_l1_l2_dma_isolation`,
  `negotiate_l2_caps`, `PhysRange`, `HypervisorBackend`, and `NestedCaps`.
- **3-device stub/simulation matrix (`matrix`)**: deterministic pure-safe
  checks for Cyrene (`x86_64`, AMD SVM), Laptop (`x86_64`, Intel VMX), and ARM64
  Tablet (`aarch64`, ARM64 NV2), separating `passed_real_hw_passthrough`,
  `passed_emulated_stub`, and `remaining_bare_metal_only`.
- **Non-regressing baseline validator (`baseline`)**: parses and checks
  `tests/cutover-readiness-{cyrene,laptop,tablet}.json` with zero external
  dependencies, rejects forbidden drive-serial or secret keys, enforces summary
  count parity, and enforces monotonic non-regression.
- **Restore-trap latch (`latch`)**: single-word epoch-tagged `AtomicU64` state
  machine (`Idle -> Armed -> Active -> Restoring -> Idle` / `Faulted`) for GPU
  VFIO safe-restore coordination, checked with Loom, Kani, Miri, and Verus.

## Privacy and Safety

Zero drive serial numbers, WWNs, EUIs, or credentials are stored in this crate
or its baseline JSON files.

## Verification

- Host tests: `cargo test -p elysian-cutover-gate`
- Miri (Tree Borrows, leak-ON): `MIRIFLAGS="-Zmiri-tree-borrows" cargo +nightly miri test -p elysian-cutover-gate`
- Loom: `RUSTFLAGS="--cfg loom" cargo test -p elysian-cutover-gate --lib loom_tests`
- Kani: `cargo kani -p elysian-cutover-gate --solver cadical`
- Verus: `formal/verus/cutover_denylist_and_gate.rs` (manifest: `formal/proof-manifest.d/m28-6-cutover-gate.toml`)
