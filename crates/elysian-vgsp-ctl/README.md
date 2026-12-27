# elysian-vgsp-ctl

Clean-room, pure-safe `#![no_std]` (with `alloc`) control-plane crate for
NVIDIA vGSP GPU sharing (`MIT OR Apache-2.0`, zero external runtime
dependencies, `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`).

## Scope

- **VRAM slice & `mdev` lifecycle planner (`profile`)**: manages `4G`, `8G`,
  and `12G` profiles against a bounded VRAM budget (`<= 24576 MiB`,
  `<= 6` instances), validates canonical RFC 4122 UUIDs, enforces unique
  tenant/UUID ownership, and requires FLR before instance destruction or
  rebind.
- **Default-deny policy verifier (`policy`)**:
  - Rejects `GMMU_PTE_WRITABLE` without `GMMU_PTE_PRESENT` and unknown PTE bits.
  - Unconditionally blocks host storage (`144d:a80a`, `144d:a80c`, PCI class
    `0x01`, `rpool`, `/boot`) even when opt-in flags are set.
  - Requires `base_class == 0x03` (`PCI_CLASS_DISPLAY`) for mediated GPU
    attachment (no default allow for arbitrary PCI classes) and gates RTX 4090
    (`10de:2684`) strictly behind `opt_in_mediated && host_restore_armed`.
  - Enforces a default-deny GSP-RM RPC allowlist blocking privileged host
    operations (VBIOS flash, I2C/DDC, PMU clock/voltage, ECC/fuse, raw sysmem).
- **Lock-free control-plane latch (`latch`)**: single-word atomic latch
  (`core`/`loom` dual import) with absorbing fault bit, restore-armed gate,
  FLR-done gate, and bounded active-instance count.
- **Mock-GSP multi-VM conformance runner (`conformance`)**: executes 8
  deterministic software conformance scenarios and produces a non-regressing
  summary report matching `tests/vgsp-conformance-baseline.json`.

## Verification

- Verus standalone model: `formal/verus/w99d_vgsp_ctl_policy.rs` (`0` escapes)
  and manifest `formal/proof-manifest.d/w99d-vgsp-ctl-policy.toml`.
- Kani bounded harnesses (`src/kani_proofs.rs`, `0` `kani::assume`).
- Loom DPOR concurrency tests (`src/loom_tests.rs`) and non-test `--cfg loom`.
- Miri Tree Borrows strict-provenance leak-ON checks.
- Dual-arch `no_std` builds (`x86_64-unknown-none`,
  `aarch64-unknown-none-softfloat`).

## Limitations

Physical RTX 4090 (`10de:2684`) mediated passthrough, live PCIe FLR, and host
restoration on bare-metal Cyrene remain `[hardware-blocked: DAB-638]`.
