# elysian-fpga-db

Canonical, clean-room, pure-Rust, `#![no_std]` (`+ alloc`),
`#![forbid(unsafe_code)]` FPGA vendor database schema, `FpgaVendorBackend`
trait, bounded FASM parser/emitter, and CRC-32C / SEC-DED frame-verification
primitives (`DAB-1445`, Milestone M27.1). Licensed `MIT OR Apache-2.0` with zero
external runtime dependencies.

## Modules

- `schema`: `FpgaVendor`, `SiteKind`, `TileDesc`, `FrameRange`, `DeviceSpec`,
  and fail-closed bounds/disjointness validator (`validate_device_spec`).
- `crc_ecc`: Pure table-free IEEE CRC-32C (`Castagnoli`) packet/frame checksum
  and Hamming SEC-DED single-bit-correct / double-bit-detect frame ECC.
- `fasm`: Bounded, traversal/control-free FASM feature parser and canonical
  emitter.
- `backend`: Canonical `FpgaVendorBackend` trait (implemented by vendor backends
  such as `elysian-fpga-amd`), `FrameAddrParts`, `BitstreamReport`, and
  lock-free absorbing `AtomicDbCommitLatch`.

## Verification

- Kani zero-`kani::assume` harnesses for `AtomicDbCommitLatch` packing and
  frame range overflow/overlap checks.
- Loom DPOR models for concurrent commit recording and absorbing fault latching.
- Miri Tree Borrows + strict provenance checks (leak detection enabled).
- Standalone Verus proofs in `formal/verus/w86a_fpga_amd.rs`.
