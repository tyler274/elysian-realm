# elysian-hw-profiles

Standalone `#![no_std]`, `#![forbid(unsafe_code)]`, zero-dependency reference
hardware matrix validator and profile oracle for Elysian Realm (`DAB-718`).

## Covered Reference Machines

- **Cyrene**: AMD Zen 5 `9950X3D` dual-CCD (V-Cache + Frequency), NVIDIA RTX
  5090 (`GB202`), Realtek `RTL8126` 5GbE, MediaTek `MT7925` Wi-Fi 7 / Bluetooth,
  and Focusrite Scarlett 4i4 Gen 4 (`1235:821a`) UAC2 audio.
- **ThinkPad P16 Gen 2 (`21FA002TUS`)**: Intel Hybrid (P/E/LPE), NVIDIA RTX Pro
  Ada workstation GPU, and Thunderbolt 4 / USB4.
- **Surface Pro 11 (`X1E80100`)**: Qualcomm Snapdragon X Elite (`aarch64`),
  Adreno GPU, UEFI with DeviceTree / ACPI firmware tables.

## Verification

- Host unit tests: `cargo +1.100.1 test`
- Miri strict-provenance Tree Borrows (leak check enabled)
- Kani bounded proofs (`src/kani_proofs.rs`, no assumptions)
- Verus unbounded proofs (`formal/verus/hw_profile_invariants.rs`)

Note: These models validate hardware contracts and compatibility rules offline;
they do not replace bare-metal validation on each target machine.
