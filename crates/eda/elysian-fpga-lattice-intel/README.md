# elysian-fpga-lattice-intel

Clean-room, pure-Rust, `#![no_std]` (`+ alloc`), `#![forbid(unsafe_code)]`
Lattice and Intel/Altera FPGA backends implementing
`elysian-fpga-db::FpgaVendorBackend` (`DAB-1446`, Milestone M27.2). Licensed
`MIT OR Apache-2.0` with zero external dependencies beyond `elysian-fpga-db`.

## Supported Families

- **Lattice (`LatticeFpgaBackend`)**: `iCE40` (`ice40up5k`), `ECP5` (`ecp5_85f`),
  `CrossLink-NX` (`lifcl_40`), and `Avant` (`lav_at_500`).
- **Intel/Altera (`IntelFpgaBackend`)**: `Cyclone V` (`5ceba4`), `Cyclone 10`
  (`10cl025`), and `Agilex` (`agfb014`).

## Modules

- `devices`: Clean-room `DeviceSpec` tables with disjoint frame ranges and
  protected static/configuration regions.
- `frame_addr`: Strict reserved-bit-rejecting frame-address codecs for Lattice
  and Intel/Altera families.
- `bitstream`: Fail-closed packet-stream assembler and verifier blocking
  mid-stream CRC resets, post-CRC trailing injections, duplicate CRC packets,
  post-END trailing words, malformed packet lengths, reserved header bits, and
  protected-frame writes.
- `latch`: Single-word lock-free verification latch with absorbing fault flag.

## Hardware Status

No physical Lattice or Intel/Altera FPGA board is attached to CI; live device
programming, JTAG/SPI flash readback, and silicon timing closure remain honestly
marked `[hardware-blocked]`.
