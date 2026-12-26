# elysian-fpga-amd

Clean-room, pure-Rust, `#![no_std]` (`+ alloc`), `#![forbid(unsafe_code)]`
AMD/Xilinx FPGA backend implementing `elysian-fpga-db::FpgaVendorBackend` for
7-Series (`xc7a35t`, `xc7a100t`), Zynq-7000 (`xc7z020`), UltraScale+
(`xczu3eg` / Ultra96-V2), and Versal (`xcvc1902`) (`DAB-1445`, Milestone M27.1).
Licensed `MIT OR Apache-2.0` with zero external dependencies beyond
`elysian-fpga-db`.

## Modules

- `far`: Public UG470/UG570/AM011 Frame Address Register (`FAR`) codecs for
  7-Series/Zynq-7000, UltraScale+, and Versal with reserved-bit rejection.
- `devices`: Built-in clean-room `DeviceSpec` descriptors with real public
  JTAG `IDCODE`s, tilegrids, and protected static/config frame ranges.
- `bitstream`: `AmdFpgaBackend` implementing Type-1/Type-2 configuration packet
  FASM bitstream assembly and fail-closed verification (sync word, `IDCODE`,
  protected-frame guard, CRC-32C packet check, and Hamming SEC-DED frame ECC).

## Hardware Status

No physical AMD/Xilinx FPGA board is attached to CI; live device programming
and readback remain honestly marked `[hardware-blocked]`.
