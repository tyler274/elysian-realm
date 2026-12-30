# elysian-probe

Clean-room pure-safe `#![no_std]` (`+ alloc`) hardware debug probe protocol
library for Elysian Realm (`DAB-1451`, Milestone M27.7).

## Scope

- IEEE 1149.1 JTAG 16-state TAP machine, SWD request/parity/ACK codec, and
  cJTAG IEEE 1149.7 escape sequence descriptors.
- Wire-frame encoders and bounds validators for FTDI MPSSE, Xilinx XVC,
  Altera/Intel USB-Blaster, CMSIS-DAP, Digilent, Gowin, and Lattice probes.
- Deterministic `MockDebugProbe` implementing the `DebugProbe` trait for host,
  Kani, Loom, and Miri verification.
- Lock-free single-word `AtomicProbeSessionLatch` guarding session ownership.
- Honest `[hardware-blocked]` status entries for absent physical USB probes.

## License

Dual-licensed under `MIT OR Apache-2.0`. Zero GPL/CDDL code is included.
