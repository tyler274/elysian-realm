# elysian-hw-dbg

Clean-room pure-safe `#![no_std]` (`+ alloc`) hardware debugging,
instrumentation, and Zed DAP integration stack for Elysian Realm (`DAB-1451`,
Milestone M27.7).

## Scope

- Multi-TAP JTAG chain discovery, BSDL boundary-scan cell validation, and
  non-destructive read-only FPGA frame readback descriptors.
- Synthesizable AXI4-Lite, Wishbone, and Avalon-MM ILA/VIO debug IP models,
  glitch-free hardware clock-stepping / breakpoint controller, and clean-room
  SystemVerilog RTL stub emitter.
- Ultra96-V2 (`Zynq UltraScale+ ZU3EG`) ARM CoreSight CTI to PL ILA
  bidirectional cross-trigger matrix with one-shot loop breaking.
- Native Zed-compatible Debug Adapter Protocol (`Content-Length`) frame codec
  and command dispatcher with strict bounds and control-byte rejection.
- Lock-free single-word `AtomicDebugRunLatch` verified with Loom DPOR.

## License

Dual-licensed under `MIT OR Apache-2.0`. Zero GPL/CDDL code is included.
