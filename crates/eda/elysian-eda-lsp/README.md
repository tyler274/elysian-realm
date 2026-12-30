# elysian-eda-lsp

Clean-room `MIT OR Apache-2.0`, `#![no_std]` (`+ alloc`), `#![forbid(unsafe_code)]`
incremental EDA Language Server core for Elysian FPGA Studio (`DAB-1448`, `[M27.4]`).

## Capabilities

- **Incremental revision-tagged query cache (`query`)**: Bounded memoization
  table (`MAX_CACHE_ENTRIES = 1024`) enforcing strict freshness
  (`entry.revision >= current_revision`).
- **Clock Domain Crossing checks (`cdc`)**: Flags unsynchronized single-bit
  crossings, multi-bit buses lacking handshake/gray encoding, insufficient
  synchronizer stages (`< MIN_CDC_SYNC_STAGES = 2`), and unknown clock domains.
- **Port autofill and bounded formatter (`format`)**: Identifier-validated
  SystemVerilog instantiation emitter and deterministic idempotent HDL indent
  formatter (`MAX_FORMAT_BYTES = 65_536`).
- **Inline STA and utilization code lenses (`codelens`)**: Formats exact integer
  picosecond slack (`WNS`/`WHS`) and `LUT`/`BRAM`/`DSP` utilization, returning
  honest `CodeLensStatus::EnvBlocked` when backing reports are absent.
- **Monotonic query latch (`latch`)**: Single-word `AtomicLspQueryLatch` with
  absorbing `Cancelled` and `Poisoned` states.

## License

Dual-licensed under `MIT OR Apache-2.0`.
