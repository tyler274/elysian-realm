# elysian-rt-exec

Deterministic, zero-allocation, `#![forbid(unsafe_code)]` real-time async
executor designed for core-pinned control loops and isolated housekeeping
bridges in Elysian Realm.

## Guarantees

- **Zero heap allocation on the RT core**: Compiles with `--no-default-features`
  (`#![no_std]`, no `alloc` crate). Tasks live in a fixed-size slab
  (`MAX_TASKS = 64`) with compile-time size verification
  (`MAX_FUTURE_BYTES = 256`).
- **Core-pinned non-work-stealing EDF + Priority + CBS dispatch**: Strictly
  selects the highest effective-priority ready task, tie-breaking by earliest
  CBS virtual deadline, task deadline, and slot index. Integer CBS bandwidth
  accounting (`CBS_BANDWIDTH_SCALE = 1_000_000`) uses widened `u128` arithmetic
  and throttles runaway siblings without starving urgent RT tasks.
- **Wait-free coalescing waker ring**: An atomic 64-bit pending mask guarantees
  zero lost wakeups across concurrent `wake` and `poll` transitions, paired with
  a bounded ring (`MAX_WAKES = 128`) for wake telemetry.
- **Async Priority Inheritance Protocol (`AsyncPipMutex`)**: Boosts lock holders
  across `.await` boundaries (including transitive chains), detects deadlock
  cycles fail-closed, and restores exact priorities on release or waiter
  cancellation.
- **Wait-free `TokioRtBridge`**: Bounded SPSC ring built purely from safe
  atomics (`Acquire`/`Release`) to isolate Tokio or best-effort I/O on
  housekeeping cores from the RT hot path.

## License

Dual-licensed under `MIT OR Apache-2.0`.
