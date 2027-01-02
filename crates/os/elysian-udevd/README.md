# elysian-udevd

Clean-room, pure-safe (`#![forbid(unsafe_code)]`) Rust implementation of device
event framing, coldplug enumeration, declarative rule evaluation, symlink-safe
`/dev` planning, bounded monitor fan-out, and in-memory HWDB matching.

## License

Dual-licensed under `MIT OR Apache-2.0`. Zero LGPL-2.1 code, zero external
dependencies, and zero C dependencies.

## Scope

- `uevent`: bounded `NETLINK_KOBJECT_UEVENT` packet parsing and serialization
  (both raw kernel `action@devpath\0KEY=VAL\0...` and `libudev\0` monitor
  headers with subsystem/devtype/tag bloom hashes).
- `sysfs`: `/sys` path confinement, bounded in-memory and optional filesystem
  coldplug enumeration ordered deterministically by parent depth and `devpath`.
- `rules`: bounded declarative `.rules` parser and non-backtracking glob
  evaluator supporting `==`, `!=`, `=`, `+=`, and `:=`. Shell execution keys
  (`RUN`, `PROGRAM`, `IMPORT`) fail closed with `UdevError::DisallowedDirective`.
- `devnode`: symlink-safe `/dev` node and `/dev/disk/by-label/*` plus
  `/dev/disk/by-uuid/*` symlink planner with label/UUID escaping, cycle
  rejection, conflict detection, and `makedev`/`major`/`minor` helpers.
- `monitor`: bounded subscriber fan-out hub with drop counters and a lock-free
  single-word `AtomicUdevLatch` (`#[cfg(all(test, loom))]`) with an absorbing
  fault bit.
- `hwdb`: bounded in-memory modalias property store with deterministic prefix
  and glob matching, plus declarative HWDB file loader (`load_hwdb_file`).
- `elysian-udevd` binary (`src/main.rs`): hardened Unix daemon and CLI
  supporting `--sys-root`, `--dev-root`, `--rules-dir`, `--hwdb`,
  `--control-socket`, `--monitor-socket`, `--coldplug-once`, `--check-rules`,
  and `--max-requests`. Serves `PING`, `SETTLE`, `TRIGGER`, `INFO`, and
  `SHUTDOWN` on the control socket and `libudev\0`-framed live uevents on the
  monitor socket.

## Verification

- Unit and integration tests: `cargo test -p elysian-udevd`
- Kani bounded model checking: `cargo kani -p elysian-udevd`
- Loom DPOR concurrency check: `RUSTFLAGS="--cfg loom" cargo test -p elysian-udevd --release`
- Miri Tree Borrows check: `cargo +nightly miri test -p elysian-udevd`
- Verus and Lean 4 models: `formal/verus/m47_3_udevd_libudev_abi.rs` and
  `formal/lean/M47_3UdevdLibudevAbi.lean`
