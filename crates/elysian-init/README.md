# elysian-init

Clean-room pure-safe Rust (`MIT OR Apache-2.0`, `#![forbid(unsafe_code)]`) PID 1
service supervisor core for ElyOS (`DAB-2001`, `M47.1`). Zero C/LGPL code and
zero unsafe blocks.

## Scope

- **Supervisor (`supervisor`)**: PID 1 service table, idempotent zombie reaping
  (including orphan PIDs), exponential checked restart backoff with cap,
  sliding-window `StartLimitIntervalSec`/`StartLimitBurst` rate limiting,
  sanitized cgroup v2 placement paths, and `Condition*`/`Assert*` evaluation.
- **Readiness & watchdog (`notify`)**: `NOTIFY_SOCKET` payload parser
  (`READY=1`, `RELOADING=1`, `STOPPING=1`, `STATUS=`, `MAINPID=`, `WATCHDOG=1`,
  `WATCHDOG_USEC=`, `FDSTORE=1`, `FDSTOREREMOVE=1`, `FDNAME=`,
  `EXTEND_TIMEOUT_USEC=`, `ERRNO=`), bounded `FDSTORE`, and checked watchdog
  deadline tracking.
- **Socket activation (`activation`)**: `LISTEN_PID`, `LISTEN_FDS`, and
  `LISTEN_FDNAMES` environment plan starting at fd 3 with strict bounds.
- **Early boot mounts (`early_mount`)**: canonical ordered mount plan for
  `/proc`, `/sys`, `/dev`, `/dev/pts`, `/dev/shm`, `/run`, `/sys/fs/cgroup`,
  and `/tmp` with traversal/NUL validation.

## Formal verification

Covered by Verus (`formal/verus/m47_1_systemd_core_init.rs`), Lean 4
(`formal/lean/M47_1SystemdCoreInit.lean`), zero-`kani::assume` Kani harnesses
(`src/kani_proofs.rs`), Loom `--cfg loom` check, and Miri Tree Borrows.
