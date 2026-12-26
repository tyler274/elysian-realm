# Chapter 5. Processes, Threads & Structured Concurrency

> **Status:** `[Shipped]` (pure-safe task lifecycle, `clone`, `wait`, `futex`, and structured concurrency).

Following classic UNIX and BSD task decomposition {{cite:mckusick2014freebsd}},
Elysia separates **process resource containers** (address space, file-descriptor
table, credentials, capability masks, and namespace bindings) from **schedulable
execution threads**. Rather than concentrating all lifecycle logic inside one
monolithic `proc` module, Elysia factors every subtle state machine into its own
`#![no_std]` `#![forbid(unsafe_code)]` crate.

## 5.1. Crate Decomposition of Task Lifecycle

The table below shows how responsibilities split cleanly between pure-safe
logic crates and the kernel facade (`src/process/`):

| Subsystem | Pure-Safe Crate (`#![forbid(unsafe_code)]`) | Facade Integration (`src/process/`) |
| --- | --- | --- |
| Identity & Credentials | `proc` (`ids`, `caps`) | `creds.rs`, `caps.rs`, `owned.rs` |
| Task Creation & Unshare | `clone` (`CloneFlags`) | `clone.rs`, `ns.rs`, `exec.rs` |
| Descriptor Table | `fd-table` (`FdTable`, `reservation`) | `fd_table.rs`, `capsicum.rs` |
| Exit & Thread-Group Teardown | `exit-state` (`GroupExitDecision`, `ThreadExitDecision`) | `exit.rs`, `thread_group.rs` |
| Waiting & `SIGCHLD` Encoding | `wait` (`WaitFlags`) | `pidfd.rs`, `exit.rs` |
| User Synchronization | `futex` (legacy & `futex2`) | `sleep.rs`, `threading/` |
| Inspection & Sandboxing | `ptrace`, `prctl`, `caps`, `uts` | `ptrace.rs`, `prctl.rs`, `landlock.rs`, `seccomp.rs` |
| Event Notification | `epoll`, `inotify`, `timerfd`, `flock` | `epoll.rs`, `inotify.rs`, `ctx.rs` |

This factoring ensures that descriptor reuse races, exit escalations, and
invalid `clone(2)` flag matrices are caught by fast host-side proofs instead of
rare kernel panics.

## 5.2. Creation, Sharing Semantics & Namespaces

Every `clone(2)`, `clone3(2)`, `fork(2)`, and `unshare(2)` call enters the
pure-safe `clone` crate before allocating kernel objects. `CloneFlags` models
resource-sharing boundaries explicitly:

- **Execution & Memory:** `CLONE_VM` (share address space), `CLONE_SIGHAND`
  (share signal handlers), and `CLONE_PTRACE` (propagate tracer attachment).
- **Files & Descriptors:** `CLONE_FS` (share `cwd` and `root`) and
  `CLONE_FILES` (share descriptor table).
- **Handles:** `CLONE_PIDFD` (return a race-free process descriptor via
  `parent_tidptr`).

By validating flag dependencies, namespace privilege boundaries, and credential
inheritance *before* any allocation executes, failing creation requests leave
zero orphaned kernel objects, partial tables, or leaked PIDs.

Credential and sandboxing state travels cleanly alongside task creation:
`proc` supplies strongly typed user/group identifiers and Linux capability
masks, while `src/process/` integrates Capsicum descriptor mode
{{cite:watson2010capsicum}}, Landlock path/directory grants, and `seccomp`
filters across `fork` and `exec` boundaries.

## 5.3. File Descriptor Tables & Generation-Tagged Reservations

Descriptor tables are a classic source of subtle time-of-check/time-of-use
(TOCTOU) bugs when one thread opens or closes a descriptor concurrently with
another thread referencing the same slot number. Elysia's `fd-table` crate
(`DEFAULT_NOFILE_LIMIT = 1024`, hard ceiling `MAX_FDS = 65536`) eliminates this
class of bugs using generation-tagged reservations:

- **`ReservationStore` / `ReservationToken` / `ReservedGuard`:** Allocating a
  descriptor reserves a slot with a monotonic generation token. Dropping a
  `ReservedGuard` before committing automatically releases the reservation, so
  early error returns cannot leak descriptor numbers.
- **Integrated Rights Checks:** `fd-table` depends directly on
  `security::capsicum::{CapError, FdRights, Rights}`, allowing capability
  enforcement to occur at lookup time before exposing the underlying file object
  to syscall handlers.
- **Minimal Dependencies:** `fd-table` carries zero dependency on `OpenFile`,
  `SpinLock`, or `Pod` user-copy traits; the kernel facade instantiates it over
  `Arc<OpenFile>` and handles copy-out via `elysia-ostd::uaccess`.

## 5.4. Exit State Machines, Reaping & `pidfd`

Multi-threaded process termination contains notorious edge cases when several
threads invoke `exit(2)` and `exit_group(2)` simultaneously. Elysia isolates
those transition decisions inside `exit-state`, annotated directly for **Verus**
verification {{cite:lattuada2023verus}}:

- **`GroupExitDecision`:** Decides between `BeginTeardown` (this thread wins
  the race to initiate group teardown) and `FinishThreadOnly` (another thread
  already initiated teardown; finish only the caller).
- **`ThreadExitDecision`:** Decides whether a single exiting thread is the last
  live thread (returning `EscalateToGroupExit`) or whether sibling threads remain
  alive.

Pairing these pure transition decisions with the `wait` crate ensures
single-shot reaping semantics across both `wait4(2)` and `waitid(2)`.
`WaitFlags` (`WNOHANG`, `WSTOPPED`, `WEXITED`, and continuation masks) drive
deterministic event filtering, `wstatus` word encoding, and `SIGCHLD`
`si_code`/`si_status` construction. Process descriptors (`pidfd`) avoid PID
wraparound ambiguity when waiting on or signaling exiting children.

## 5.5. Futexes & Unified Error Classification

Userspace synchronization primitives (mutexes, condition variables, rwlocks, and
barriers) rely on the kernel's `futex` subsystem. Elysia's pure-safe `futex`
crate unifies both legacy `futex(2)` and modern `futex2` entry points behind one
argument validator and opcode decoder:

- Legacy opcodes: `FUTEX_WAIT`, `FUTEX_WAKE`, `FUTEX_LOCK_PI`,
  `FUTEX_UNLOCK_PI`, `FUTEX_TRYLOCK_PI`, `FUTEX_WAIT_BITSET`,
  `FUTEX_WAKE_BITSET`.
- Extended operations: `futex_waitv` (multi-waiter vector waits) and
  `futex_requeue`.

Queue storage, `uaccess` reads, and async waiter registration stay in the kernel
facade, while opcode decoding and clock/deadline classification guarantee
identical Linux `errno` behavior across every entry point.

## 5.6. Kernel Synchronization & Concurrency Assurance

Low-level synchronization primitives live in `sync` (spinlocks, mutexes, wait
queues, and interrupt-guard wrappers), parameterized generically over
`elysia-core::CpuOps` so interrupt save/restore operations can be swapped for
deterministic host stubs. That single abstraction unlocks three complementary
assurance layers directly on production code:

1. **Loom Exhaustive Interleaving Checks:**
   <!-- METRIC:loom_tests -->57<!-- /METRIC:loom_tests --> Loom tests systematically
   explore feasible thread schedules and memory-ordering edges (acquire/release,
   relaxed, sequential consistency) across lock-free and wait-queue protocols.
2. **Property-Based Testing (`proptest`):** Exercises randomized operation
   sequences against reference sequential specifications outside `loom`/`miri`
   builds.
3. **Bounded Model Checking & Verus:** Kani harnesses verify panic freedom,
   overflow absence, and boundary conditions (`exit-state`, `fd-table`, `futex`,
   `wait`, `sync`), while Verus proof functions discharge transition invariants
   over unbounded integer states.

The next chapter builds on this thread model to examine asymmetric scheduling
across heterogeneous cores and pluggable `sched_ext` policies.
