# Chapter 8. IPC, Signals & io_uring

> **Status:** `[Shipped]` (pipes, signals, Unix sockets, `epoll`, and `io_uring` validators).

Inter-process communication defines how isolated address spaces coordinate
without forfeiting least privilege. Elysia preserves familiar POSIX semantics
(pipes, Unix domain sockets, signals, and event polling) while structuring
protocol parsing and queue state machines inside `#![forbid(unsafe_code)]`
crates so malformed messages and descriptor races fail closed before touching
kernel memory.

## 8.1. Pure-Safe IPC & I/O Building Blocks

| Crate | Scope & Guarantees |
| --- | --- |
| `pipe` | Anonymous POSIX pipe policy (`PIPE_INODE_MODE = 0o0600`), exact EOF ordering (readers drain buffered data before observing EOF), writer `EPIPE`/`SIGPIPE` checks before enqueue |
| `net-unix` | `AF_UNIX` path parsing, `UnixEndpointTable`, `UnixDgramQueue`, backlog accounting, and shutdown state machine |
| `net-msg` | Message header validation, control-message (`cmsg`) bounds checking, and ancillary framing |
| `socket-desc` | Socket descriptor state tracking and lifecycle validation |
| `iov` | Scatter/gather `iovec` bounds, overflow-safe total-length computation, and chunk slicing |
| `epoll`, `timerfd`, `inotify`, `flock`, `ntsync` | Readiness multiplexing, timer descriptors, filesystem notifications, advisory locks, and synchronization primitives |

Notice the recurring separation of concerns: asynchronous waiting (`CondVar`,
executor wakers, and ring buffers such as `KPipe`) stays in the kernel facade
(`src/fs/` and `src/process/`), while every ordering rule, backlog ceiling, and
`errno` classification lives inside a host-testable pure-safe crate.

## 8.2. Pipes, Unix Domain Sockets & Ancillary Data

Pipes and local sockets carry both byte streams and privilege-bearing metadata:

- **Ordered Pipe Drain:** `pipe` enforces that closing the write end never
  hides unread bytes already queued in the ring buffer. Conversely, writers
  check reader closure *before* enqueueing bytes so `EPIPE`/`SIGPIPE` fires
  deterministically without leaving dangling partial writes.
- **Bounded `AF_UNIX` Queues:** `net-unix` decouples endpoint lookup, backlog
  accounting, and half-close (`shutdown`) transitions from socket buffers.
- **Credentials & Descriptor Passing:** Credential attachment (`SO_PEERCRED`)
  and file-descriptor transfer (`SCM_RIGHTS`) validate ancillary `cmsg` buffers
  through `net-msg` with fail-closed bounds checks, preventing truncated or
  oversized control messages from corrupting descriptor tables. Coupled with
  Capsicum rights {{cite:watson2010capsicum}}, transferred descriptors cannot
  silently widen a recipient's ambient authority.

## 8.3. Scatter/Gather Vectors & Asynchronous Rings (`io_uring`)

High-rate storage and network workloads amortize syscall entry overhead by
decoupling submission from completion via **`io_uring`** rings:

```text
Userspace                          Kernel (Pure-Safe + Audited TCB)
+-----------------------+          +----------------------------------+
| Submission Queue (SQ) | -------> | iov & ring index bounds checks   |
| (descriptors, offsets)|          | (fail-closed overflow rejection) |
+-----------------------+          +----------------------------------+
                                                    |
                                                    v
+-----------------------+          +----------------------------------+
| Completion Queue (CQ) | <------- | Storage / Network / DMA-BUF P2P  |
| (typed result / errno)|          | zero-copy registered buffers     |
+-----------------------+          +----------------------------------+
```

Scatter/gather `iovec` arrays pass through `iov`, which checks summed byte
counts with saturating/checked arithmetic before any `uaccess` copy begins.
Registered **`dma-buf`** regions extend this asynchronous path safely toward
peer-to-peer transfers (detailed in [Chapter 11](ch11-devices-and-p2p.md)) by
validating ownership, length, and mapping permissions outside `unsafe`.

## 8.4. Fault Recovery & Copy-on-Write Checkpoints

Rather than treating every unexpected user-mode fault as an opaque process
crash, or exposing ambient kernel state inside signal handlers, Elysia isolates
controlled recovery through explicit contracts:

- **Typed Fault-Report ABI:** Fault metadata travels across a versioned,
  strictly validated ABI (`recover`) rejecting unknown flags, truncated records,
  and malformed register indices.
- **Copy-on-Write Checkpoint Rollback:** Tasks opting into checkpointed
  execution (`PR_ELYSIA_CHECKPOINT_COW`) preserve pre-fault state through
  copy-on-write page isolation, enabling deterministic rollback after bounded
  user faults without mutating sibling processes or leaking kernel pointers.

## 8.5. Concurrency & Replay Discipline

Event-multiplexing and signaling queues (`epoll`, `timerfd`, `inotify`, `flock`,
`ntsync`, `pipe`, `net-unix`) are exercised continuously under Miri Tree
Borrows {{cite:villani2025treeborrows}} and Kani harnesses to verify wraparound
safety, backlog bounds, and absence of double-delivery. Together with the
`sync` Loom suite introduced in [Chapter 5](ch05-processes-and-threads.md),
these checks prevent lost-wakeup and stale-token regressions before code reaches
virtualized or bare-metal integration tests.
