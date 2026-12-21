# Chapter 8. IPC, Signals & io_uring

Inter-process communication in Elysia balances traditional POSIX semantics
with zero-copy asynchronous submission rings.

## Mechanisms

- **Signals, Pipes & Unix Sockets:** Strictly bounded queues, credential
  passing (`SO_PEERCRED`), and descriptor transfer (`SCM_RIGHTS`) with
  fail-closed validation.
- **Asynchronous Rings (`io_uring`):** Submission and completion queues
  decouple syscall latency from high-rate storage and network I/O, extending
  safely to registered `dma-buf` regions for peer-to-peer transfers.
- **Fault Recovery:** Controlled recovery policies isolate user faults via
  explicit fault-report ABIs and copy-on-write checkpoint rollback instead of
  exposing ambient kernel state.
