# Chapter 5. Processes, Threads & Structured Concurrency

Following classic UNIX and BSD task decomposition {{cite:mckusick2014freebsd}},
Elysia distinguishes process resource containers (address space, descriptor
table, credentials, capability masks) from schedulable execution threads.

## Lifecycle & Reclamation

- **Creation:** `clone`/`clone3` and `fork` atomically validate flags,
  namespace boundaries, and credential inheritance inside pure-safe validators
  before allocating kernel objects.
- **Exit & Zombie State:** Explicit exit-state machines guarantee single-shot
  wait delivery, deterministic `pidfd` signaling, and leak-free descriptor
  teardown even under abrupt signals.
- **Concurrency Assurance:** Critical lock-free and wait-queue protocols are
  model-checked under Loom across every feasible thread interleaving.
