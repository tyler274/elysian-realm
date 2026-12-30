# elysian-agent-sandbox

Pure-safe (`#![forbid(unsafe_code)]`) library and CLI managing the `agents/elysian/*` sandbox lifecycle (`init`, `doctor`, `spawn`, `checkpoint`, `rollback`, `diff`, `pool`, `reap`).

## Properties

- Strict allowlisted validation for `worker-id`, snapshot labels, profile names, relative subpaths, and dataset names under `agents/elysian/` (blocks shell metacharacters, path traversal, and `.zfs/snapshot` escape).
- No raw host `/nix/var/nix/daemon-socket` exposure; shared caches (`elynix-cargo-cas`, `sccache`, shader cache) live under `agents/elysian/cache/*` and the drop-only bundle spool enforces mode `0o1733`.
- Deterministic Zed Remote-SSH / `AF_VSOCK` config generation (`CID >= 100`, `StrictHostKeyChecking yes`, `ForwardAgent no`, `ClearAllForwardings yes`).
- Atomic 64-bit `WorkerLease` state machine enforcing monotonic containment tiers (`ns < microvm < vtl1`), generation-tracked checkpoint/rollback, and absorbing `Reaped` terminal state.
- Typed `elysian-acp-agent` swarm lifecycle hook envelopes with monotonic sequence numbers.
- Plan-first direct-argv output: never spawns a shell (`sh -c`) or mutates live host disks/pools.
