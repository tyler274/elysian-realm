# `elysian-dogfood-harness`

Pure-safe `#![no_std]` (`+ alloc`), `#![forbid(unsafe_code)]` L1 sub-host
dogfood harness (`DAB-1478`, `M28.4`).

Composes directly with `elysian-nested-virt-oracle` to validate nested
capability negotiation and `L1`/`L2` DMA isolation while enforcing strict
`/agents/elysian/{host,vms}` storage placement, zero ambient host secrets,
honest `pass` / `env-blocked` / `hardware-blocked` / `fail` component reporting,
and a lock-free epoch-tagged dogfood session state machine.

## Modules

- `src/policy.rs`: storage-root allowlisting, forbidden host/secret path rejection, and `elysian-nested-virt-oracle` L1/L2 composition.
- `src/components.rs`: Antigravity CLI/IDE, Zed ACP, local swarm, `cargo`, `verus`, and `kani` component status summarization.
- `src/session.rs`: lock-free single-word epoch-tagged `AtomicDogfoodSession` FSM with absorbing `Failed`/`TornDown` states.
- `src/kani_proofs.rs`: zero-`kani::assume` bounded model-checking proofs.
- `src/loom_tests.rs`: Loom DPOR concurrency tests for `AtomicDogfoodSession`.

## Build & Verify

```sh
cargo test -p elysian-dogfood-harness
RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS=2 cargo test --release -p elysian-dogfood-harness --lib loom_
```
