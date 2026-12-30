# `elysian-llm-router`

Pure-safe (`#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`, zero external
runtime dependencies) local-first LLM provider router for the Elysian Realm
stack (`DAB-1057`, `DAB-1055`).

## Components

- `credential`: opaque `CredentialHandle` (zero secret material in `Debug`,
  `Display`, or error variants) with scope-mask, expiry, provider-binding, and
  revocation checks, plus `SecretSlot` best-effort zeroization on revoke/drop.
- `endpoint`: strict local-first endpoint validator accepting `unix:///`
  absolute sockets, loopback HTTP (`127.0.0.1`, `localhost`, `[::1]`), and
  HTTPS remote providers (rejecting non-loopback HTTP, embedded credentials,
  path traversal, and SSRF targets), plus the fail-closed `PrivacyTier` egress
  firewall (`LocalOnly`, `PrivateRepo`, `CredentialScoped`).
- `registry`: local-first provider registry (Ollama, Candle, vLLM, OpenRouter,
  multi-account pool, custom OpenAI-compat), 429/quota saturating exponential
  cooldown backoff, and automatic failover.
- `hotswap`: lock-free single-`AtomicU64` packed `(provider_id, generation)`
  active-route slot for tear-free mid-thread hot-swapping (verified with Loom
  DPOR under `#[cfg(all(test, loom))]`).

## Verification

- Host unit tests & Miri strict-provenance Tree Borrows (leak-ON)
- Loom DPOR concurrency verification (`--cfg loom`)
- Kani bounded model checking (zero `kani::assume`)
- Verus (`formal/verus/llm_router_invariants.rs`, registered in
  `formal/proof-manifest.d/w59b-llm-router.toml`)
