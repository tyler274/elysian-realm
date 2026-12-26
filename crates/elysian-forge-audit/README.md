# elysian-forge-audit

Pure-safe `#![no_std]`, `#![forbid(unsafe_code)]` Purple-Team security auditor
for the Milestone M29 IronTomb + `elygit` Shadow Dogfood phase (`DAB-1485`,
`M29.5`, `DAB-1213`).

## Modules

- `git_audit`: `elygit` pack/delta/zip-bomb caps, repository-relative path
  traversal and `.git` alias rejection, and ED25519 SSH signature + DCO 1.1
  `Signed-off-by:` attestation checks.
- `shadow_audit`: dual-layer (policy + transport) `shadow_mode = true` outbound
  write-back hard-block, echo-loop suppression, and `UntrustedText` bounds.
- `irontomb_audit`: SQLite/FTS5 query operator-bomb guard, XSS/CSRF origin and
  token validation, IPC/MCP path and capability checks, and `/agents/elysian/forge/`
  `findmnt` mount guard verification.
- `audit_gate`: lock-free single-word monotonic `AtomicForgeAuditGate` ensuring
  cutover cannot be sealed ready while any P0/P1 finding is open.

## Verification

- `cargo test -p elysian-forge-audit --lib`
- `RUSTFLAGS="--cfg loom" cargo test -p elysian-forge-audit --lib --release`
- `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test -p elysian-forge-audit --lib`
- `cargo kani -p elysian-forge-audit`
- Standalone Verus proof: `formal/verus/m29_forge_security_invariants.rs`
  (manifest: `formal/proof-manifest.d/m29-5-forge-audit.toml`)
