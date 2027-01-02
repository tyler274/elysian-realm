# Retired Directory: `formal/verus/`

All standalone Verus proof files have been colocated inside their owning domain
crates under `crates/<domain>/<crate>/proofs/verus/` (`DAB-3501`, `DAB-3502`).

Final migrations:

- `elysian_realm_invariants.rs` ->
  [`crates/formal/elysian-milestone-audits/proofs/verus/elysian_realm_invariants.rs`](../../crates/formal/elysian-milestone-audits/proofs/verus/elysian_realm_invariants.rs)
- `forge_storage_mount_guard.rs` ->
  [`crates/build/elysian-forge-audit/proofs/verus/forge_storage_mount_guard.rs`](../../crates/build/elysian-forge-audit/proofs/verus/forge_storage_mount_guard.rs)

Do not add new `.rs` files here. Place new Verus proofs in the owning crate's
`proofs/verus/` directory and register them in `proofs/manifest.toml`.
`scripts/check-proof-drift.py` and `scripts/run-verus.sh` discover colocated
proofs automatically across `crates/**/proofs/verus/*.rs`.
