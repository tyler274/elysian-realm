# `elysian-e2e-deploy-oracle`

Pure-safe (`#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`) end-to-end
deployment oracle covering the full M18 workflow (`DAB-1061`, `DAB-1055`):

1. `elygit` checkout OID validation (`CheckoutElygit`)
2. Zed ACP session transition + tainted voice transcript sanitization (`ZedAcpVoice`)
3. `elysian-agent-guardrails` capability & single-use HITL token gate (`GuardrailsGatedEdit`)
4. ElyLD / ElyMalloc build-profile gate (`ElyldElymallocBuild`)
5. Pre-action ZFS snapshot capture (`ZfsPreSnapshot`)
6. Transactional `(re)deploy` apply (`TransactionalDeploy`)
7. QEMU/KVM booted Skydive Guide/Execute smoke (`QemuSkydiveSmoke`)
8. Synthetic fault injection (`FaultInjection`)
9. Automatic ZFS rollback verification & `elyos-e2e-deploy-oracle/v1` JSON report (`ZfsRollbackVerify`)

## Verification

```sh
cargo +1.100.1 test --locked -p elysian-e2e-deploy-oracle --lib
LOOM_MAX_PREEMPTIONS=2 RUSTFLAGS="--cfg loom" cargo +1.100.1 test --locked -p elysian-e2e-deploy-oracle --lib --release
MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test -p elysian-e2e-deploy-oracle --lib
cargo kani -p elysian-e2e-deploy-oracle --solver cadical
verus formal/verus/e2e_deploy_oracle_invariants.rs
```
