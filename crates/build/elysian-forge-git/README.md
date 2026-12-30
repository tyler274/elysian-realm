# elysian-forge-git

Pure-safe (`#![forbid(unsafe_code)]`), zero-`libgit2` Git server crate for the
self-hosted Rust forge (`DAB-1014`, `DAB-1012`).

## Modules

- `policy`: Pure-safe pre-receive decision kernel (`evaluate_pre_receive_raw`),
  ref-name validation, protected-branch detection, DCO 1.1 `Signed-off-by`
  trailer checking, and atomic `PushUpdateFence`.
- `pre_receive`: Commit object parsing via `gitoxide` (`gix-hash`,
  `gix-object`), pure-Rust ED25519 SSH signature verification via `ssh-key`
  (`SshSig` with `"git"` namespace), and push-range verification.
- `snapshot`: Post-push ZFS dataset snapshot hook (`SnapshotMode::Zfs`) with
  deterministic sanitized snapshot naming and graceful `FallbackNoOp` mode for
  non-ZFS hosts and tests.
- `smart_http` (feature `transport-http`): `axum` Smart HTTP Git server
  supporting `git clone`/`git fetch` and staged, atomic, fail-closed `git push`
  verification before updating any real repository ref.
- `ssh_contract` (feature `transport-ssh`): ED25519 public-key authentication
  contract, strict `git-upload-pack`/`git-receive-pack` command parsing, and a
  `russh::server::Handler` adapter.

## Verification

- Host + localhost E2E tests: `cargo test -p elysian-forge-git`
- Miri (Tree Borrows, strict provenance, leak-ON):
  `MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test -p elysian-forge-git --no-default-features --lib`
- Loom DPOR:
  `LOOM_MAX_PREEMPTIONS=2 RUSTFLAGS="--cfg loom" cargo test -p elysian-forge-git --no-default-features --release --lib`
- Kani (zero `kani::assume`):
  `cargo kani -p elysian-forge-git --no-default-features --solver cadical`
- Verus:
  `formal/verus/forge_git_invariants.rs` (registered in
  `formal/proof-manifest.d/w58a-git-server.toml`)
