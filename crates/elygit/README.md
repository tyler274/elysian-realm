# elygit

Pure-Rust, zero-C drop-in Git CLI (`M17.2`, `DAB-1051`, `DAB-1049`) built on
`elygit-core`. Enforces `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]`,
and zero C / `*-sys` / `cc` dependencies verified by
`scripts/check-zero-c-deps.py`.

## Supported Commands

- Plumbing: `init`, `hash-object`, `cat-file`, `mktree`, `ls-tree`,
  `write-tree`, `commit-tree`, `rev-parse`, `update-ref`, `show-ref`
- Porcelain: `status`, `add`, `commit` (with `-s` DCO 1.1 and pure-Rust
  OpenSSH ED25519 `-S` signing via `ssh-key`), `log`, `config`

## Verification

```sh
cargo +nightly test --locked -p elygit
cargo +nightly clippy --locked -p elygit --all-targets -- -D warnings
RUSTFLAGS="--cfg loom" cargo +nightly test -p elygit --lib
MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test -p elygit --lib
cargo +nightly kani -p elygit --solver cadical --output-format=terse -j
python3 scripts/check-zero-c-deps.py
```
