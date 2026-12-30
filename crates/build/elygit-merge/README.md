# elygit-merge

Pure-Rust, zero-C, `#![forbid(unsafe_code)]` merge and history engine
(`M17.3`, `DAB-1052`, `DAB-1049`) built on `elygit-core`. Zero external
runtime dependencies (`loom` is strictly scoped to
`[target.'cfg(loom)'.dev-dependencies]`).

## Modules

- `ort`: 3-way line merge, rename detection, directory-file (D/F) conflict
  detection, and 3-way ORT tree merge.
- `sequencer`: atomic `merge`, `rebase` (`--onto`, `--autosquash`, interactive
  todo, crash-safe abort), `cherry-pick`, `revert`, `bisect`, and lock-free
  `SequencerFence`.
- `patch`: unified diff parser/applier, `format-patch` / `am` mailbox codec,
  and linear `blame` attribution.
- `extras`: `notes`, Git `bundle` v2 header codec, `.gitmodules` validator,
  and Git LFS v1 `filter-process` pkt-line/pointer codecs.

## Verification

```sh
cargo +1.100.1 fmt -p elygit-merge -- --check
cargo +1.100.1 clippy --locked -p elygit-merge --all-targets -- -D warnings
cargo +1.100.1 test --locked -p elygit-merge
RUSTFLAGS="--cfg loom" LOOM_MAX_PREEMPTIONS=2 cargo +nightly test -p elygit-merge --lib --release
MIRIFLAGS="-Zmiri-tree-borrows -Zmiri-strict-provenance" cargo +nightly miri test -p elygit-merge --lib
cargo +nightly kani -p elygit-merge --solver cadical --output-format=terse -j
python3 scripts/check-zero-c-deps.py
```
