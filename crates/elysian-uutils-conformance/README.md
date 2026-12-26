# elysian-uutils-conformance

Pure-safe (`#![forbid(unsafe_code)]`), zero-dependency Rust library and CLI that
enforces policy invariants for the tiered `uutils` coreutils replacement
(`nix/modules/uutils-coreutils.nix`), checks differential GNU vs `uutils` parity
ratchets across raw byte outputs and exit codes, and provides a lock-free
absorbing fallback latch.

## Commands

```text
elysian-uutils-conformance self-test
elysian-uutils-conformance validate-path <nix-store-binary-path>
elysian-uutils-conformance validate-fallback [--mode <path-override|elysian-services|strict-l1-vm>] <entry...>
elysian-uutils-conformance check-baseline <baseline_bps> <candidate_bps> <baseline_pass> <candidate_pass>
```

## Security Invariants

- Zero `stdenv` override allowed (`stdenv_override` must remain `false`).
- `fallbackToGnu` rejects non-`/nix/store/` paths, traversal segments,
  duplicate names, malformed Nix base32 hashes, shell/PATH separators, and
  entries exceeding `MAX_FALLBACK_ENTRIES`.
- `strict-l1-vm` mode requires canonical `/nix/store/<32-base32>-<pkg>/bin/<tool>`
  paths for every fallback entry.
- `PATH` validation rejects empty segments, relative entries, `.`, `..`, and
  world-writable temp directories.

## License

Dual-licensed under `MIT OR Apache-2.0`.
