# xtask

Zero-dependency, `#![forbid(unsafe_code)]` pure-Rust workspace verification,
dual-mode proof discovery, ratchet check, and pre-commit hook installer for
`tyler274/elysian-realm` (`DAB-3493`, Milestone `M63.1`).

## Commands

- `cargo run --offline -p xtask -- check`
  Runs dual-mode proof manifest discovery (`formal/proof-manifest.toml`,
  `formal/proof-manifest.d/*.toml`, and `crates/**/proofs/manifest.toml`),
  verifies referenced proof files and target paths exist on disk, validates
  `formal/proof-ratchet.json`, checks for unexpected `kani::assume` / Verus
  escapes outside `crates/xtask/`, and runs `check-subcrate-readmes`,
  `check-flake-no-leaks`, and `check-repo-ownership`.
- `cargo run --offline -p xtask -- check-subcrate-readmes [--root PATH]`
  Verifies every `[package]` `Cargo.toml` under `PATH` has a non-empty README
  without U+2014 em dashes.
- `cargo run --offline -p xtask -- check-flake-no-leaks [--root PATH]`
  Scans `nix/modules` and `nix/overlays` for forbidden serials, key paths,
  credential literals, and unsafe daemon defaults.
- `cargo run --offline -p xtask -- check-repo-ownership [--repo-root PATH]`
  Enforces `crates/` ownership boundaries against `ALLOWED_REALM_CRATES` and
  `MAX_LEGACY_KERNEL_CRATES` (`0`).
- `cargo run --offline -p xtask -- check-zero-c-deps [--lockfile PATH] [--workspace-root PATH] [--lockfile-only] [--prefix PFX]`
  Verifies zero C / `*-sys` / `cc` dependencies in the `elygit*` closure while
  permitting `loom` strictly under `[target.'cfg(loom)'.dev-dependencies]`.
- `cargo run --offline -p xtask -- verify-ledger [--root PATH] [--ledger PATH] [--git-check]`
  Validates `docs/ledger/waves-1-20-closure.md` schema, IDs, uniqueness, and
  proof paths.
- `cargo run --offline -p xtask -- verify-ecosystem-matrix [--root PATH] [--matrix PATH]`
  Validates `docs/architecture/ecosystem-integration-matrix.md` schema,
  symlink-safe paths, and required components.
- `cargo run --offline -p xtask -- verify-redeploy-playbook [--root PATH] [--playbook PATH]`
  Validates `docs/architecture/selfhost-and-redeploy-playbook.md` schema,
  symlink-safe artifact paths, and required targets.
- `cargo run --offline -p xtask -- audit-zero-c-elf [--json] <BINARY...>`
  Parses little-endian ELF64 headers offline and fails if `PT_INTERP` or any
  forbidden C runtime `DT_NEEDED` library is present.
- `cargo run --offline -p xtask -- cuda-conformance-gate [--baseline PATH] [--observed PATH] [--check-baseline] [--probe]`
  Validates `tests/cuda-conformance-baseline.json`, enforces the non-regressing
  CUDA-over-Vulkan conformance ratchet (explicit integer `failed` required), and
  probes host Vulkan ICDs read-only.
- `cargo run --offline -p xtask -- run-zluda-differential-oracle [--baseline PATH] [--self-test]`
  Validates the CUDA baseline strictly and reports userspace-only ZLUDA oracle
  readiness and Vulkan ICD discovery without linking LLVM or C++.
- `cargo run --offline -p xtask -- run-degraded-soak [--bin PATH] [--write-baseline PATH] [--baseline PATH] [--self-test]`
  Runs `elysian-degraded-soak run` via argv-only `Command` and enforces
  non-regressing baseline checks against `tests/degraded-soak-baseline.json`.
- `cargo run --offline -p xtask -- compare-4fs-zen5 [--baseline PATH --candidate PATH [--max-regression-pct PCT] [--output PATH]] [--check-delta PATH]`
  Validates paired 4-FS Zen 5 benchmark reports fail-closed, computes
  `speedup_x` / `delta_pct`, preserves non-measured entries with `null`
  deltas, and verifies delta reports.
- `cargo run --offline -p xtask -- audit-corelibs-symbols (--json-input PATH | --elf PATH...) [--format json|markdown] [--output PATH] [--fail-on-missing]`
  Audits M67.4 core library symbol demand (`libxml2.so.16`, `libexpat.so.1`,
  `libdbus-1.so.3`, `libblkid.so.1`, `libuuid.so.1`, `libmount.so.1`) offline
  or read-only via argv-only `readelf` and `nm`.
- `cargo run --offline -p xtask -- audit-compression-symbols (--json-input PATH | --elf PATH) [--soname SONAME] [--demand-elf PATH] [--format json|markdown] [--fail-on-missing] [--output PATH]`
  Audits M67.2 Rust compression drop-in symbol parity (`libz.so.1`,
  `libbz2.so.1`, `libzstd.so.1`, `liblzma.so.5`, `libbrotlidec.so.1`) offline
  or read-only via argv-only `readelf`, with symlink-refusing atomic writes.
- `cargo run --offline -p xtask -- simpipe-diff-verify (--self-test | --traces PATH)`
  Validates cross-ISA differential execution traces (`riscv64gc`, `riscv64gcv`,
  `aarch64`, `x86-64`) with strict duplicate-key JSON rejection and pure-Rust
  FIPS 180-4 SHA-256 digests.
- `cargo run --offline -p xtask -- pipewire-abi-oracle [--root PATH] [--self-test] [--write-baseline PATH] [--baseline PATH] [--compare-so LIB=PATH]...`
  Verifies `pw_*` / `jack_*` C-ABI exports, LP64 SPA/JACK struct layouts, crate
  parity contracts, and optional read-only upstream/candidate `.so` exports.
- `cargo run --offline -p xtask -- sass-diff-oracle [--synthetic-fixture PATH] [--baseline-out PATH] [--probe-only] [--exec-oracle cuobjdump|nvdisasm --input-cubin PATH]`
  Validates clean-room synthetic SASS differential fixtures and optionally
  probes user-installed external disassemblers (`[env-blocked]` when absent).
- `cargo run --offline -p xtask -- run-dual-elysia-chaos [--virtual-disk PATH] [--output PATH] [--skip-live-probe]`
  Runs six deterministic virtual-model degraded-hardware chaos scenarios and
  verifies M28.6 host-storage / PCI denylist rejections.
- `cargo run --offline -p xtask -- bench-4fs-zen5 [--mode plan] [--rounds N] [--output PATH] [--check-baseline PATH]`
  Generates read-only 4-FS Zen 5 benchmark plans (`device_writes: forbidden`)
  and validates `tests/fs-4fs-zen5-baseline.json` fail-closed.
- `cargo run --offline -p xtask -- audit-openssl-symbols (--elf PATH... | --json-input PATH) [--backend rustls-openssl-compat|rustyssl|both] [--format json|markdown] [--output PATH] [--follow-symlinks] [--fail-on-deprecated]`
  Parses little-endian ELF64 `DT_NEEDED`, `SHT_DYNSYM`, `SHT_GNU_VERSYM`, and
  `SHT_GNU_VERNEED` directly (zero subprocesses, symlink-safe) to audit
  `OPENSSL_3*`, `libpam`, and `libcrypt` demand.
- `cargo run --offline -p xtask -- profile-l1-runtime (--dry-run | --offline-fixture PATH) [--format json|markdown] [--output PATH]`
  Parses captured L1 systemd and `/proc` runtime profiles offline or emits an
  honest `PendingLive` dry-run report without fabricated numbers.
- `cargo run --offline -p xtask -- smoke-l1-elysia-root --philia-efi PATH --elysia-efi PATH --ovmf-code PATH --ovmf-vars PATH [--timeout SECS] [--work-root PATH] --out PATH`
  Runs a headless OVMF + `swtpm` -> PhiLia093 -> Elysia boot smoke test with
  argv-only subprocesses, RAII process/tempdir cleanup, and SHA-256 provenance.
- `cargo run --offline -p xtask -- verify-l1-dogfood [--baseline PATH]`
  Validates `tests/l1-dogfood-baseline.json` storage isolation prefixes,
  `host_secrets_mounted=false`, component completeness, and honest blocked tags.
- `cargo run --offline -p xtask -- run-win-gdk-oracle [--root PATH] [--self-test] [--run-cargo] [--write-baseline PATH] [--baseline PATH] [--larp-bin-dir PATH] [--expected-sha256 HEX] [--prefix PATH]`
  Runs the deterministic M39.5 Windows/GDK Mode-1 contract check and confined
  Mode-2 SHA-256 external binary validator without executing foreign binaries.
- `cargo run --offline -p xtask -- run-m59-dogfood-corpus (list|plan|validate|run|self-test) [OPTIONS]`
  Orchestrates the five canonical M59.3 compat, corpus, and autonomous dogfood
  suites with argv-only execution, path/symlink confinement, sanitized child
  environments, and in-process `verify-l1-dogfood` and `run-win-gdk-oracle` checks.
- `cargo run --offline -p xtask -- hooks install [--dry-run] [--force] [--githooks-path]`
  Installs `.git/hooks/pre-commit`, or with `--githooks-path` verifies
  `.githooks/pre-commit` and `.githooks/pre-push` and configures
  `core.hooksPath=.githooks`.
- `cargo run --offline -p xtask -- check-semver [--manifest PATH] [--repo PATH] [--tag TAG] [--prev-version VER] [--allow-equal]`
  Validates SemVer 2.0.0 syntax, optional release tag parity, monotonicity vs
  the highest `v*` git tag, and Conventional Commit bump guidance.
- `cargo run --offline -p xtask -- cuda-ecosystem-ratchet --baseline PATH --observed PATH [--json]`
  Enforces the shrink-only CUDA ecosystem conformance ratchet (exit `0` pass,
  `1` violation, `2` schema error).
- `cargo run --offline -p xtask -- elygit-tap-ratchet [--baseline PATH] [--observed PATH] [--run-posix-suites --elygit PATH] [--json]`
  Enforces the shrink-only ElyGit TAP / `t/*.sh` conformance ratchet (exit `0`
  pass, `1` violation, `2` schema error).
- `cargo run --offline -p xtask -- proofs verify [--verus] [--lean] [--kani] [--loom] [--miri]`
  Runs the same manifest and ratchet checks, then optionally invokes the
  requested external proof/concurrency tools.
- `cargo run --offline -p xtask -- hooks install [--dry-run] [--force]`
  Previews or installs a POSIX `sh` pre-commit hook running
  `cargo run --offline -p xtask -- check`.

## License

Dual-licensed under `MIT OR Apache-2.0`.
