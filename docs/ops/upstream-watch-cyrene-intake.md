# Local Cyrene Multi-Upstream Advisory Watch Intake Recipe

This runbook covers weekly clean-room intake across all 6 upstream families
(`linux`, `bcachefs`, `openzfs`, `freebsd`, `openbsd`, `ecosystem`) on Cyrene.

## License Boundary

- Metadata and public advisory identifiers only (`copied_source_lines = 0`).
- Zero GPL-2.0 (`linux`, `bcachefs-tools`) or CDDL (`openzfs`) source code may
  be copied into `MIT OR Apache-2.0` crates.
- All untrusted advisory text stays fenced inside `<UNTRUSTED_ADVISORY>` tags.

## Manual Weekly Run

From an up-to-date `elysian-realm` checkout:

```sh
nix shell --offline nixpkgs#python3 -c python3 -W error -B \
  scripts/upstream_watch_ci.py \
  --mode offline-fixture \
  --fixtures tests/upstream_watch_fixtures.json \
  --security-ratchet nix/packages/elysian-sandbox/security-ratchet.json \
  --digest-out /tmp/upstream-watch-digest.md \
  --json-out /tmp/upstream-watch-report.json
```

When `crates/elysian-upstream-watch/Cargo.toml` is present, run the pure-safe
Rust self-test as well:

```sh
HOST_TARGET="$(rustc -vV | awk '/^host:/{print $2}')"
cargo run --manifest-path crates/elysian-upstream-watch/Cargo.toml \
  --target "$HOST_TARGET" -- self-test
```

To run bounded read-only HTTPS metadata probes (10s timeout per endpoint,
max 30s, `https://` only), pass `--mode live-metadata --timeout-secs 10`.

## Fail-Closed Exit Codes

- `0`: all 6 upstream families covered and zero uncovered `HIGH`/`CRITICAL`
  advisories.
- `1`: uncovered `HIGH`/`CRITICAL` advisory or missing upstream family.
- `2`: schema, license-boundary (`copied_source_lines > 0`), delimiter-spoof,
  timeout, or URL policy violation.

## Weekly Wave Intake

Review `/tmp/upstream-watch-digest.md`:

- **Purple-Team Wave Intake:** route uncovered or newly triaged
  `MEMORY_SAFETY_PREVENTED` / `LOGIC_OR_CONCURRENCY_RELEVANT` items to an
  independent Purple-Team auditor with clean-room Verus/Kani/Loom/Miri proofs.
- **Performance Wave Intake:** route `PERF_OPTIMIZATION_CANDIDATE` items to an
  independent Perf agent with paired A/B profiling and a Security-Invariant
  Preservation Audit.
