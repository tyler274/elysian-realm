# M59.3 Live L1/L2 Compat, Corpus, and Autonomous Dogfood Plan (`DAB-3472`)

This plan defines the reproducible verification runner contract for Milestone
`M59.3` (`DAB-3472`), closing the orchestration layer across `M39` (Windows /
DX12 / GDK), `M44`/`M45` (HoYoverse / AAGL and autonomous L1 dogfood), and
`M49.4` (cross-OS ELF64 / PE64 / Mach-O binary corpus oracle).

All offline contract checks are automated in
`scripts/run-m59-dogfood-corpus.py` with unit tests in
`scripts/test_run_m59_dogfood_corpus.py`. Live L1/L2 execution and bare-metal
silicon results are tracked honestly as `PendingLive` or
`hardware-blocked: DAB-638`; no unmeasured live numbers are recorded here.

## 1. Suite Inventory and Current Evidence Status

| Suite | Milestone / Tickets | Backing Crates | Baselines / Helpers | Offline Mode 1 | Live L1/L2 | Silicon Gate |
| --- | --- | --- | --- | --- | --- | --- |
| `win-gdk-compat` | `M39.5` (`DAB-1720`) | `crates/compat/elysian-win-abi`, `elysian-dx12-runtime`, `elysian-win-io-haptics`, `elysian-win-gdk-oracle`, `elysian-win-gdk-audit` | `tests/win-gdk-oracle-baseline.json`, `scripts/run-win-gdk-oracle.py` | `pass` (8/8 Mode 1 checks; Mode 2 `external_oracle_skipped`) | `PendingLive` | `hardware-blocked: DAB-638` |
| `hoyoverse-aagl` | `M44/M45` (`DAB-1861`) | `crates/compat/elysian-hoyoverse-oracle` | `tests/hoyoverse-win-compat-baseline.json`, `tests/test_hoyoverse_oracle.py` | `pass` (6 profiles, 9/9 checks, firewall intact) | `PendingLive` | `hardware-blocked: DAB-638` |
| `cross-os-app-corpus` | `M49.4` (`DAB-3411`) | `crates/os/elysian-app-corpus`, `elysian-app-corpus-oracle` | `tests/cross-os-app-corpus-baseline.json` | `pass` (ELF64/PE64/Mach-O, `default_opt_in=false`) | `PendingLive` | `hardware-blocked: DAB-638` |
| `cross-os-ux-perf` | `M44.1` (`DAB-1843`) | `crates/os/elysian-app-corpus` | `tests/cross-os-ux-perf-baseline.json` | `pass` (schema valid, `entries=[]`, `in_tree_third_party_binaries=0`) | `PendingLive` | `hardware-blocked: DAB-638` |
| `autonomous-dogfood` | `M28/M29/M45` (`DAB-1478`, `DAB-1483`) | `crates/os/elysian-l1-dogfood`, `elysian-dogfood-harness`, `elysian-dogfood-telemetry` | `tests/l1-dogfood-baseline.json`, `tests/shadow-dogfood-parity.json`, `scripts/verify-l1-dogfood.py` | `pass` (storage isolation, shadow-only parity, 0 outbound writes) | `PendingLive` | `env-blocked: L1 user session` |

## 2. Security and Isolation Invariants

`scripts/run-m59-dogfood-corpus.py` enforces the following invariants on every
invocation:

- **Argv-only execution**: `subprocess.run(..., shell=False)` with NUL-free
  string arrays and bounded stdout/stderr capture (`8192` bytes).
- **Confinement**: rejects empty, relative, control-character, backslash,
  traversal (`..`), non-normalized (`//`, `/./`, trailing `/.`), symlinked,
  and forbidden-prefix paths (`/etc/nixos`, `/boot`, `/efi`, `/var/lib/sbctl`,
  `/dev`, `/proc`, `/sys`, `/rpool`).
- **Sanitized child environment**: forwards only `PATH`, `LANG`, `LC_ALL`,
  `TERM`, sets `TMPDIR` and `HOME` to `--work-dir`, sets `CARGO_TARGET_DIR` to
  `<work-dir>/target`, and sets `PYTHONDONTWRITEBYTECODE=1`. Ambient tokens
  and SSH agent sockets are never inherited.
- **Honest status accounting**: absent external corpora report
  `skipped_absent`, live L1/L2 runs remain `PendingLive` until executed inside
  an L1/L2 VM, and `--strict` exits with status `2` when any suite or external
  corpus is skipped.
- **License & asset firewall**: enforces `MIT OR Apache-2.0`,
  `anti_cheat_bypass=false`, `authentic_m7_15_lockdown=true`,
  `gpl3_aagl_code_copied=false`, `copyrighted_assets_committed=false`,
  `copyrighted_binaries_committed=false`, and `lgpl_or_gpl_source_copied=false`.

## 3. Running Offline and Live

Offline validation (zero Rust/Nix compilation required):

```sh
python3 -W error -B scripts/run-m59-dogfood-corpus.py list --json
python3 -W error -B scripts/run-m59-dogfood-corpus.py plan --json
python3 -W error -B scripts/run-m59-dogfood-corpus.py validate --json
python3 -W error -B scripts/run-m59-dogfood-corpus.py self-test
python3 -W error -B -m unittest -v scripts/test_run_m59_dogfood_corpus.py
```

Dry-run command inspection (emits exact `cargo test` and helper arrays):

```sh
python3 -W error -B scripts/run-m59-dogfood-corpus.py run --dry-run --json
```

Live L1/L2 execution (inside a booted L1/L2 VM with `cargo` and optional
user-supplied external corpus directory):

```sh
python3 -W error -B scripts/run-m59-dogfood-corpus.py run \
  --work-dir /agents/elysian/host/tmp/m59-dogfood-corpus \
  --external-corpus-dir /agents/elysian/host/cache/app-corpus \
  --strict --json
```

## 4. Open Live and Hardware Gates

- **`PendingLive` (L1/L2 VM window)**: run all five `cargo test` manifests and
  live Mode 2 checks inside L1/L2 to populate real entries for
  `tests/cross-os-ux-perf-baseline.json` (currently `entries: []`).
- **`env-blocked` (`DAB-1478`)**: interactive `antigravity_ide`, `zed_acp`, and
  `local_swarm` dogfood checks require a live L1 user Wayland session.
- **`DAB-1483`**: 7-day continuous multi-repo shadow soak has
  `consecutive_live_clean_days = 0` of `7` required.
- **`hardware-blocked: DAB-638`**: bare-metal Cyrene RTX 4090 HDR10/VRR shader
  execution and physical DualSense `hidraw` validation remain gated on the
  hardware test window.
