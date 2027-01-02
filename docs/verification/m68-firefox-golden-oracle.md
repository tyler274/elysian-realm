# M68.5 Firefox Golden Oracle Verification Plan (`DAB-3679`)

This document defines the runnable L1+ verification orchestrator for Milestone
`M68.5` (`DAB-3679`), implemented in `scripts/run-firefox-golden-oracle.py`
with offline unit tests in `scripts/test_run_firefox_golden_oracle.py` and
monotonic baseline floors in `formal/firefox-golden-ratchet.json`.

No live L1+ Firefox metrics are fabricated here. All initial ratchet floors are
`0` / `PendingLive` until measured inside a booted L1+ session with mandatory
`ElyLD` and `ElyMalloc` provenance verified.

## 1. Mandatory Provenance Gate

Every non-dry-run evaluation enforces:

- `ElyLD` linker provenance: `elyld_verified == true`, `linker_name` identifies
  `ElyLD`, and fallback linkers (`ld.bfd`, `ld.lld`, `lld`, `gold`, `mold`,
  `gnu ld`) fail closed.
- `ElyMalloc` allocator provenance: `elymalloc_verified == true`,
  `libelymalloc_mapped == true`, and `allocator_name` identifies `ElyMalloc`.

## 2. Six Golden Oracle Scenarios

| Scenario ID | Contract | Current Ratchet Status |
| --- | --- | --- |
| `wayland-vulkan-webrender` | Wayland connected, `webrender_backend == "vulkan"`, `software_fallback == false`, `frames_presented >= 1` | `PendingLive` |
| `media-pipewire-inhibit` | H.264 and AV1 video, Opus audio, PipeWire active, logind Inhibit active, `dropped_frames_bps <= max_dropped_frames_bps` (`50`) | `PendingLive` |
| `tls-download-filechooser` | TLS verified, `FileChooser` portal used, SHA-256 digest exact match (supports local regular file hashing) | `PendingLive` |
| `wasm-jit-sab-simd128` | WASM JIT W^X enforced, `SharedArrayBuffer` atomics enabled, SIMD128 enabled, `wx_violations <= max_wx_violations` (`0`) | `PendingLive` |
| `xdg-portals-matrix` | `FileChooser`, `ScreenCast`, `OpenURI`, `Notification`, `Settings`, `Inhibit` implemented; `Secret` either `implemented` or `fail-closed` | `PendingLive` |
| `upstream-firefox-suites` | Monotonic floors for `xpcshell`, `mochitest`, `reftest`, `wpt`, and `jit-test` (`min_passed`, `min_pass_rate_bps`) | `PendingLive` (`0` / `0 bps`) |

## 3. Security and Ratchet Invariants

- Pure Python 3 stdlib, `shell=False` for all subprocess invocations.
- Rejects symlinks (both targets and ancestors), traversal segments (`..`),
  control bytes, and oversized JSON inputs (`> 4 MiB`).
- Uses atomic temp-file + `fsync` + `os.replace` writes for `--output` and
  `--update-ratchet`.
- Uses `hmac.compare_digest` for SHA-256 verification.
- `--update-ratchet` refuses non-passing reports and never lowers existing
  monotonic floors.

## 4. Usage

Offline validation and unit tests (zero Rust/Nix compilation):

```sh
python3 -W error -B -m py_compile scripts/run-firefox-golden-oracle.py scripts/test_run_firefox_golden_oracle.py
python3 -W error -B -m unittest -v scripts/test_run_firefox_golden_oracle.py
python3 -W error -B scripts/run-firefox-golden-oracle.py --dry-run --format markdown
```

Offline fixture evaluation:

```sh
python3 -W error -B scripts/run-firefox-golden-oracle.py \
  --offline-fixture /path/to/fixture.json \
  --ratchet-file formal/firefox-golden-ratchet.json \
  --format json \
  --output /path/to/report.json
```

Live L1+ preflight gap report (read-only, zero compilation; reports `Present` /
`Missing` / `PendingLive` across `/dev/dri`, `/dev/snd`,
`/proc/sys/vm/max_map_count`, `/proc/sys/fs/inotify/max_user_watches`,
`/sys/bus/pci/devices`, `elysia-elyld-probe --require-elymalloc` with
`mi_version > 0`, `firefox` binary presence, `ElyLD`/`ElyMalloc` ELF bindings,
PipeWire socket, Wayland compositor socket, and XDG portal socket):

```sh
python3 -W error -B scripts/run-firefox-golden-oracle.py \
  --live-l1-preflight \
  --ratchet-file formal/firefox-golden-ratchet.json \
  --format json

python3 -W error -B scripts/run-firefox-golden-oracle.py \
  --live-l1-preflight \
  --ssh-target elysian@127.0.0.1 \
  --ssh-port 2222 \
  --ratchet-file formal/firefox-golden-ratchet.json \
  --format markdown \
  --strict
```

Live L1+ orchestration (strict mode exits `2` while any scenario remains
`PendingLive`):

```sh
python3 -W error -B scripts/run-firefox-golden-oracle.py \
  --ratchet-file formal/firefox-golden-ratchet.json \
  --strict
```

## 5. Related Components

- `crates/compat/elysian-browser-compat-oracle/` (Track `35E`, `DAB-3679`)
- `scripts/verify-elyld-elymalloc-dogfood.py` (Track `35D`, `DAB-3678`)
- `crates/desktop/elysian-xdg-portal/` (Track `35C`, `DAB-3677`)
- `crates/desktop/elysian-kwin/` (Track `33F`, `DAB-3669`)
