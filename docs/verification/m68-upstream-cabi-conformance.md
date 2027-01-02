# Upstream C-ABI Conformance Harness (`M68.1`)

- **Ticket**: `DAB-3675` (`M68.1`, Wave 35 Track `35A`)
- **Related tickets**: `DAB-3671` (`M67.2`), `DAB-3672` (`M67.3`), `DAB-3673` (`M67.4`), `DAB-3674` (`M67.5`)
- **Runner**: `scripts/run-upstream-cabi-conformance.py`
- **Unit tests**: `scripts/test_run_upstream_cabi_conformance.py`
- **Ratchet**: `formal/cabi-conformance-ratchet.json`
- **Closure plan**: `docs/architecture/c-library-closure-reimplementation-plan.md`

## 1. Suite Coverage Matrix

All initial ratchet floors remain `0` / `PendingLive` until executed live on
Elysian L1+ (`DAB-3680`). No live pass counts are fabricated.

| Group | Ticket | Suites | Target Drop-in | Initial Floor |
| --- | --- | --- | --- | --- |
| `openssl3` | `DAB-3672` | `evp_test`, `sslapitest`, `curl`, `openssh` | `rustls-openssl-compat / rustyssl` | `0` / `PendingLive` |
| `compression` | `DAB-3671` | `zlib`, `bzip2`, `zstd`, `xz` | `zlib-rs`, `libbzip2-rs`, `ruzstd`, `lzma-rs` | `0` / `PendingLive` |
| `systemd` | `DAB-3661`, `DAB-3662` | `libsystemd`, `libudev`, `systemctl`, `journalctl` | `elysian-libsystemd-abi`, `elysian-udevd`, `elysian-systemd-cli`, `elysian-init`, `elysian-journald` | `0` / `PendingLive` |
| `pipewire` | `DAB-3660` | `pw-test`, `pactl`, `jack` | `elysian-libpipewire-abi`, `elysian-pw-pulse`, `elysian-libjack-abi` | `0` / `PendingLive` |
| `wayland_corelibs` | `DAB-3666`, `DAB-3673`, `DAB-3674` | `wayland-tests`, `libxkbcommon`, `libxml2`, `dbus`, `fontations`, `harfrust`, `rav1d` | `elysian-wayland-core`, `xkbcommon-rs`, `quick-xml`/`roxmltree`, `zbus`, `fontations`, `harfrust`, `rav1d` | `0` / `PendingLive` |

## 2. Mandatory `ElyLD` and `ElyMalloc` Provenance Checks

Every `executed` suite must pass both provenance checks in
`scripts/run-upstream-cabi-conformance.py`:

1. **`ElyLD` link provenance**: `provenance.elyld.linker` must identify `ElyLD`
   and must not contain fallback linkers (`ld.bfd`, `ld.lld`, `GNU ld`, `gold`,
   `mold`). In `--live` mode, the runner parses ELF64 `.comment` sections
   directly in Python 3 with strict bounds checks.
2. **`ElyMalloc` runtime provenance**: `provenance.elymalloc.allocator_active`
   must be `true` and `provenance.elymalloc.mapped_lib` must identify
   `elymalloc`.

Missing, malformed, or fallback provenance fails closed (`verdict: "FAIL"`,
exit code `1`).

## 3. Monotonic Ratchet Policy

`formal/cabi-conformance-ratchet.json` uses schema
`cabi-conformance-ratchet/v1`. Once a suite is measured live on Elysian L1+:

- Update `status` from `PendingLive` to `executed`.
- Raise `min_passed`, `min_pass_rate_pct`, and optionally set `max_failed` to
  the verified floor.
- Never lower an existing floor without an explicit maintainer review and
  root-cause issue.

## 4. Usage

```sh
# Offline dry-run execution plan (zero subprocesses)
python3 scripts/run-upstream-cabi-conformance.py --dry-run --format markdown

# Validate an offline fixture against the ratchet
python3 scripts/run-upstream-cabi-conformance.py \
  --offline-fixture path/to/fixture.json \
  --format json \
  --output path/to/report.json

# Run installed upstream probes on Elysian L1+ (shell=False)
python3 scripts/run-upstream-cabi-conformance.py --live --require-live --format markdown

# Offline unit tests
python3 -W error -B -m unittest -v scripts/test_run_upstream_cabi_conformance.py
```

## 5. Security and Hygiene

- Pure Python 3 standard library only; all live subprocess calls use argv lists
  with `shell=False` and bounded timeouts (`1..=600` seconds).
- Refuses symlinks on `--ratchet`, `--offline-fixture`, and `--output`.
- Atomic `--output` writes via temporary file, `flush()`, `fsync()`, and
  `os.replace()`.
