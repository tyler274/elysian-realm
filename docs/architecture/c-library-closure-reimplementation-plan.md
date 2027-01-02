# C-Library Closure Reimplementation Plan (`M67`, Adopt-and-Extend)

- **Ticket**: `DAB-3670` (`M67.1`, Wave 33 `33-CENSUS`)
- **Census tool**: `scripts/audit-c-closures.py` (unit tests: `scripts/test_audit_c_closures.py`)
- **Related static ELF gate**: `cargo run --offline -p xtask -- audit-zero-c-elf` (`DAB-615`, `M7.14`)
- **Policy**: **Adopt-and-extend** audited upstream Rust C-ABI ports before writing bespoke replacements, reserving in-tree clean-room crates for OS subsystems we already own (`M54`, `M55`, `M65`, `M66`).

## 1. Measured Baseline Closure Counts

Snapshot counts recorded during Wave 33 planning:

| Host Closure | Total Store Paths | `.so`-Providing Packages | Share | Per-Package Breakdown |
| --- | ---: | ---: | ---: | --- |
| Cyrene L0 (workstation host) | `5,466` | `1,065` | `19.5%` | Pending live capture via `audit-c-closures.py` |
| Elysian L1 (sub-host VM) | `1,084` | `401` | `37.0%` | Pending live capture via `audit-c-closures.py` |

No fabricated per-package referrer counts or NAR byte sizes are recorded here.
Capture fresh JSON and Markdown rankings read-only on each host before scoping
follow-up replacement batches:

```sh
# Elysian L1 or Cyrene L0 (read-only nix path-info, zero builds)
python3 scripts/audit-c-closures.py \
  --system-path /run/current-system \
  --sort blast-radius \
  --top 50 \
  --format markdown \
  --output /agents/elysian/host/tmp/c-closure-top50.md

# Machine-readable full JSON snapshot (sorted by NAR size)
python3 scripts/audit-c-closures.py \
  --system-path /run/current-system \
  --sort nar-size \
  --top 2000 \
  --format json \
  --output /agents/elysian/host/tmp/c-closure-full.json
```

## 2. Adopt-and-Extend Strategy Matrix (`M67.2`-`M67.5`)

Replace the highest-blast-radius `.so` families first, prioritizing upstream
Rust projects that already ship or track C-ABI drop-ins and formal/fuzzing
coverage:

| Milestone | Ticket | Target Shared Libraries | Strategy | Upstream / In-Tree Port |
| --- | --- | --- | --- | --- |
| `M67.2` | `DAB-3671` | `libz.so.1` | Adopt and extend | Trifecta Tech Foundation `zlib-rs` (`libz-rs-sys-cdylib`) |
| `M67.2` | `DAB-3671` | `libbz2.so.1` | Adopt and extend | Trifecta Tech Foundation `libbzip2-rs` |
| `M67.2` | `DAB-3671` | `libzstd.so.*`, `liblzma.so.*`, `libbrotli*.so.*` | Adopt and extend | `ruzstd`, `lzma-rs`, `rust-brotli` C-ABI shims |
| `M67.3` | `DAB-3672` | `libssl.so.3`, `libcrypto.so.3` | Adopt and extend | `rustls/rustls-openssl-compat` (`rustls-libssl`, ISRG/Prossimo) + `zebra-rs/rustyssl` + RustCrypto |
| `M67.4` | `DAB-3673` | `libxml2.so.*`, `libexpat.so.*` | Adopt and extend | `quick-xml`, `roxmltree` C-ABI shims |
| `M67.4` | `DAB-3673` | `libdbus-1.so.*` | Adopt and extend | `zbus` |
| `M67.4` | `DAB-3673` | `libblkid.so.*`, `libuuid.so.*`, `libmount.so.*` | Adopt and extend | `util-linux` pure-Rust shims (`blkid`/`uuid`/`mount`) |
| `M67.4` | `DAB-3673` | `libpam.so.*`, auth/sudo/time tools | Adopt and extend | `sudo-rs` + `elysian-systemd-nss-pam` + `ntpd-rs` |
| `M67.5` | `DAB-3674` | `libfreetype.so.*`, `libfontconfig.so.*` | Adopt and extend | `fontations` (`skrifa` / `read-fonts`) |
| `M67.5` | `DAB-3674` | `libharfbuzz.so.*` | Adopt and extend | `harfrust` |
| `M67.5` | `DAB-3674` | `libdav1d.so.*`, `libavif.so.*` | Adopt and extend | `rav1d` |
| `M67.5` | `DAB-3674` | `libjpeg.so.*`, `libpng*.so.*` | Adopt and extend | `zune-jpeg`, `png` crate C-ABI shims |
| `M67.5` | `DAB-3674` | `libxkbcommon.so.*`, `libwayland-*.so.*` | Adopt and extend / In-tree | `elysian-wayland-core` / `xkbcommon-rs` |
| `M54` | `DAB-3660` | `libpipewire-0.3.so.*`, `libjack.so.*` | In-tree build | `elysian-libpipewire-abi`, `elysian-libjack-abi` |
| `M55` | `DAB-3662` | `libsystemd.so.*` | In-tree build | `elysian-libsystemd-abi` |
| `M66` | `DAB-3666` | `libwayland-client.so.*`, `libwayland-server.so.*` | In-tree build | `elysian-wayland-core` |

## 3. Acceptance Gates Before Replacing Any Library in NixOS Closures

1. **ABI & symbol parity**: export table, ELF `SONAME`, and version script match the upstream C library under symbol-diff checks (matching the `libpipewire-0.3.map` / `libsystemd.map` pattern).
2. **Differential oracle**: automated test suite passes against the reference C library on valid, boundary, and malformed inputs with fail-closed error handling.
3. **Zero-C verification**: confirm clean ELF linkage with `cargo run --offline -p xtask -- audit-zero-c-elf` where static Rust binaries are expected, and confirm `check-zero-c-deps.py` stays green for workspace crates.
4. **Opt-in rollout**: gate every NixOS overlay behind an opt-in module flag (`enable = false` default) and verify both Cyrene L0 and Elysian L1 closures shrink in a follow-up `audit-c-closures.py` diff before flipping defaults.
5. **Security & formal hygiene**: no unverified cryptographic reimplementations; OpenSSL compatibility work (`M67.3`) builds strictly on `rustls-openssl-compat` / `rustyssl` / RustCrypto primitives with zero custom TLS state machines.

## 4. Open Next Steps

- Run `scripts/audit-c-closures.py --system-path /run/current-system` on Elysian L1 (`1,084` paths / `401` `.so` pkgs) and Cyrene L0 (`5,466` paths / `1,065` `.so` pkgs) to populate the ranked unmapped `.so` backlog.
- Execute Wave 34 tracks: `M67.2` (`DAB-3671` compression), `M67.3` (`DAB-3672` OpenSSL compat), `M67.4` (`DAB-3673` XML/D-Bus/`util-linux`), and `M67.5` (`DAB-3674` desktop/media/Wayland).
