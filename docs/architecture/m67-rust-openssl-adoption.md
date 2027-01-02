# M67.3 Rust OpenSSL-Compatible Adoption Plan (`DAB-3672`)

- **Ticket**: `DAB-3672` (`M67.3`, Wave 34 Track `34A`)
- **Parent census**: `docs/architecture/c-library-closure-reimplementation-plan.md` (`DAB-3670`, `M67.1`)
- **NixOS module**: `nix/modules/elysian-rust-openssl.nix`
- **Symbol auditor**: `scripts/audit-openssl-symbols.py` (unit tests: `scripts/test_audit_openssl_symbols.py`)
- **Policy**: **Adopt-and-extend** audited upstream Rust TLS/crypto C-ABI libraries. No custom TLS state machines or unverified cryptographic primitives are introduced in this repository.

## 1. Context & Baseline

Baseline host closure counts recorded in
`docs/architecture/c-library-closure-reimplementation-plan.md`:

| Host Closure | Total Store Paths | `.so`-Providing Packages | Share | OpenSSL Symbol Demand |
| --- | ---: | ---: | ---: | --- |
| Cyrene L0 (workstation host) | `5,466` | `1,065` | `19.5%` | `PendingLive` |
| Elysian L1 (sub-host VM) | `1,084` | `401` | `37.0%` | `PendingLive` |

Per-package `libssl.so.3` / `libcrypto.so.3` / `libpam.so.0` / `libcrypt.so.2`
symbol counts and closure savings remain `PendingLive` until captured on each
host with `scripts/audit-c-closures.py` and `scripts/audit-openssl-symbols.py`.

## 2. Backend Options (Adopt-and-Extend)

| Option Value | Upstream Project | Target SONAMEs | Notes |
| --- | --- | --- | --- |
| `rustls-openssl-compat` (default) | ISRG/Prossimo `rustls/rustls-openssl-compat` (`rustls-libssl`) | `libssl.so.3` | TLS compatibility surface backed by `rustls`; `libcrypto.so.3` requires explicit `libcryptoPackage` when needed. |
| `rustyssl` | `zebra-rs/rustyssl` | `libssl.so.3`, `libcrypto.so.3` | Targets both TLS and crypto surfaces; requires both `libsslPackage` and `libcryptoPackage`. |

Staged authentication and password-hashing hooks are kept separate from TLS
backends so they can be verified independently:

- `enableLibpamHook` / `libpamPackage`: stages `libpam.so.0` (targeting `sudo-rs` / `elysian-systemd-nss-pam` integration).
- `enableLibcryptHook` / `libcryptPackage`: stages `libcrypt.so.2` (targeting a RustCrypto-backed drop-in).

## 3. NixOS Module (`nix/modules/elysian-rust-openssl.nix`)

The module defaults to `enable = false` so importing it has zero side effects.
When enabled:

1. **No global `prev.openssl` mutation**: registers a scoped
   `pkgs.elysianRustOpenssl` overlay namespace via `lib.mkAfter` rather than
   overriding `prev.openssl`, avoiding accidental world rebuilds.
2. **Hardened path validation (`isSafeAbsPath`)**: rejects relative paths,
   `..`, `//`, `/./`, trailing `/`, non-`[A-Za-z0-9_./-]` characters, and
   case-insensitive segment-boundary matches under `/dev`, `/etc`, `/boot`,
   `/proc`, `/sys`, `/rpool`, `/var/lib/sbctl`, `/tmp`, `/var/tmp`, `/home`,
   `/root`, and `/nix/store`.
3. **Manifest & environment**: writes `/etc/elysian-rust-openssl/manifest.json`
   and exports `ELYSIAN_RUST_OPENSSL_BACKEND` and `ELYSIAN_RUST_OPENSSL_LIB_DIR`
   (plus `ELYSIAN_RUST_OPENSSL_MANIFEST` when `symbolManifestPath` is set).
   `LD_LIBRARY_PATH` is untouched unless `allowMutableLibraryPath = true` is
   opted in explicitly for staged testing.
4. **Target allowlist**: `targetPackages` entries must match `[A-Za-z0-9._-]+`.

## 4. Symbol-Demand Audit Workflow (`scripts/audit-openssl-symbols.py`)

`scripts/audit-openssl-symbols.py` is pure Python 3 stdlib with zero external
subprocesses (`readelf`/`nm` not required). It parses little-endian ELF64
headers, `PT_DYNAMIC` `DT_NEEDED` entries, `SHT_DYNSYM`, `SHT_GNU_VERSYM`, and
`SHT_GNU_VERNEED` directly, rejecting symlinks, non-regular files, truncated
tables, and oversized inputs:

```sh
# Direct ELF64 scan (read-only)
python3 scripts/audit-openssl-symbols.py \
  --elf /path/to/binary \
  --backend both \
  --format markdown \
  --fail-on-deprecated \
  --output /agents/elysian/host/tmp/openssl-demand.md

# Offline JSON fixture aggregation
python3 scripts/audit-openssl-symbols.py \
  --json-input /path/to/fixture.json \
  --format json
```

Exit codes: `0` success, `1` input/validation error, `2` deprecated symbol
surface (`ENGINE_*`, `SSLv2*`, `SSLv3*`, `MD5_*`, `DES_*`, `RC4_*`) detected
with `--fail-on-deprecated`.

## 5. Rollout & Verification Gates

| Gate | Status | Evidence Needed |
| --- | --- | --- |
| Opt-in module & pure `nix eval` matrix | Complete (Wave 34 `34A`) | `nix-instantiate --parse`, `nixfmt --check`, pure `nix eval --offline --impure` |
| Pure-Python ELF64 symbol auditor & tests | Complete (Wave 34 `34A`) | `python3 -W error -B -m unittest scripts/test_audit_openssl_symbols.py` |
| Live host `OPENSSL_3*` demand capture | `PendingLive` | Run `audit-openssl-symbols.py` against Cyrene L0 and Elysian L1 closures |
| Differential TLS & ABI parity test | `PendingLive` | Test selected backend (`rustls-openssl-compat` or `rustyssl`) against stock `openssl` 3.x |
| Staged per-package overlay cutover | `PendingLive` | Opt-in allowlist validation before any default flip |
