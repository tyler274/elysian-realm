# M67.3 Rust OpenSSL-Compatible Adoption Plan (`DAB-3672`)

- **Ticket**: `DAB-3672` (`M67.3`, Wave 34 Track `34A` + Wave 37 Track `37I`)
- **Parent census**: `docs/architecture/c-library-closure-reimplementation-plan.md` (`DAB-3670`, `M67.1`)
- **ABI contract crate**: `crates/compat/elysian-openssl-abi/` (`#![forbid(unsafe_code)]`, zero external deps, Lean 4 + Kani)
- **NixOS module**: `nix/modules/elysian-rust-openssl.nix`
- **Symbol auditor**: `cargo run --offline -p xtask -- audit-openssl-symbols` (`crates/xtask/src/batch9.rs`)
- **Policy**: **Adopt-and-extend** audited upstream Rust TLS/crypto C-ABI libraries. No custom TLS state machines or unverified cryptographic primitives are introduced in this repository.

## 1. Context & Measured Live `534`-Symbol Census

Baseline host closure counts recorded in
`docs/architecture/c-library-closure-reimplementation-plan.md` paired with the
live read-only ELF64 demand census captured with
`scripts/audit-openssl-symbols.py` (`elysian-m67-openssl-live-census/v1`,
`/agents/elysian/host/tmp/m67-openssl-symbol-census.json`):

| Host Closure | Total Store Paths | `.so`-Providing Packages | ELF64 Binaries Scanned | Unique Symbols | `libssl.so.3` | `libcrypto.so.3` | `libpam.so.0` | `libcrypt.so.2` | Deprecated |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Cyrene L0 (workstation host) | `5,466` | `1,065` | `79` | `534` | `125` | `407` | `2` | `0` | `14` |
| Elysian L1 (sub-host VM) | `1,084` | `401` | `29` | `534` | `125` | `407` | `2` | `0` | `14` |

Both host snapshots require the exact same union of `534` unique dynamic
symbols across `libssl.so.3`, `libcrypto.so.3`, and `libpam.so.0` (top binaries:
`libcurl.so.4.8.0` at `242` symbols, `_ssl.cpython-314-x86_64-linux-gnu.so` at
`204` symbols).

### 1.1 Measured `OPENSSL_3.*` & `LIBPAM_1.0` Version Demand

| SONAME | Version Node | Unique Symbols | Non-`3.0.0` Symbols |
| --- | --- | ---: | --- |
| `libssl.so.3` | `OPENSSL_3.0.0` | `122` | (base) |
| `libssl.so.3` | `OPENSSL_3.2.0` | `1` | `SSL_get0_group_name` |
| `libssl.so.3` | `OPENSSL_3.3.0` | `1` | `SSL_SESSION_get_time_ex` |
| `libssl.so.3` | `OPENSSL_3.5.0` | `1` | `SSL_set_quic_tls_early_data_enabled` |
| `libcrypto.so.3` | `OPENSSL_3.0.0` | `405` | (base) |
| `libcrypto.so.3` | `OPENSSL_3.3.0` | `1` | `X509_STORE_get1_objects` |
| `libcrypto.so.3` | `OPENSSL_3.4.0` | `1` | `EVP_MD_CTX_get_size_ex` |
| `libpam.so.0` | `LIBPAM_1.0` | `2` | `pam_getenv`, `pam_putenv` |

### 1.2 Measured Symbol Family Coverage Registry

| Family Prefix | Unique Symbols | Primary SONAME | Primary Adopt-and-Extend Route | Fallback Route |
| --- | ---: | --- | --- | --- |
| `SSL_` | `121` | `libssl.so.3` | `rustls-openssl-compat` | `rustyssl` |
| `TLS_` | `3` | `libssl.so.3` | `rustls-openssl-compat` | `rustyssl` |
| `EVP_` | `84` | `libcrypto.so.3` | `rustyssl` | RustCrypto |
| `X509_` | `63` | `libcrypto.so.3` | `rustyssl` | RustCrypto |
| `BIO_` | `29` | `libcrypto.so.3` | `rustyssl` | RustCrypto |
| `EC_` | `27` | `libcrypto.so.3` | `rustyssl` | RustCrypto |
| `BN_` | `20` | `libcrypto.so.3` | `rustyssl` | RustCrypto |
| `UI_` | `15` | `libcrypto.so.3` | `rustyssl` | RustCrypto |
| `OSSL_` | `14` | `libcrypto.so.3` | `rustyssl` | RustCrypto |
| `ERR_` | `12` | `libcrypto.so.3` | `rustyssl` | RustCrypto |
| `OCSP_` | `12` | `libcrypto.so.3` | `rustyssl` | RustCrypto |
| `PEM_` | `10` | `libcrypto.so.3` | `rustyssl` | RustCrypto |
| `RSA_` | `10` | `libcrypto.so.3` | `rustyssl` | RustCrypto |

### 1.3 Deprecated Legacy Symbols (`14`, Fail-Closed Policy)

All `14` deprecated symbols observed in both L0 and L1 are tagged
`OPENSSL_3.0.0` under `libcrypto.so.3` and fail closed under
`DeprecationPolicy::FailClosedReject` in `elysian-openssl-abi`:

- `ENGINE_*` (`11`): `ENGINE_by_id`, `ENGINE_ctrl`, `ENGINE_ctrl_cmd`,
  `ENGINE_finish`, `ENGINE_free`, `ENGINE_get_first`, `ENGINE_get_id`,
  `ENGINE_get_next`, `ENGINE_init`, `ENGINE_load_private_key`,
  `ENGINE_set_default`
- `MD5_*` (`3`): `MD5_Final`, `MD5_Init`, `MD5_Update`

## 2. Backend Options (Adopt-and-Extend)

| Option Value | Upstream Project | Target SONAMEs | Notes |
| --- | --- | --- | --- |
| `rustls-openssl-compat` (default) | ISRG/Prossimo `rustls/rustls-openssl-compat` (`rustls-libssl`) | `libssl.so.3` | Covers `libssl.so.3` (`125` symbols); `libcrypto.so.3` (`407` symbols) requires explicit `libcryptoPackage` when needed. |
| `rustyssl` | `zebra-rs/rustyssl` | `libssl.so.3`, `libcrypto.so.3` | Targets both TLS (`125`) and crypto (`407`) surfaces; requires both `libsslPackage` and `libcryptoPackage`. |

Staged authentication and password-hashing hooks are kept separate from TLS
backends so they can be verified independently:

- `enableLibpamHook` / `libpamPackage`: stages `libpam.so.0` (targeting `sudo-rs` / `elysian-systemd-nss-pam` integration).
- `enableLibcryptHook` / `libcryptPackage`: stages `libcrypt.so.2` (targeting a RustCrypto-backed drop-in).

## 3. ABI Contract Crate (`crates/compat/elysian-openssl-abi/`)

Zero-dependency, `#![forbid(unsafe_code)]`, `#![warn(missing_docs)]` crate
modeling the measured M67.3 surface without implementing custom crypto or TLS
wire protocols:

- `version`: `OpensslVersion` (`V3_0_0`, `V3_2_0`, `V3_3_0`, `V3_4_0`, `V3_5_0`), `LIBSSL_VERSION_GRAPH`, `LIBCRYPTO_VERSION_GRAPH`, GNU linker version-script generator & validator (`local: *;`).
- `registry`: `LIVE_CENSUS_FAMILIES` (`13` families), `DEPRECATED_LEGACY_SYMBOLS` (`14` entries), and `resolve_symbol_route` with fail-closed legacy rejection.
- `err`: fixed-size heap-free `ErrRing` (`ERR_RING_CAPACITY = 64`) with `pack_error_code`/`unpack_error_lib`/`unpack_error_reason` and saturating eviction tracking.
- `bio`: bounded `BioMemBuf` (`BIO_MAX_BUFFER_BYTES = 65536`) modeling `BIO_s_mem` read/write/peek/EOF/close/reset semantics.
- `tls`: `SslContextConfig` (default `TLS 1.2..=1.3`, AEAD suites only, `verify_peer = true`), `SslSession`, SNI validation, and ALPN wire encoding/decoding.
- `proofs/lean/ElysianOpensslAbi.lean`: Core-only Lean 4 proof (zero `sorry`, zero custom axioms) proving `125 + 407 + 2 = 534` and positive bounds.
- `src/kani_proofs.rs`: `5` zero-`kani::assume` CBMC proof harnesses.

## 4. NixOS Module (`nix/modules/elysian-rust-openssl.nix`)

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

## 5. Symbol-Demand Audit Workflow (`xtask audit-openssl-symbols`)

`xtask audit-openssl-symbols` (`crates/xtask/src/batch9.rs`) is pure safe Rust
with zero external subprocesses (`readelf`/`nm` not required). It parses
little-endian ELF64 headers, `PT_DYNAMIC` `DT_NEEDED` entries, `SHT_DYNSYM`,
`SHT_GNU_VERSYM`, and `SHT_GNU_VERNEED` directly, rejecting symlinks,
non-regular files, truncated tables, and oversized inputs:

```sh
# Direct ELF64 scan (read-only)
cargo run --offline -p xtask -- audit-openssl-symbols \
  --elf /path/to/binary \
  --backend both \
  --format markdown \
  --fail-on-deprecated \
  --output /agents/elysian/host/tmp/openssl-demand.md

# Offline JSON fixture aggregation
cargo run --offline -p xtask -- audit-openssl-symbols \
  --json-input /path/to/fixture.json \
  --format json
```

Exit codes: `0` success, `1` input/validation error, `2` deprecated symbol
surface (`ENGINE_*`, `SSLv2*`, `SSLv3*`, `MD5_*`, `DES_*`, `RC4_*`) detected
with `--fail-on-deprecated`.

## 6. Rollout & Verification Gates

| Gate | Status | Evidence |
| --- | --- | --- |
| Opt-in module & pure `nix eval` matrix | Complete (Wave 34 `34A`, `#523`) | Merged `f9373a73` |
| Pure-Python ELF64 symbol auditor & tests | Complete (Wave 34 `34A`, `#523`) | Merged `f9373a73` |
| Live host `OPENSSL_3*` demand capture (L0 + L1) | Complete (measured) | `m67-openssl-symbol-census.json` (`79` L0 / `29` L1 binaries, `534` unique symbols) |
| `elysian-openssl-abi` contract crate, Lean 4 & Kani | Complete (Wave 37 `37I`) | CI build/clippy/test/Kani/Lean pending |
| Differential TLS & ABI parity test | `PendingLive` | Test selected backend (`rustls-openssl-compat` or `rustyssl`) against stock `openssl` 3.x |
| Staged per-package overlay cutover | `PendingLive` | Opt-in allowlist validation before any default flip |
