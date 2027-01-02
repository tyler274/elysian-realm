# M67.4 Core Libraries Adopt-and-Extend Adoption Plan (`DAB-3673`)

- **Ticket**: `DAB-3673` (`M67.4`, Wave 34 Track `34C`)
- **NixOS module**: `nix/modules/elysian-rust-corelibs.nix` (`elysian.rustCorelibs`, `enable = false` default)
- **Symbol auditor**: `cargo run --offline -p xtask -- audit-corelibs-symbols` (`crates/xtask/src/batch6.rs`)
- **Parent plan**: `docs/architecture/c-library-closure-reimplementation-plan.md` (`M67.1`, `DAB-3670`)

## 1. Scope & Upstream Port Mapping

| SONAME | Family | Adopt-and-Extend Port | Nix Option | Live Closure Status |
| --- | --- | --- | --- | --- |
| `libxml2.so.16` | XML | `quick-xml` / `roxmltree` C-ABI shim | `elysian.rustCorelibs.xml.enableLibxml2` | `PendingLive` |
| `libexpat.so.1` | XML | `quick-xml` C-ABI shim | `elysian.rustCorelibs.xml.enableExpat` | `PendingLive` |
| `libdbus-1.so.3` | D-Bus | `zbus` (default) or `dbus-broker` | `elysian.rustCorelibs.dbus.{enable,backend}` | `PendingLive` |
| `libblkid.so.1` | `util-linux` | `util-linux` pure-Rust `blkid` shim | `elysian.rustCorelibs.utilLinux.enableBlkid` | `PendingLive` |
| `libuuid.so.1` | `util-linux` | `uuid` crate C-ABI shim | `elysian.rustCorelibs.utilLinux.enableUuid` | `PendingLive` |
| `libmount.so.1` | `util-linux` | `util-linux` pure-Rust `mount` shim | `elysian.rustCorelibs.utilLinux.enableMount` | `PendingLive` |

No fabricated symbol counts, closure sizes, or runtime benchmark timings are recorded here. All six targets remain `PendingLive` until measured on Cyrene L0 and Elysian L1 via `cargo run --offline -p xtask -- audit-corelibs-symbols`.

## 2. Opt-In NixOS Module (`elysian.rustCorelibs`)

- Defaults to `enable = false` so importing the module is a zero-side-effect no-op.
- Each target SONAME is independently gated (`enableLibxml2`, `enableExpat`, `dbus.enable`, `enableBlkid`, `enableUuid`, `enableMount`) and requires an explicit non-null derivation via NixOS assertions.
- `overlayLibDir` (default `/run/elysian-rust-corelibs/lib`) and `reportPath` (default `/var/lib/elysian-rust-corelibs/symbols.json`) are validated with `isSafeAbsPath`, denying `/nix/store`, `/tmp`, `/var/tmp`, `/home`, `/root`, `/dev`, `/etc`, `/boot`, `/proc`, `/sys`, `/rpool`, `/var/lib/sbctl`, trailing `/`, and path traversal (`..`, `//`, `/./`, `/.`).
- Zero IFD: the module performs no `builtins.readFile` on derivation outputs and compiles no Rust crates during evaluation.

## 3. Running the Symbol-Demand Auditor

```sh
# Offline JSON fixture audit (pure safe Rust, zero external binaries)
cargo run --offline -p xtask -- audit-corelibs-symbols \
  --json-input /agents/elysian/host/tmp/corelibs-fixture.json \
  --format markdown

# Live read-only ELF inspection (argv-only readelf + nm)
cargo run --offline -p xtask -- audit-corelibs-symbols \
  --elf /run/current-system/sw/bin/mount \
  --format json \
  --output /agents/elysian/host/tmp/corelibs-symbols.json
```

## 4. Acceptance Gates Before Flipping Any Default

1. **Exact symbol & version parity**: `missing_symbols == []` (`10000` bps) on live `xtask audit-corelibs-symbols` captures for Cyrene L0 and Elysian L1 consumers.
2. **Differential oracle testing**: XML (entities, DTD rejection, malformed UTF-8, nesting bounds), D-Bus (wire framing, auth, fd limits), and `util-linux` (UUIDv4/v7, probe bounds, mount options) match reference behavior and fail closed on malformed inputs.
3. **Zero-C & closure verification**: confirm shrinkage via `scripts/audit-c-closures.py` and clean static Rust ELFs via `cargo run --offline -p xtask -- audit-zero-c-elf`.
4. **Opt-in rollout**: validate on Elysian L1 before considering Cyrene L0 defaults.
