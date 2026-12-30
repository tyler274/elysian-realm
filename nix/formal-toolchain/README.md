# Unified ElyOS Formal Verification Toolchain

This standalone sub-flake pins a single `nixpkgs` revision for Lean 4, SMT solvers, CBMC, and Verus across all five ElyOS repositories (`elysian-realm`, `Elysia`, `PhiLia093`, `ElyLD`, and `ElyMalloc`). It has zero dependency on any ElyOS repository flake and avoids Import-From-Derivation (IFD).

## Why No `elan`

`pkgs.elan` is intentionally excluded from `toolchain.nix`. `elan` installs wrapper shims on `PATH` that shadow `lean`, `lake`, `leanchecker`, `leanexport`, and `cadical` and attempt network downloads in offline or sandboxed Nix builds.

## Outputs

- `packages.<system>.lean4` and `packages.<system>.default` (`x86_64-linux`, `aarch64-linux`)
- `packages.<system>.cbmc` (`6.11.0`, from locked `nixpkgs`)
- `packages.<system>.cadical` (`3.0.1`, from locked `nixpkgs`)
- `packages.x86_64-linux.verus` (`0.2026.12.13.c2ee748`, pinned release archive patched via `autoPatchelfHook` so no `nix-ld` is required)
- `packages.x86_64-linux.kani` (`0.68.0`, pinned release bundle paired with `nightly-2026-08-21`)
- `packages.x86_64-linux.rustNightly` (`nightly-2026-08-21`, `rustc`, `cargo`, `miri`, `rust-src`, `rustfmt`, `clippy`, `llvm-tools`, plus host and bare-metal `rust-std` targets)
- `overlays.default` (pins `final.lean4` to this sub-flake's locked Lean 4 release)
- `lib.mkLeanPackages` (returns `[ pkgs.lean4 pkgs.jq ]` for a caller's `pkgs` set, excluding `elan`)
- `lib.mkFullFormalPackages` (zero-IFD builder returning Lean 4, `z3`, `cvc5`, `cadical`, `cbmc`, `verus`, `kani`, `rustNightly`, optional `pkgs.miri`, and `targets` / `pins` metadata)
- `lib.formalTargets` (bare-metal target triples used by formal and kernel checks: `x86_64-unknown-none`, `aarch64-unknown-none-softfloat`, `riscv64gc-unknown-none-elf`, `x86_64-unknown-uefi`, `aarch64-unknown-uefi`)
- `lib.pins` (structured version and hash metadata for all tools)
- `lib.leanVersion` (the pinned Lean 4 version string, currently `4.35.0`)
- `devShells.<system>.default` (`lean4`, `jq`, `z3`, and `cvc5`)
- `devShells.<system>.full` (output of `mkFullFormalPackages { }`)

## Pinned Versions & Zero-IFD Inputs

| Tool | Pinned Version | Default Source |
| --- | --- | --- |
| Lean 4 | `4.35.0` | locked `nixpkgs` (`pkgs.lean4`) |
| Z3 | `5.4.1` | locked `nixpkgs` (`pkgs.z3`) |
| CVC5 | `1.4.2` | locked `nixpkgs` (`pkgs.cvc5`) |
| CBMC | `6.11.0` | locked `nixpkgs` (`pkgs.cbmc`) |
| CaDiCaL | `3.0.1` | locked `nixpkgs` (`pkgs.cadical`) |
| Verus | `0.2026.12.13.c2ee748` | pinned `fetchurl` (`sha256-iavKs9fChBTD9rikOOZ6XR9F1EMuZ6b1ZRML5g126GU=`, `x86_64-linux`); `autoPatchelfHook` ignores `librustc_driver-*.so` and `libstd-*.so`, which come from the paired Rust `1.100.1-x86_64-unknown-linux-gnu` toolchain (`verusRustLibDir`) |
| Kani | `0.68.0` (`nightly-2026-08-21`) | pinned `fetchurl` (`sha256-MuK0hNc+3gu/ZKLPCHnEJZQiSX2K7E7mfUSN6a54Q9M=`, `x86_64-linux`); wrapped with `KANI_HOME`, `RUST_SYSROOT`, solver `PATH`, and `LD_LIBRARY_PATH` pointing at `rustNightly/lib` |
| Nightly Rust / Miri / bare-metal `rust-std` | `nightly-2026-08-21-x86_64-unknown-linux-gnu` (`1.100.0-nightly 8925ea358 2026-08-20`) | pinned `fetchurl` tarballs verified against `channel-rust-nightly.toml` (`sha256-PDDMZVp1SdCzABXNAy+Unocj2lrQOfZy0EUgu66k520=`); includes `rustc`, `cargo`, `miri`, `rust-src`, `rustfmt`, `clippy`, `llvm-tools`, and host + 5 bare-metal `rust-std` targets (`x86_64-linux`) |

Call `mkFullFormalPackages` with no overrides for the pinned zero-IFD set, or supply optional `verusRustLibDir`, `kaniBundle`, `kaniBundleSrc`, `kaniCliPkg`, or `rustNightly` overrides:

```nix
let
  full = elyos-formal.lib.mkFullFormalPackages pkgs {
    verusRustLibDir = "${rustVerusToolchain}/lib";
  };
in
full.packages
```

## Consuming in Other Repositories

Add this sub-flake as an input in a consumer `flake.nix`:

```nix
{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    elyos-formal.url = "github:tyler274/elysian-realm?dir=nix/formal-toolchain";
  };

  outputs = { self, nixpkgs, elyos-formal }:
    let
      system = "x86_64-linux";
      pkgs = nixpkgs.legacyPackages.${system};
    in {
      devShells.${system}.default = pkgs.mkShell {
        packages = [
          elyos-formal.packages.${system}.lean4
        ];
      };
    };
}
```

Alternatively, apply `elyos-formal.overlays.default` to pin `pkgs.lean4` across an existing `mkShell` or package set without modifying individual package lists, or call `elyos-formal.lib.mkFullFormalPackages pkgs { }` for the expanded formal set.

## Upgrading Lean 4 Across All 5 Repositories

1. Run `nix flake update` inside `nix/formal-toolchain/` once `nixpkgs` advances (for example, to Lean `4.37.1+`).
2. Verify `nix eval --raw .#lib.leanVersion` and the `devShell` check inside `nix/formal-toolchain/`.
3. Merge the lockfile update here, then bump the `elyos-formal` input in `Elysia`, `PhiLia093`, `ElyLD`, and `ElyMalloc`.
