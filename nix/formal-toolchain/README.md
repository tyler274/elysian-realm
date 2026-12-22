# Unified ElyOS Formal Verification Toolchain

This standalone sub-flake pins a single `nixpkgs` revision for Lean 4 and SMT solvers across all five ElyOS repositories (`elysian-realm`, `Elysia`, `PhiLia093`, `ElyLD`, and `ElyMalloc`). It has zero dependency on any ElyOS repository flake.

## Why No `elan`

`pkgs.elan` is intentionally excluded from `toolchain.nix`. `elan` installs wrapper shims on `PATH` that shadow `lean`, `lake`, `leanchecker`, `leanexport`, and `cadical` and attempt network downloads in offline or sandboxed Nix builds.

## Outputs

- `packages.<system>.lean4` and `packages.<system>.default` (`x86_64-linux`, `aarch64-linux`)
- `overlays.default` (pins `final.lean4` to this sub-flake's locked Lean 4 release)
- `lib.mkLeanPackages` (returns the Lean 4 package list for a caller's `pkgs` set, excluding `elan`)
- `lib.leanVersion` (the pinned Lean 4 version string, currently `4.35.0`)
- `devShells.<system>.default` (`lean4`, `z3`, and `cvc5`)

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

Alternatively, apply `elyos-formal.overlays.default` to pin `pkgs.lean4` across an existing `mkShell` or package set without modifying individual package lists.

## Upgrading Lean 4 Across All 5 Repositories

1. Run `nix flake update` inside `nix/formal-toolchain/` once `nixpkgs` advances (for example, to Lean `4.37.1+`).
2. Verify `nix eval --raw .#lib.leanVersion` and the `devShell` check inside `nix/formal-toolchain/`.
3. Merge the lockfile update here, then bump the `elyos-formal` input in `Elysia`, `PhiLia093`, `ElyLD`, and `ElyMalloc`.
