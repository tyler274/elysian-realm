{
  description = "Unified ElyOS formal verification toolchain (Lean 4, SMT, CBMC, Verus, Kani, no elan shims)";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = nixpkgs.lib.genAttrs systems;
      mkToolchain = import ./toolchain.nix;
    in
    {
      packages = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          tc = mkToolchain pkgs;
          full = tc.mkFullFormalPackages { };
        in
        {
          inherit (tc) lean4;
          default = tc.lean4;
        }
        // nixpkgs.lib.optionalAttrs (full.cbmc != null) { inherit (full) cbmc; }
        // nixpkgs.lib.optionalAttrs (full.cadical != null) { inherit (full) cadical; }
        // nixpkgs.lib.optionalAttrs (full.verus != null) { inherit (full) verus; }
        // nixpkgs.lib.optionalAttrs (full.kani != null) { inherit (full) kani; }
        // nixpkgs.lib.optionalAttrs (full.rustNightly != null) { inherit (full) rustNightly; }
      );

      overlays.default = final: prev: {
        lean4 = (mkToolchain nixpkgs.legacyPackages.${prev.stdenv.hostPlatform.system}).lean4;
      };

      lib = {
        mkLeanPackages = pkgs: (mkToolchain pkgs).packages;
        mkFullFormalPackages = pkgs: args: (mkToolchain pkgs).mkFullFormalPackages args;
        formalTargets = (mkToolchain nixpkgs.legacyPackages.x86_64-linux).formalTargets;
        pins = (mkToolchain nixpkgs.legacyPackages.x86_64-linux).pins;
        leanVersion = (mkToolchain nixpkgs.legacyPackages.x86_64-linux).version;
      };

      devShells = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          tc = mkToolchain pkgs;
          full = tc.mkFullFormalPackages { };
        in
        {
          default = pkgs.mkShell {
            packages = tc.packages ++ tc.solvers;
          };
          full = pkgs.mkShell {
            packages = full.packages;
          };
        }
      );
    };
}
