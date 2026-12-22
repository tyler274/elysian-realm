{
  description = "Unified ElyOS Lean 4 and SMT formal verification toolchain (no elan shims)";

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
          tc = mkToolchain nixpkgs.legacyPackages.${system};
        in
        {
          inherit (tc) lean4;
          default = tc.lean4;
        }
      );

      overlays.default = final: prev: {
        lean4 = (mkToolchain nixpkgs.legacyPackages.${prev.stdenv.hostPlatform.system}).lean4;
      };

      lib = {
        mkLeanPackages = pkgs: (mkToolchain pkgs).packages;
        leanVersion = (mkToolchain nixpkgs.legacyPackages.x86_64-linux).version;
      };

      devShells = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
          tc = mkToolchain pkgs;
        in
        {
          default = pkgs.mkShell {
            packages = tc.packages ++ tc.solvers;
          };
        }
      );
    };
}
