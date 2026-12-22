# Single source of truth for the ElyOS Lean 4 formal verification toolchain.
# Intentionally excludes `pkgs.elan` so shim scripts never shadow `lean`,
# `lake`, `leanchecker`, `leanexport`, or `cadical` in offline/sandboxed shells.
pkgs: {
  lean4 = pkgs.lean4;
  packages = [
    pkgs.lean4
    pkgs.jq
  ];
  solvers = [
    pkgs.z3
    pkgs.cvc5
  ];
  version = pkgs.lean4.version;
}
