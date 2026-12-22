# Live multi-worktree Cargo CAS + CoW seeding + MCP/LSP E2E harness.
{ pkgs }:
pkgs.writeShellScriptBin "elynix-cargo-cas-e2e" ''
  exec ${pkgs.python3}/bin/python3 -B ${./run_e2e.py} "$@"
''
