{ lib, python3, writeShellScriptBin }:

let
  script = ./installer_ux_vm.py;
in
writeShellScriptBin "elysia-installer-ux-vm" ''
  exec ${python3}/bin/python3 ${script} "$@"
''
