# Vulkan 1.4 / VK_KHR_cooperative_matrix & wgpu/Burn/CubeCL GPU oracle
# (`.#elysian-gpu-vulkan-oracle`, DAB-623).
{
  lib,
  pkgs,
  elysianFirecracker,
}:

let
  pyLib = pkgs.runCommand "elysian-gpu-vulkan-oracle-pylib" { } ''
    mkdir -p $out
    cp ${./elysian_gpu_vulkan_oracle.py} $out/elysian_gpu_vulkan_oracle.py
  '';

  runner = pkgs.writeShellScriptBin "elysian-gpu-vulkan-oracle" ''
    export PATH="${
      lib.makeBinPath [
        elysianFirecracker
        pkgs.python3
        pkgs.coreutils
      ]
    }:$PATH"
    export ELYSIAN_FC_RUNNER="''${ELYSIAN_FC_RUNNER:-${elysianFirecracker}/bin/elysian-firecracker}"
    exec ${pkgs.python3}/bin/python3 -B ${pyLib}/elysian_gpu_vulkan_oracle.py "$@"
  '';
in
{
  elysian-gpu-vulkan-oracle = runner;
  elysian-gpu-vulkan-oracle-pylib = pyLib;
}
