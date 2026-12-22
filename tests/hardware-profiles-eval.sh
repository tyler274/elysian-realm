#!/usr/bin/env bash
# Dry NixOS module evaluation tests for ThinkPad P16 Gen 2 and Surface X1E80100
# hardware profiles (`DAB-718`, Track 36A.1). Works completely offline using the
# flake-locked nixpkgs input already in the Nix store.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
cd "${REPO_ROOT}"

echo "==> Checking nix syntax and formatting"
nixfmt --check nix/hardware/thinkpad-p16-gen2.nix nix/hardware/surface-x1e80100.nix
nix-instantiate --parse nix/hardware/thinkpad-p16-gen2.nix >/dev/null
nix-instantiate --parse nix/hardware/surface-x1e80100.nix >/dev/null

echo "==> Resolving flake-locked nixpkgs path"
NIXPKGS_PATH="$(nix eval --offline --no-write-lock-file --raw --impure --expr '(builtins.getFlake (toString ./.)).inputs.nixpkgs.outPath')"
echo "    nixpkgs=${NIXPKGS_PATH}"

eval_case() {
  local label="$1"
  local expr="$2"
  local expected="$3"
  local actual
  actual="$(nix eval --offline --no-write-lock-file --json --impure --expr "
    let
      nixpkgsPath = "${NIXPKGS_PATH}";
      evalConfig = import (nixpkgsPath + "/nixos/lib/eval-config.nix");
    in
    ${expr}
  ")"
  if [[ "${actual}" != "${expected}" ]]; then
    echo "FAIL [${label}]: expected ${expected}, got ${actual}" >&2
    exit 1
  fi
  echo "PASS [${label}]: ${actual}"
}

echo "==> 1. ThinkPad P16 Gen 2 (default off)"
eval_case "p16-default-off" \
  '(evalConfig { system = "x86_64-linux"; modules = [ ./nix/hardware/thinkpad-p16-gen2.nix ]; }).config.elysian.workstations.thinkpadP16Gen2.enable' \
  'false'

echo "==> 2. ThinkPad P16 Gen 2 (enabled PRIME offload + bolt + thermald + HiDPI)"
eval_case "p16-enabled" \
  'let c = (evalConfig {
      system = "x86_64-linux";
      modules = [
        ./nix/hardware/thinkpad-p16-gen2.nix
        ({ ... }: {
          system.stateVersion = "25.05";
          elysian.hardware.thinkpadP16Gen2.enable = true;
        })
      ];
    }).config;
  in {
    workstation = c.elysian.workstations.thinkpadP16Gen2.enable;
    primeOffload = c.hardware.nvidia.prime.offload.enable;
    intelBus = c.hardware.nvidia.prime.intelBusId;
    nvidiaBus = c.hardware.nvidia.prime.nvidiaBusId;
    bolt = c.services.hardware.bolt.enable;
    thermald = c.services.thermald.enable;
    ppd = c.services.power-profiles-daemon.enable;
    ozone = c.environment.sessionVariables.NIXOS_OZONE_WL;
    scale = c.environment.sessionVariables.ELYSIAN_DISPLAY_SCALE;
    cudaVkAuto = c.elysian.cudaVulkan.enable;
  }' \
  '{"bolt":true,"cudaVkAuto":false,"intelBus":"PCI:0:2:0","nvidiaBus":"PCI:1:0:0","ozone":"1","ppd":true,"primeOffload":true,"scale":"1.25","thermald":true,"workstation":true}'

echo "==> 3. ThinkPad P16 Gen 2 (cudaBackend=vulkan with stub package enables elysian-cuda-vk)"
eval_case "p16-cuda-vk" \
  'let
    pkgs = import nixpkgsPath { system = "x86_64-linux"; };
    stubPkg = pkgs.runCommand "stub-cuda-vk" {} "mkdir -p $out/lib";
    c = (evalConfig {
      system = "x86_64-linux";
      modules = [
        ./nix/hardware/thinkpad-p16-gen2.nix
        ({ ... }: {
          system.stateVersion = "25.05";
          elysian.hardware.thinkpadP16Gen2 = {
            enable = true;
            cudaBackend = "vulkan";
            cudaVkPackage = stubPkg;
          };
        })
      ];
    }).config;
  in {
    cudaVk = c.elysian.cudaVulkan.enable;
    mode = c.elysian.cudaVulkan.mode;
    lavapipe = c.elysian.cudaVulkan.lavapipeFallback;
  }' \
  '{"cudaVk":true,"lavapipe":true,"mode":"vulkan"}'

echo "==> 4. Surface Pro 11 X1E80100 (default off, aarch64-linux)"
eval_case "surface-default-off" \
  '(evalConfig { system = "aarch64-linux"; modules = [ ./nix/hardware/surface-x1e80100.nix ]; }).config.elysian.workstations.surfaceArm64.enable' \
  'false'

echo "==> 5. Surface Pro 11 X1E80100 (enabled aarch64-linux DTB + ath12k + Freedreno + touch)"
eval_case "surface-enabled" \
  'let c = (evalConfig {
      system = "aarch64-linux";
      modules = [
        ./nix/hardware/surface-x1e80100.nix
        ({ ... }: {
          system.stateVersion = "25.05";
          elysian.hardware.surfaceX1e80100.enable = true;
        })
      ];
    }).config;
  in {
    workstation = c.elysian.workstations.surfaceArm64.enable;
    model = c.elysian.workstations.surfaceArm64.surfaceModel;
    dtb = c.elysian.workstations.surfaceArm64.dtbPath;
    wifi = c.elysian.workstations.surfaceArm64.wifiDriver;
    modem = c.networking.modemmanager.enable;
    bt = c.hardware.bluetooth.enable;
    gfx = c.hardware.graphics.enable;
    libinput = c.services.libinput.enable;
    ppd = c.services.power-profiles-daemon.enable;
    mesa = c.environment.sessionVariables.MESA_LOADER_DRIVER_OVERRIDE;
    scale = c.environment.sessionVariables.ELYSIAN_DISPLAY_SCALE;
    cudaVkAuto = c.elysian.cudaVulkan.enable;
  }' \
  '{"bt":true,"cudaVkAuto":false,"dtb":"qcom/x1e80100-microsoft-denali-oled.dtb","gfx":true,"libinput":true,"mesa":"freedreno","model":"x1e80100-microsoft-denali-oled","modem":true,"ppd":true,"scale":"1.75","wifi":"ath12k","workstation":true}'

echo "==> 6. Surface Pro 11 X1E80100 (with stub elysian-cuda-vk package)"
eval_case "surface-cuda-vk" \
  'let
    pkgs = import nixpkgsPath { system = "aarch64-linux"; };
    stubPkg = pkgs.runCommand "stub-cuda-vk" {} "mkdir -p $out/lib";
    c = (evalConfig {
      system = "aarch64-linux";
      modules = [
        ./nix/hardware/surface-x1e80100.nix
        ({ ... }: {
          system.stateVersion = "25.05";
          elysian.hardware.surfaceX1e80100 = {
            enable = true;
            cudaVkPackage = stubPkg;
          };
        })
      ];
    }).config;
  in {
    cudaVk = c.elysian.cudaVulkan.enable;
    mode = c.elysian.cudaVulkan.mode;
    lavapipe = c.elysian.cudaVulkan.lavapipeFallback;
  }' \
  '{"cudaVk":true,"lavapipe":true,"mode":"vulkan"}'

echo "==> All 6 hardware profile evaluation checks PASSED"
