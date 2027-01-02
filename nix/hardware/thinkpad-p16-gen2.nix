# Declarative hardware profile for Lenovo ThinkPad P16 Gen 2 (SKU 21FA002TUS).
# Composes the workstation base profile with hybrid PRIME offload, optional
# elysian-cuda-vk Vulkan fallback, thermal/power tuning, Thunderbolt/USB4,
# and HiDPI Wayland defaults. Opt-in (`enable = false` by default).
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.elysian.hardware.thinkpadP16Gen2;
  isSafeScale = s: builtins.match "[0-9]+(\\.[0-9]+)?" s != null;
in
{
  imports = [
    ../profiles/workstations/thinkpad-p16-gen2
    ../modules/cuda-vulkan.nix
  ];

  options.elysian.hardware.thinkpadP16Gen2 = {
    enable = lib.mkEnableOption "Lenovo ThinkPad P16 Gen 2 (21FA002TUS) full hardware profile";

    primeMode = lib.mkOption {
      type = lib.types.enum [
        "offload"
        "sync"
      ];
      default = "offload";
      description = "Hybrid Intel UHD (Raptor Lake) + NVIDIA RTX Ada PRIME mode.";
    };

    cudaBackend = lib.mkOption {
      type = lib.types.enum [
        "nvidia"
        "auto"
        "vulkan"
      ];
      default = "auto";
      description = "CUDA runtime dispatch mode: native NVIDIA, auto fallback, or pure-Rust elysian-cuda-vk Vulkan/SPIR-V.";
    };

    cudaVkPackage = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "Optional package providing lib/libcuda.so.1 and lib/libcudart.so for elysian-cuda-vk fallback.";
    };

    waylandScale = lib.mkOption {
      type = lib.types.str;
      default = "1.25";
      description = "Recommended HiDPI Wayland scale factor for the 16-inch 2560x1600 WQXGA panel.";
    };

    enablePowerProfiles = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Enable thermald and power-profiles-daemon tuned for Raptor Lake S0ix standby.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = isSafeScale cfg.waylandScale;
        message = "elysian.hardware.thinkpadP16Gen2.waylandScale must be a positive decimal number.";
      }
    ];

    elysian.workstations.thinkpadP16Gen2 = {
      enable = true;
      primeMode = cfg.primeMode;
      intelBusId = "PCI:0:2:0";
      nvidiaBusId = "PCI:1:0:0";
      enableHfi = true;
      enableOpal2 = true;
    };

    elysian.cudaVulkan = lib.mkIf (cfg.cudaBackend != "nvidia" && cfg.cudaVkPackage != null) {
      enable = true;
      mode = cfg.cudaBackend;
      package = cfg.cudaVkPackage;
      lavapipeFallback = true;
    };

    # Hybrid graphics and hardware video acceleration.
    hardware.graphics = {
      enable = true;
      extraPackages = with pkgs; [
        intel-media-driver
        libva-vdpau-driver
        vulkan-loader
      ];
    };

    # Ensure PRIME offload keeps the dGPU suspended when idle and offers vulkan fallback env.
    hardware.nvidia.prime.offload.enableOffloadCmd = cfg.primeMode == "offload";

    # Thunderbolt 4 / USB4 and SD Express 7.0 support.
    services.hardware.bolt.enable = true;

    # Thermal and power management for 13th-gen Raptor Lake HX + 94Wh battery.
    services.thermald.enable = lib.mkDefault cfg.enablePowerProfiles;
    services.power-profiles-daemon.enable = lib.mkDefault cfg.enablePowerProfiles;
    powerManagement.enable = lib.mkDefault cfg.enablePowerProfiles;

    # HiDPI Wayland session defaults for the 2560x1600 165Hz panel.
    services.displayManager.defaultSession = lib.mkDefault "plasma";
    environment.sessionVariables = {
      NIXOS_OZONE_WL = "1";
      QT_ENABLE_HIGHDPI_SCALING = "1";
      GDK_SCALE = "1";
      ELYSIAN_DISPLAY_SCALE = cfg.waylandScale;
      ELYSIAN_HW_PROFILE = "thinkpad-p16-gen2";
    };

    environment.systemPackages = with pkgs; [
      bolt
      pciutils
      usbutils
      vulkan-tools
      nvme-cli
    ];
  };
}
