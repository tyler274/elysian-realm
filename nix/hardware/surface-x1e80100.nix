# Declarative hardware profile for Microsoft Surface Pro 11th Edition
# (Qualcomm Snapdragon X Elite 12-core X1E80100, `aarch64-linux`).
# Composes the Surface ARM64 workstation base profile with DTB/firmware staging,
# Modem/Wi-Fi 7 (`ath12k`), Adreno X1-85 Mesa Freedreno/Turnip Vulkan, optional
# elysian-cuda-vk Vulkan fallback, touch/HID, and power profiles.
# Opt-in (`enable = false` by default).
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.elysian.hardware.surfaceX1e80100;
  isSafeScale = s: builtins.match "[0-9]+(\\.[0-9]+)?" s != null;
in
{
  imports = [
    ../profiles/workstations/surface-arm64
    ../modules/cuda-vulkan.nix
  ];

  options.elysian.hardware.surfaceX1e80100 = {
    enable = lib.mkEnableOption "Microsoft Surface Pro 11 (Snapdragon X Elite X1E80100) full hardware profile";

    surfaceModel = lib.mkOption {
      type = lib.types.enum [
        "x1e80100-microsoft-denali-oled"
        "x1e80100-microsoft-denali-lcd"
        "surface-laptop-7-x-elite"
      ];
      default = "x1e80100-microsoft-denali-oled";
      description = "Snapdragon X Elite Surface variant used for Device Tree selection.";
    };

    dtbPath = lib.mkOption {
      type = lib.types.str;
      default = "qcom/x1e80100-microsoft-denali-oled.dtb";
      description = "Device Tree blob path staged for PhiLia093 aarch64-unknown-uefi.";
    };

    enableModem = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Enable ModemManager for optional 5G/WWAN SKUs (harmless on Wi-Fi-only models).";
    };

    enableTouchHid = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Enable libinput touch/pen defaults and Surface Aggregator HID modules.";
    };

    cudaVkPackage = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "Optional package providing lib/libcuda.so.1 and lib/libcudart.so for elysian-cuda-vk on Turnip/Vulkan.";
    };

    waylandScale = lib.mkOption {
      type = lib.types.str;
      default = "1.75";
      description = "Recommended HiDPI Wayland scale factor for the OLED touch panel.";
    };

    enablePowerProfiles = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Enable power-profiles-daemon and s2idle power management for ARM64 CPPC/PSCI.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = isSafeScale cfg.waylandScale;
        message = "elysian.hardware.surfaceX1e80100.waylandScale must be a positive decimal number.";
      }
    ];

    elysian.workstations.surfaceArm64 = {
      enable = true;
      surfaceModel = cfg.surfaceModel;
      requireModelSpecified = true;
      wifiDriver = "ath12k";
      dtbPath = cfg.dtbPath;
    };

    elysian.cudaVulkan = lib.mkIf (cfg.cudaVkPackage != null) {
      enable = true;
      mode = "vulkan";
      package = cfg.cudaVkPackage;
      lavapipeFallback = true;
    };

    # Early-boot ARM64 Qualcomm + Surface Aggregator + NVMe modules.
    boot.initrd.availableKernelModules = [
      "nvme"
      "qcom_q6v5_pas"
      "msm"
      "ath12k_pci"
      "i2c_hid_of"
      "surface_aggregator"
      "surface_aggregator_registry"
      "surface_hid"
      "usb_storage"
      "xhci_pci"
      "usbhid"
    ];

    boot.kernelParams = [
      "mem_sleep_default=s2idle"
    ];

    # Qualcomm firmware, Wi-Fi 7 (ath12k), Bluetooth 5.4, and optional ModemManager.
    hardware.enableRedistributableFirmware = true;
    hardware.firmware = [ pkgs.linux-firmware ];
    hardware.bluetooth.enable = true;
    networking.modemmanager.enable = lib.mkDefault cfg.enableModem;

    # Adreno X1-85 graphics with Mesa Freedreno/Turnip Vulkan stack.
    hardware.graphics = {
      enable = true;
      extraPackages = with pkgs; [
        mesa
        vulkan-loader
      ];
    };

    # Touch, stylus, and touchpad input defaults for Wayland.
    services.libinput = lib.mkIf cfg.enableTouchHid {
      enable = true;
      touchpad.tapping = true;
      touchpad.naturalScrolling = true;
    };

    # Power profiles tuned for Oryon 12-core CPPC/PSCI/SCMI scaling.
    services.power-profiles-daemon.enable = lib.mkDefault cfg.enablePowerProfiles;
    powerManagement.enable = lib.mkDefault cfg.enablePowerProfiles;

    # Wayland HiDPI and Freedreno/Turnip defaults.
    services.displayManager.defaultSession = lib.mkDefault "plasma";
    environment.sessionVariables = {
      NIXOS_OZONE_WL = "1";
      QT_ENABLE_HIGHDPI_SCALING = "1";
      MESA_LOADER_DRIVER_OVERRIDE = "freedreno";
      ELYSIAN_DISPLAY_SCALE = cfg.waylandScale;
      ELYSIAN_HW_PROFILE = "surface-x1e80100";
    };

    environment.systemPackages = with pkgs; [
      usbutils
      vulkan-tools
      nvme-cli
    ];
  };
}
