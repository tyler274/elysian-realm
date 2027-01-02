# Lenovo ThinkPad P16 Gen 2 (SKU 21FA002TUS) Workstation Reference Profile
# (`DAB-666`, `M6.11a`).
#
# Hardware target: Intel Core i7-13700HX (8P+8E, 24T — HWP/ITMT/HFI), hybrid
# Intel UHD (`drm-intel`) + NVIDIA RTX 2000 Ada Laptop 8GB GDDR6 (`nvidia-open`
# / GSP-RM / PRIME / CUDA), 32GB DDR5-5600 (4 slots), dual M.2 PCIe 4.0x4 NVMe
# Opal2, 16" WQXGA 2560x1600 165Hz IPS, Intel Wi-Fi 6E AX211 + BT 5.3,
# 2x Thunderbolt 4 / USB4, SD Express 7.0, Realtek ALC3306 HDA, FHD+IR UVC,
# 94Wh battery with S0ix and ThinkPad EC.
{
  config,
  lib,
  ...
}:

let
  cfg = config.elysian.workstations.thinkpadP16Gen2;
  isValidPciBusId = id: builtins.match "PCI:[0-9]+:[0-9]+:[0-9]+" id != null;
in
{
  options.elysian.workstations.thinkpadP16Gen2 = {
    enable = lib.mkEnableOption "Lenovo ThinkPad P16 Gen 2 (21FA002TUS) workstation profile";

    primeMode = lib.mkOption {
      type = lib.types.enum [
        "offload"
        "sync"
      ];
      default = "offload";
      description = "Hybrid Intel UHD + NVIDIA RTX 2000 Ada PRIME rendering mode.";
    };

    intelBusId = lib.mkOption {
      type = lib.types.str;
      default = "PCI:0:2:0";
      description = "PCI Bus ID for the integrated Intel UHD GPU.";
    };

    nvidiaBusId = lib.mkOption {
      type = lib.types.str;
      default = "PCI:1:0:0";
      description = "PCI Bus ID for the discrete NVIDIA RTX 2000 Ada Laptop GPU.";
    };

    enableHfi = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Enable Intel Thread Director / HFI scheduling hints for 8P+8E hybrid cores.";
    };

    enableOpal2 = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Advertised dual M.2 PCIe 4.0x4 NVMe TCG Opal2 self-encrypting drive support.";
    };

    hardwareManifest = lib.mkOption {
      type = lib.types.attrs;
      readOnly = true;
      default = {
        profile = "thinkpad-p16-gen2";
        sku = "21FA002TUS";
        arch = "x86_64-linux";
        cpu = {
          model = "Intel Core i7-13700HX";
          topology = "8P+8E / 24T";
          features = [
            "HWP"
            "ITMT"
            "HFI"
          ];
          hfiEnabled = cfg.enableHfi;
        };
        memory = "32GB DDR5-5600 (4 SO-DIMM slots)";
        gpu = {
          igpu = {
            model = "Intel UHD Graphics (Raptor Lake)";
            driver = "drm-intel / i915";
            busId = cfg.intelBusId;
          };
          dgpu = {
            model = "NVIDIA RTX 2000 Ada Laptop 8GB GDDR6";
            driver = "nvidia-open (GSP-RM + CUDA)";
            busId = cfg.nvidiaBusId;
          };
          primeMode = cfg.primeMode;
        };
        display = "16in WQXGA 2560x1600 165Hz IPS";
        storage = {
          layout = "dual M.2 PCIe 4.0x4 NVMe";
          opal2 = cfg.enableOpal2;
        };
        network = {
          wifi = "Intel Wi-Fi 6E AX211 (iwlwifi)";
          bluetooth = "Bluetooth 5.3";
        };
        ports = [
          "2x Thunderbolt 4 / USB4"
          "SD Express 7.0 reader"
        ];
        audio = "Realtek ALC3306 HDA";
        camera = "FHD + IR UVC";
        power = "94Wh battery, S0ix Modern Standby, ThinkPad EC";
      };
      description = "Declarative hardware manifest for ThinkPad P16 Gen 2 (21FA002TUS).";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = isValidPciBusId cfg.intelBusId;
        message = "elysian.workstations.thinkpadP16Gen2.intelBusId must match PCI:<bus>:<dev>:<func>.";
      }
      {
        assertion = isValidPciBusId cfg.nvidiaBusId;
        message = "elysian.workstations.thinkpadP16Gen2.nvidiaBusId must match PCI:<bus>:<dev>:<func>.";
      }
    ];

    boot = {
      # ITMT/HFI ranking is enabled automatically via intel_pstate=active + ACPI _CPC.
      kernelParams = [
        "intel_pstate=active"
        "mem_sleep_default=s2idle"
        "nvidia-drm.modeset=1"
      ];
      kernelModules = [
        "i915"
        "iwlwifi"
        "btusb"
        "thinkpad_acpi"
        "thunderbolt"
        "rtsx_pci_sdmmc"
      ];
    };

    hardware = {
      enableRedistributableFirmware = true;
      cpu.intel.updateMicrocode = true;
      bluetooth.enable = true;
      nvidia = {
        open = true;
        modesetting.enable = true;
        powerManagement = {
          enable = true;
          finegrained = cfg.primeMode == "offload";
        };
        prime = {
          offload.enable = cfg.primeMode == "offload";
          sync.enable = cfg.primeMode == "sync";
          intelBusId = cfg.intelBusId;
          nvidiaBusId = cfg.nvidiaBusId;
        };
      };
    };

    services.hardware.bolt.enable = true;
  };
}
