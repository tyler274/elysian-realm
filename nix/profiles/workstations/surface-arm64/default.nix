# Microsoft Surface Pro 11th Edition (Qualcomm Snapdragon X Elite X1E80100,
# `denali-oled`) Reference Profile (`DAB-667`, `DAB-668`, `M6.11b/c`).
#
# Default pinned target: `x1e80100-microsoft-denali-oled` (DTS
# `qcom/x1e80100-microsoft-denali-oled.dtb`, compatible
# `"microsoft,denali-oled"`, `"microsoft,denali"`, `"qcom,x1e80100"`, OLED
# panel `samsung,atna30dw01`). `surfaceModel` remains parameterizable for LCD
# and other Snapdragon Surface variants.
{
  config,
  lib,
  ...
}:

let
  cfg = config.elysian.workstations.surfaceArm64;
  hasForbiddenDtbSegment =
    p:
    let
      segments = map lib.toLower (lib.splitString "/" p);
    in
    builtins.any (s: s == "" || s == "." || s == ".." || s == ".zfs" || s == "rpool") segments;
  isSafeDtbRelPath =
    p:
    p != ""
    && !(lib.hasPrefix "/" p)
    && lib.hasSuffix ".dtb" p
    && !(lib.hasInfix "\\" p)
    && !(lib.hasInfix "," p)
    && !(lib.hasInfix "\n" p)
    && !(lib.hasInfix "\r" p)
    && !(lib.hasInfix "\t" p)
    && !(hasForbiddenDtbSegment p);
in
{
  options.elysian.workstations.surfaceArm64 = {
    enable = lib.mkEnableOption "Microsoft Surface Pro 11 (Qualcomm Snapdragon X Elite X1E80100) reference profile";

    surfaceModel = lib.mkOption {
      type = lib.types.enum [
        "x1e80100-microsoft-denali-oled"
        "x1e80100-microsoft-denali-lcd"
        "x1p64100-microsoft-denali-lcd"
        "surface-pro-9-5g-sq3"
        "surface-laptop-7-x-plus"
        "surface-laptop-7-x-elite"
        "unspecified"
      ];
      default = "x1e80100-microsoft-denali-oled";
      description = ''
        Microsoft Surface ARM64 model identifier. Defaults to the confirmed
        Surface Pro 11th Edition OLED (`x1e80100-microsoft-denali-oled`);
        remains parameterizable for LCD and sibling variants.
      '';
    };

    requireModelSpecified = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "When true, fail evaluation if `surfaceModel` is `\"unspecified\"`.";
    };

    wifiDriver = lib.mkOption {
      type = lib.types.enum [
        "ath12k"
        "ath11k"
        "auto"
      ];
      default = "ath12k";
      description = "Qualcomm wireless driver family (`ath12k` for FastConnect 7800 / WCN7850 on X1E80100).";
    };

    dtbPath = lib.mkOption {
      type = lib.types.str;
      default = "qcom/x1e80100-microsoft-denali-oled.dtb";
      description = "Primary Device Tree blob path staged for PhiLia093 `aarch64-unknown-uefi`.";
    };

    dtboPath = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = "Optional Device Tree overlay (`.dtbo`) staged for PhiLia093 `aarch64-unknown-uefi`.";
    };

    hardwareManifest = lib.mkOption {
      type = lib.types.attrs;
      readOnly = true;
      default = {
        profile = "surface-arm64";
        model = cfg.surfaceModel;
        device =
          if cfg.surfaceModel == "x1e80100-microsoft-denali-oled" then
            "Microsoft Surface Pro 11th Edition (denali-oled)"
          else
            "Microsoft Surface ARM64 (${cfg.surfaceModel})";
        arch = "aarch64-linux";
        bootloader = {
          name = "PhiLia093";
          target = "aarch64-unknown-uefi";
          attribution = "Fork of Edera Sprout (Apache-2.0)";
          dtb = cfg.dtbPath;
          compatible = [
            "microsoft,denali-oled"
            "microsoft,denali"
            "qcom,x1e80100"
          ];
          dtboConfigured = cfg.dtboPath != null;
        };
        soc = {
          model = "Qualcomm Snapdragon X Elite X1E80100";
          cpu = "Oryon aarch64 (12-core: 3 clusters x 4 cores, ARMv8.7/EL2)";
          powerControl = [
            "CPPC"
            "PSCI"
            "SCMI"
          ];
          npu = "Qualcomm Hexagon NPU";
        };
        gpu = {
          model = "Qualcomm Adreno X1-85";
          kernelDriver = "crates/drm-msm";
          userspace = "Turnip / Vulkan";
        };
        display = {
          panel = "samsung,atna30dw01";
          interface = "eDP OLED + backlight";
        };
        network = {
          chipset = "Qualcomm FastConnect 7800 (qcom,wcn7850-pmu)";
          wifi = "Wi-Fi 7 (ath12k)";
          bluetooth = "Bluetooth 5.4";
        };
        usb = "qcom,x1e80100-pmic-glink dual USB4 / USB-C PD + DP Alt Mode";
        audio = "qcom,wcd9385-codec / qcom,x1e80100-sndcard";
        storage = "PCIe Gen4 M.2 2230 NVMe";
        platform = [
          "Surface Aggregator Module (SAM) EC / battery / keyboard / lid / thermal"
          "Touch / Pen HID (i2c-hid / IPTS)"
        ];
        power = "ARM64 CPPC / PSCI / SCMI suspend";
      };
      description = "Declarative hardware manifest for the Surface Pro 11 X1E80100 profile.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = !cfg.requireModelSpecified || cfg.surfaceModel != "unspecified";
        message = "Set `elysian.workstations.surfaceArm64.surfaceModel` when `requireModelSpecified = true`.";
      }
      {
        assertion = isSafeDtbRelPath cfg.dtbPath;
        message = "elysian.workstations.surfaceArm64.dtbPath must be a relative .dtb path free of traversal, control chars, or protected segments.";
      }
    ];

    boot = {
      kernelParams = [
        "cpufreq.default_governor=schedutil"
        "clk_ignore_unused"
        "pd_ignore_unused"
      ];
      kernelModules = [
        "msm"
        "pmic_glink_altmode"
        "surface_aggregator"
        "surface_aggregator_registry"
        "surface_battery"
        "surface_hid"
        "i2c_hid_of"
        "nvme"
        "ufshcd_qcom"
      ]
      ++ lib.optional (cfg.wifiDriver == "ath12k" || cfg.wifiDriver == "auto") "ath12k"
      ++ lib.optional (cfg.wifiDriver == "ath11k" || cfg.wifiDriver == "auto") "ath11k_pci";
    };

    hardware = {
      enableRedistributableFirmware = true;
      bluetooth.enable = true;
      graphics.enable = true;
    };
  };
}
