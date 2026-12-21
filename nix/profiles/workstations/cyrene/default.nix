# Cyrene Model Desktop Workstation Reference Profile (`DAB-663`, `M10g.2`).
#
# Hardware target: AMD Ryzen 9 9950X3D (Zen 5, dual-CCD 3D V-Cache), X870E,
# NVIDIA GeForce RTX 5090 (open GSP-RM), Realtek RTL8126 5GbE, dual NVMe ZFS
# mirror. Strictly sanitized reference configuration with zero personal secrets
# or host-specific paths.
{
  config,
  lib,
  ...
}:

let
  cfg = config.elysian.workstations.cyrene;
in
{
  imports = [ ./philia093.nix ];

  options.elysian.workstations.cyrene = {
    enable = lib.mkEnableOption "Cyrene model desktop workstation reference profile";

    systemArch = lib.mkOption {
      type = lib.types.str;
      default = "x86_64-linux";
      readOnly = true;
      description = "Target architecture for the Cyrene reference workstation.";
    };

    rootPool = lib.mkOption {
      type = lib.types.str;
      default = "rpool";
      description = "Name of the encrypted dual-NVMe ZFS mirror root pool.";
    };

    amdX3dMode = lib.mkOption {
      type = lib.types.enum [
        "frequency"
        "cache"
        "auto"
      ];
      default = "frequency";
      description = "Default AMD AMDI0101 3D V-Cache CCD preference mode.";
    };

    enableCuda = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Enable NVIDIA RTX 5090 CUDA and open GSP-RM stack.";
    };

    hardwareManifest = lib.mkOption {
      type = lib.types.attrs;
      readOnly = true;
      default = {
        profile = "cyrene-reference-desktop";
        arch = "x86_64-linux";
        cpu = {
          model = "AMD Ryzen 9 9950X3D";
          microarch = "Zen 5";
          topology = "16C/32T dual-CCD (3D V-Cache + frequency CCD)";
          cpufreqDriver = "amd-pstate-epp";
          amdX3dMode = cfg.amdX3dMode;
        };
        chipset = "AMD X870E";
        gpu = {
          primary = "NVIDIA GeForce RTX 5090";
          driver = "nvidia-open (GSP-RM)";
          cuda = cfg.enableCuda;
          igpu = "AMD Radeon 610M (secondary/display)";
        };
        network = {
          wired = "Realtek RTL8126 5GbE";
        };
        storage = {
          layout = "dual-NVMe encrypted ZFS mirror";
          rootPool = cfg.rootPool;
          encryption = "aes-256-gcm";
        };
        bootloader = {
          name = "PhiLia093";
          attribution = "Fork of Edera Sprout (Apache-2.0)";
          optIn = true;
          defaultEnabled = false;
        };
      };
      description = "Declarative hardware manifest for the Cyrene reference desktop.";
    };
  };

  config = lib.mkIf cfg.enable {
    boot = {
      supportedFilesystems = [
        "zfs"
        "vfat"
      ];
      zfs = {
        requestEncryptionCredentials = [ cfg.rootPool ];
        forceImportRoot = true;
      };
      kernelParams = [
        "amd_pstate=active"
        "amd_iommu=on"
        "iommu=pt"
      ];
      kernel.sysctl = {
        "vm.swappiness" = lib.mkDefault 10;
        "kernel.kptr_restrict" = lib.mkDefault 2;
        "kernel.dmesg_restrict" = lib.mkDefault 1;
        "kernel.yama.ptrace_scope" = lib.mkDefault 1;
      };
    };

    hardware = {
      enableRedistributableFirmware = true;
      cpu.amd.updateMicrocode = true;
      nvidia = {
        open = true;
        modesetting.enable = true;
        powerManagement.enable = false;
      };
    };

    security.protectKernelImage = lib.mkDefault false;
  };
}
