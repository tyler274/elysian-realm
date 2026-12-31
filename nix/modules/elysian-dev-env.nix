# Turnkey Elysian developer environment module (DAB-1846, M45.2).
#
# Wraps `services.elysianSubhostVm` with:
# - Polkit-aware `ssh-agent` (`SSH_ASKPASS_REQUIRE=prefer`).
# - Optional desktop askpass helper with automatic headless CLI/TUI fallback.
# - Installation of the clean-room `elysian-dev-env` CLI package.
# - Zero private keys or secrets stored in `/nix/store`.
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.elysianDevEnv;
  formalToolchain = import ../formal-toolchain/toolchain.nix pkgs;
  profilePresets = {
    workstation = {
      vcpus = 8;
      memoryMiB = 32768;
      bootMode = "legacy-extra-args";
      extraModprobeConfig = "";
      extraKernelParams = [ ];
      powerProfilesEnable = false;
      thermaldEnable = false;
      idlePolicy = "performance";
      virtBackend = "kvm-host";
    };
    laptop-thinkpad-p16 = {
      vcpus = 4;
      memoryMiB = 16384;
      bootMode = "uefi-philia093";
      # Intel VMX nested virtualization for ThinkPad P16 Gen 2.
      extraModprobeConfig = "options kvm_intel nested=1\n";
      extraKernelParams = [ "kvm-intel.nested=1" ];
      powerProfilesEnable = true;
      thermaldEnable = true;
      idlePolicy = "balanced-battery";
      virtBackend = "intel-vmx";
    };
    tablet-surface-pro11 = {
      vcpus = 4;
      memoryMiB = 12288;
      bootMode = "uefi-philia093";
      # ARMv8.4 NV2 nested virtualization for Snapdragon X Elite (X1E80100, denali-oled).
      extraModprobeConfig = "";
      extraKernelParams = [ "kvm-arm.mode=nested" ];
      powerProfilesEnable = true;
      thermaldEnable = false;
      idlePolicy = "balanced-battery";
      virtBackend = "arm-nv2";
    };
  };
  activePreset = profilePresets.${cfg.hardwareProfile};
  askpassBin =
    if cfg.enableDesktopAskpass && cfg.desktopAskpassPackage != null then
      lib.getExe cfg.desktopAskpassPackage
    else
      null;
in
{
  imports = [ ./elysian-subhost-vm.nix ];

  options.services.elysianDevEnv = {
    enable = lib.mkEnableOption "turnkey Elysian developer environment with L1 sub-host VM and Polkit-aware SSH agent";

    hardwareProfile = lib.mkOption {
      type = lib.types.enum [
        "workstation"
        "laptop-thinkpad-p16"
        "tablet-surface-pro11"
      ];
      default = "workstation";
      description = "Hardware preset tuning L1 vCPUs, memory, boot mode, virtualization parameters, and idle power settings.";
    };

    package = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "The elysian-dev-env CLI package to install into environment.systemPackages.";
    };

    devUsers = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "Developer usernames granted elysian-subhost group and Polkit delegation.";
    };

    stateDir = lib.mkOption {
      type = lib.types.str;
      default = "/agents/elysian/vms";
      description = "Parent L1 sub-host state directory holding authorized_keys (active clone mounts at <stateDir>/subhost-l1).";
    };

    vcpus = lib.mkOption {
      type = lib.types.int;
      default = activePreset.vcpus;
      description = "vCPU count passed through to services.elysianSubhostVm (defaults from hardwareProfile).";
    };

    memoryMiB = lib.mkOption {
      type = lib.types.int;
      default = activePreset.memoryMiB;
      description = "Memory allocation in MiB passed through to services.elysianSubhostVm (defaults from hardwareProfile).";
    };

    bootMode = lib.mkOption {
      type = lib.types.enum [
        "direct-mutable"
        "uefi-philia093"
        "legacy-extra-args"
      ];
      default = activePreset.bootMode;
      description = "L1 boot strategy passed through to services.elysianSubhostVm.bootMode (defaults from hardwareProfile).";
    };

    enableDesktopAskpass = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Enable graphical SSH askpass when a desktop session is active (falls back to CLI/TUI when headless).";
    };

    desktopAskpassPackage = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = pkgs.kdePackages.ksshaskpass or null;
      description = "Graphical askpass package used when enableDesktopAskpass is true.";
    };

    enableFormalToolchain = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Install lean4, jq, z3, python3, and optional jaq on ambient PATH for local formal verification.";
    };
  };

  config = lib.mkIf cfg.enable {
    services.elysianSubhostVm = {
      enable = lib.mkDefault true;
      devUsers = lib.mkDefault cfg.devUsers;
      stateDir = lib.mkDefault cfg.stateDir;
      vmDir = lib.mkDefault "${cfg.stateDir}/subhost-l1";
      tmpDir = lib.mkDefault "${cfg.stateDir}/subhost-l1/.tmp";
      authorizedKeysFile = lib.mkDefault "${cfg.stateDir}/authorized_keys";
      vcpus = lib.mkDefault cfg.vcpus;
      memoryMiB = lib.mkDefault cfg.memoryMiB;
      bootMode = lib.mkDefault cfg.bootMode;
      autoStart = lib.mkDefault false;
      enablePolkitDelegation = lib.mkDefault true;
      logging.collectorPackage = lib.mkDefault cfg.package;
    };

    boot.extraModprobeConfig = lib.mkIf (activePreset.extraModprobeConfig != "") (
      lib.mkAfter activePreset.extraModprobeConfig
    );
    boot.kernelParams = lib.mkIf (activePreset.extraKernelParams != [ ]) activePreset.extraKernelParams;

    services.power-profiles-daemon.enable = lib.mkIf activePreset.powerProfilesEnable (
      lib.mkDefault true
    );
    services.thermald.enable = lib.mkIf activePreset.thermaldEnable (lib.mkDefault true);

    programs.ssh.startAgent = lib.mkDefault true;

    environment.variables = {
      SSH_ASKPASS_REQUIRE = lib.mkDefault "prefer";
      ELYSIAN_DEV_ENV_PROFILE = lib.mkDefault cfg.hardwareProfile;
      ELYSIAN_DEV_ENV_IDLE_POLICY = lib.mkDefault activePreset.idlePolicy;
      ELYSIAN_DEV_ENV_VIRT_BACKEND = lib.mkDefault activePreset.virtBackend;
    }
    // lib.optionalAttrs (askpassBin != null) {
      SSH_ASKPASS = lib.mkDefault askpassBin;
    };

    environment.sessionVariables = {
      ELYSIAN_SUBHOST_ENROLL_HELPER = config.services.elysianSubhostVm.polkitHelpers.enrollKey;
      ELYSIAN_SUBHOST_RESET_HELPER = config.services.elysianSubhostVm.polkitHelpers.reset;
      ELYSIAN_SUBHOST_RESTART_HELPER = config.services.elysianSubhostVm.polkitHelpers.restart;
      ELYSIAN_SUBHOST_UPDATE_BOOT_HELPER = config.services.elysianSubhostVm.polkitHelpers.updateBoot;
    };

    environment.systemPackages =
      lib.optional (cfg.package != null) cfg.package
      ++ lib.optionals cfg.enableFormalToolchain (
        formalToolchain.packages
        ++ [
          pkgs.z3
          pkgs.python3
        ]
        ++ lib.optional (pkgs ? jaq) pkgs.jaq
      );

    # Dedicated writable ssh-agent socket so developer ED25519 keys never
    # collide with an ambient read-only password-manager SSH_AUTH_SOCK.
    systemd.user.services.elysian-dev-ssh-agent = {
      description = "Dedicated writable ssh-agent for Elysian developer ED25519 keys";
      wantedBy = [ "default.target" ];
      serviceConfig = {
        Type = "simple";
        ExecStartPre = "${pkgs.coreutils}/bin/rm -f %t/elysian-dev-ssh-agent.sock";
        ExecStart = "${pkgs.openssh}/bin/ssh-agent -D -a %t/elysian-dev-ssh-agent.sock";
        ExecStopPost = "${pkgs.coreutils}/bin/rm -f %t/elysian-dev-ssh-agent.sock";
        Restart = "on-failure";
        RestartSec = "2s";
      };
    };
  };
}
