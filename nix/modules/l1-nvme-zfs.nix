# Opt-in autonomous L1 encrypted OpenZFS provisioning module for the 2 TB
# Crucial NVMe inside the 0bda:9210 RTL9210 USB3 bridge (DAB-1489, M30.3).
#
# Disabled by default. Permanently fail-closed against host storage pools
# (rpool, agents, bpool, boot, recovery), Samsung host NVMe IDs (144d:a80a,
# 144d:a80c), unencrypted pools, ashift < 12, and unguarded real-device runs.
# Zero hardcoded drive serials.
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.elysian.l1NvmeZfs;

  protectedPoolNames = [
    "rpool"
    "agents"
    "bpool"
    "boot"
    "recovery"
  ];

  deniedHostIds = [
    "144d:a80a"
    "144d:a80c"
  ];

  requiredChildren = [
    "work"
    "cache"
    "build"
    "forge"
    "vms"
    "ci"
    "audit"
  ];

  provisionSentinel = "ALLOW-L1-0BDA-9210-PROVISION";

  hasForbiddenSegment =
    p:
    let
      segs = map lib.toLower (lib.splitString "/" p);
    in
    builtins.any (s: s == ".." || s == "." || s == ".zfs") segs;

  isSafeVirtualImage =
    p:
    lib.hasPrefix "/agents/elysian/vms/" p
    && !(lib.hasSuffix "/" p)
    && !(lib.hasInfix "//" p)
    && !(lib.hasInfix "\\" p)
    && !(hasForbiddenSegment p);

  isSafeKeylocation =
    k:
    k == "prompt"
    || (
      lib.hasPrefix "file:///run/keys/" k
      && !(lib.hasSuffix "/" k)
      && !(lib.hasInfix "\\" k)
      && !(hasForbiddenSegment (lib.removePrefix "file://" k))
    );

  isProtectedPool = name: builtins.elem (lib.toLower name) protectedPoolNames;
  isDeniedId = id: builtins.elem (lib.toLower id) deniedHostIds;

  planJson = builtins.toJSON {
    schema = "elysian-l1-nvme-zfs-plan/v1";
    mode = cfg.mode;
    poolName = cfg.poolName;
    rootDataset = "${cfg.poolName}/elysian";
    ashift = cfg.ashift;
    encryption = "aes-256-gcm";
    keyformat = "raw";
    keylocation = cfg.keylocation;
    targetDeviceId = cfg.targetDeviceId;
    virtualImagePath = cfg.virtualImagePath;
    children = map (c: "${cfg.poolName}/elysian/${c}") requiredChildren;
    deniedHostIds = deniedHostIds;
    protectedPoolNames = protectedPoolNames;
  };

  plannerScript = pkgs.writeShellApplication {
    name = "elysian-l1-zfs-plan";
    runtimeInputs = [ pkgs.coreutils ];
    text = ''
      set -euo pipefail
      MODE=${lib.escapeShellArg cfg.mode}
      EXPECTED_SENTINEL=${lib.escapeShellArg provisionSentinel}
      if [[ "$MODE" == "real-0bda-9210" ]]; then
        ACTUAL_SENTINEL="''${ELYSIAN_L1_PROVISION_SENTINEL:-}"
        if [[ "$ACTUAL_SENTINEL" != "$EXPECTED_SENTINEL" ]]; then
          echo "refusing real 0bda:9210 plan without ELYSIAN_L1_PROVISION_SENTINEL" >&2
          exit 1
        fi
      fi
      cat /etc/elysian-l1-zfs/plan.json
    '';
  };
in
{
  options.elysian.l1NvmeZfs = {
    enable = lib.mkEnableOption "autonomous L1 encrypted OpenZFS provisioning plan (l1agents/elysian)";

    mode = lib.mkOption {
      type = lib.types.enum [
        "virtual-image"
        "real-0bda-9210"
      ];
      default = "virtual-image";
      description = "Use a virtual NVMe image under /agents/elysian/vms/ or sentinel-gated real 0bda:9210.";
    };

    poolName = lib.mkOption {
      type = lib.types.str;
      default = "l1agents";
      description = "Target L1 OpenZFS pool name (host pools rpool/agents/bpool/boot/recovery are denied).";
    };

    ashift = lib.mkOption {
      type = lib.types.int;
      default = 12;
      description = "OpenZFS vdev sector alignment shift (minimum 12 for 4 KiB NVMe sectors).";
    };

    encryption = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Enable native aes-256-gcm encryption on l1agents/elysian (must remain true).";
    };

    keylocation = lib.mkOption {
      type = lib.types.str;
      default = "prompt";
      description = "ZFS keylocation (prompt or file:///run/keys/...).";
    };

    virtualImagePath = lib.mkOption {
      type = lib.types.str;
      default = "/agents/elysian/vms/l1agents-virtual-nvme.raw";
      description = "Virtual NVMe image path confined strictly under /agents/elysian/vms/.";
    };

    targetDeviceId = lib.mkOption {
      type = lib.types.str;
      default = "0bda:9210";
      description = "Expected USB/PCI VID:PID for real-device mode (strictly 0bda:9210).";
    };

    allowRealDeviceSentinel = lib.mkOption {
      type = lib.types.str;
      default = "";
      description = "Must match ALLOW-L1-0BDA-9210-PROVISION to enable real-0bda-9210 mode.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = !(isProtectedPool cfg.poolName);
        message = "elysian.l1NvmeZfs.poolName cannot collide with protected host pools (rpool, agents, bpool, boot, recovery).";
      }
      {
        assertion = builtins.match "^[A-Za-z][A-Za-z0-9_-]*$" cfg.poolName != null;
        message = "elysian.l1NvmeZfs.poolName must be a safe alphanumeric ZFS pool identifier.";
      }
      {
        assertion = cfg.ashift >= 12 && cfg.ashift <= 16;
        message = "elysian.l1NvmeZfs.ashift must be between 12 and 16.";
      }
      {
        assertion = cfg.encryption;
        message = "elysian.l1NvmeZfs.encryption must remain true for l1agents/elysian.";
      }
      {
        assertion = isSafeKeylocation cfg.keylocation;
        message = "elysian.l1NvmeZfs.keylocation must be prompt or a safe file:///run/keys/... path.";
      }
      {
        assertion = !(isDeniedId cfg.targetDeviceId);
        message = "elysian.l1NvmeZfs.targetDeviceId cannot target denylisted host-storage IDs (144d:a80a, 144d:a80c).";
      }
      {
        assertion = cfg.mode != "virtual-image" || isSafeVirtualImage cfg.virtualImagePath;
        message = "elysian.l1NvmeZfs.virtualImagePath must stay strictly under /agents/elysian/vms/ without traversal.";
      }
      {
        assertion = cfg.mode != "real-0bda-9210" || lib.toLower cfg.targetDeviceId == "0bda:9210";
        message = "elysian.l1NvmeZfs.targetDeviceId must be exactly 0bda:9210 in real-0bda-9210 mode.";
      }
      {
        assertion = cfg.mode != "real-0bda-9210" || cfg.allowRealDeviceSentinel == provisionSentinel;
        message = "elysian.l1NvmeZfs.allowRealDeviceSentinel must match ALLOW-L1-0BDA-9210-PROVISION in real-0bda-9210 mode.";
      }
    ];

    environment.etc."elysian-l1-zfs/plan.json" = {
      mode = "0444";
      text = planJson + "\n";
    };

    environment.systemPackages = [ plannerScript ];
  };
}
