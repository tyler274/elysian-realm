# Opt-in declarative Polkit action policy for Elysian-Realm privileged helpers.
#
# Safety invariants:
#   - `elysian.polkit.enable` defaults to `false`.
#   - Every action ID is scoped (`moe.dabney.elysian.<domain>.<verb>`) and pinned
#     via `org.freedesktop.policykit.exec.path` to an exact helper path under
#     `/nix/store/...` (no shells or PATH lookups).
#   - All defaults require administrator authentication (`auth_admin`).
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.elysian.polkit;

  actions = [
    {
      id = "moe.dabney.elysian.liveusb.flash";
      description = "Flash a LiveUSB image to a removable block device";
      message = "Authentication is required to flash a LiveUSB image.";
      execPath = cfg.helpers.liveusbFlash;
    }
    {
      id = "moe.dabney.elysian.zfs.provision";
      description = "Partition disks and create ZFS storage pools";
      message = "Authentication is required to provision ZFS storage.";
      execPath = cfg.helpers.zfsProvision;
    }
    {
      id = "moe.dabney.elysian.boot.install";
      description = "Install bootloader artifacts and update EFI boot entries";
      message = "Authentication is required to install bootloader artifacts.";
      execPath = cfg.helpers.bootInstall;
    }
    {
      id = "moe.dabney.elysian.net.apply";
      description = "Apply network interface or firewall configuration";
      message = "Authentication is required to apply network configuration.";
      execPath = cfg.helpers.netApply;
    }
  ]
  ++ lib.optional (cfg.helpers.cpuTune != null) {
    id = "moe.dabney.elysian.cpu.tune";
    description = "Apply CPU scheduler profile, EPP, or 3D V-Cache mode";
    message = "Authentication is required to apply CPU scheduling settings.";
    execPath = cfg.helpers.cpuTune;
  };

  renderAction = a: ''
    <action id="${lib.escapeXML a.id}">
      <description>${lib.escapeXML a.description}</description>
      <message>${lib.escapeXML a.message}</message>
      <defaults>
        <allow_any>auth_admin</allow_any>
        <allow_inactive>auth_admin</allow_inactive>
        <allow_active>auth_admin</allow_active>
      </defaults>
      <annotate key="org.freedesktop.policykit.exec.path">${lib.escapeXML a.execPath}</annotate>
    </action>'';

  policyXml = ''
    <?xml version="1.0" encoding="UTF-8"?>
    <!DOCTYPE policyconfig PUBLIC
     "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN"
     "http://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd">
    <policyconfig>
      <vendor>Elysian-Realm</vendor>
      <vendor_url>https://github.com/tyler274/elysian-realm</vendor_url>
    ${lib.concatMapStringsSep "\n" renderAction actions}
    </policyconfig>
  '';

  policyPkg = pkgs.writeTextDir "share/polkit-1/actions/moe.dabney.elysian.policy" policyXml;
in
{
  options.elysian.polkit = {
    enable = lib.mkEnableOption "scoped Polkit policy rules for Elysian-Realm privileged helpers";

    helpers = {
      liveusbFlash = lib.mkOption {
        type = lib.types.str;
        description = "Exact /nix/store helper path pinned for moe.dabney.elysian.liveusb.flash.";
      };
      zfsProvision = lib.mkOption {
        type = lib.types.str;
        description = "Exact /nix/store helper path pinned for moe.dabney.elysian.zfs.provision.";
      };
      bootInstall = lib.mkOption {
        type = lib.types.str;
        description = "Exact /nix/store helper path pinned for moe.dabney.elysian.boot.install.";
      };
      netApply = lib.mkOption {
        type = lib.types.str;
        description = "Exact /nix/store helper path pinned for moe.dabney.elysian.net.apply.";
      };
      cpuTune = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional exact /nix/store helper path pinned for moe.dabney.elysian.cpu.tune.";
      };
    };
  };

  config = lib.mkIf cfg.enable {
    assertions =
      let
        bad = lib.filterAttrs (
          _: p:
          p != null
          && (
            !(lib.hasPrefix "/nix/store/" p)
            || lib.hasInfix "/../" p
            || lib.hasSuffix "/.." p
            || lib.any (ws: lib.hasInfix ws p) [
              " "
              "\t"
              "\n"
              "\r"
            ]
            || lib.any (sh: lib.hasSuffix "/${sh}" p) [
              "sh"
              "bash"
              "dash"
              "ash"
              "zsh"
              "ksh"
              "csh"
              "tcsh"
              "fish"
              "env"
              "eval"
              "exec"
            ]
          )
        ) cfg.helpers;
      in
      [
        {
          assertion = bad == { };
          message = "elysian.polkit.helpers must be exact non-shell /nix/store/ paths: ${builtins.toJSON (builtins.attrNames bad)}";
        }
      ];

    security.polkit.enable = true;
    environment.systemPackages = [ policyPkg ];
  };
}
