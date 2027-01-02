# Opt-in declarative zero-IFD NixOS module for Elysia's clean-room pure-safe
# XDG Desktop Portal daemon (DAB-3677, Milestone M68.3).
# Defaults to `enable = false` so importing this module is side-effect free.
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.elysianXdgPortal;

  isSafeAbsPath =
    p:
    let
      low = lib.toLower p;
    in
    p != "/"
    && lib.hasPrefix "/" p
    && !(lib.hasSuffix "/" p)
    && !(lib.hasInfix ".." p)
    && !(lib.hasInfix "//" p)
    && !(lib.hasInfix "/./" p)
    && !(lib.hasSuffix "/." p)
    && builtins.match "/[A-Za-z0-9_./-]+" p != null
    && low != "/dev"
    && !(lib.hasPrefix "/dev/" low)
    && low != "/etc"
    && !(lib.hasPrefix "/etc/" low)
    && low != "/boot"
    && !(lib.hasPrefix "/boot/" low)
    && low != "/proc"
    && !(lib.hasPrefix "/proc/" low)
    && low != "/sys"
    && !(lib.hasPrefix "/sys/" low)
    && low != "/rpool"
    && !(lib.hasPrefix "/rpool/" low)
    && !(lib.hasPrefix "/var/lib/sbctl" low)
    && low != "/tmp"
    && !(lib.hasPrefix "/tmp/" low)
    && low != "/var/tmp"
    && !(lib.hasPrefix "/var/tmp/" low)
    && low != "/home"
    && !(lib.hasPrefix "/home/" low)
    && low != "/root"
    && !(lib.hasPrefix "/root/" low)
    && low != "/nix/store"
    && !(lib.hasPrefix "/nix/store/" low);

  isSafeSocketName =
    name:
    let
      len = builtins.stringLength name;
    in
    len >= 1
    && len <= 64
    && !(lib.hasPrefix "." name)
    && !(lib.hasPrefix "-" name)
    && builtins.match "[A-Za-z0-9._-]+" name != null;

  isSafeAllowedRoot =
    p:
    p != "/"
    && lib.hasPrefix "/" p
    && !(lib.hasSuffix "/" p)
    && !(lib.hasInfix ".." p)
    && !(lib.hasInfix "//" p)
    && builtins.match "/[A-Za-z0-9_./-]+" p != null;

  socketPath = "${cfg.runtimeDir}/${cfg.socketName}";

  allowedRootArgs = lib.concatMapStringsSep " " (
    r: "--allowed-root ${lib.escapeShellArg r}"
  ) cfg.allowedRoots;
  logindArg = lib.optionalString (
    cfg.logindSocket != null
  ) " --logind-socket ${lib.escapeShellArg cfg.logindSocket}";
in
{
  options.services.elysianXdgPortal = {
    enable = lib.mkEnableOption "Elysia clean-room pure-safe XDG Desktop Portal daemon";

    package = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "Package providing the `elysian-xdg-portal` binary.";
    };

    runtimeDir = lib.mkOption {
      type = lib.types.str;
      default = "/run/elysian-xdg-portal";
      description = "Hardened runtime directory holding the portal Unix socket.";
    };

    socketName = lib.mkOption {
      type = lib.types.str;
      default = "portal.sock";
      description = "Unix domain socket filename inside `runtimeDir`.";
    };

    allowedRoots = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "Absolute directory roots permitted by the FileChooser portal.";
    };

    logindSocket = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional hardened Unix socket path for forwarding Inhibit requests to elysian-logind.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = isSafeAbsPath cfg.runtimeDir;
        message = "services.elysianXdgPortal.runtimeDir must be a safe absolute path outside denied prefixes.";
      }
      {
        assertion = isSafeSocketName cfg.socketName;
        message = "services.elysianXdgPortal.socketName must be a safe basename (1..64 chars).";
      }
      {
        assertion = builtins.stringLength socketPath <= 107;
        message = "services.elysianXdgPortal socket path exceeds Unix sun_path limit of 107 bytes.";
      }
      {
        assertion = builtins.all isSafeAllowedRoot cfg.allowedRoots;
        message = "services.elysianXdgPortal.allowedRoots entries must be safe absolute paths without traversal.";
      }
      {
        assertion =
          cfg.logindSocket == null
          || (isSafeAbsPath cfg.logindSocket && builtins.stringLength cfg.logindSocket <= 107);
        message = "services.elysianXdgPortal.logindSocket must be a safe absolute path <= 107 bytes.";
      }
    ];

    users.groups.elysian-xdg-portal = { };
    users.users.elysian-xdg-portal = {
      isSystemUser = true;
      group = "elysian-xdg-portal";
      description = "Elysia XDG Desktop Portal daemon user";
    };

    systemd.tmpfiles.rules = [
      "d ${cfg.runtimeDir} 0750 elysian-xdg-portal elysian-xdg-portal -"
    ];

    environment.sessionVariables = {
      ELYSIAN_XDG_PORTAL_SOCKET = socketPath;
    };

    systemd.services.elysian-xdg-portal = lib.mkIf (cfg.package != null) {
      description = "Elysia clean-room XDG Desktop Portal daemon";
      wantedBy = [ "multi-user.target" ];
      after = [ "local-fs.target" ];
      serviceConfig = {
        Type = "simple";
        User = "elysian-xdg-portal";
        Group = "elysian-xdg-portal";
        ExecStart =
          "${cfg.package}/bin/elysian-xdg-portal --socket ${lib.escapeShellArg socketPath}"
          + lib.optionalString (cfg.allowedRoots != [ ]) " ${allowedRootArgs}"
          + logindArg;
        Restart = "on-failure";
        RestartSec = "2s";
        NoNewPrivileges = true;
        PrivateTmp = true;
        ProtectSystem = "strict";
        ProtectHome = "read-only";
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectControlGroups = true;
        RestrictSUIDSGID = true;
        RestrictNamespaces = true;
        LockPersonality = true;
      };
    };
  };
}
