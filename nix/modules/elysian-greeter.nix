# Opt-in declarative zero-IFD NixOS display manager module modeled on SDDM
# for Elysia's clean-room elysian-dm daemon and elysian-greeter UI
# (DAB-3665, Milestone M65.3).
# Defaults to `enable = false` so importing this module is side-effect free.
{
  config,
  lib,
  ...
}:

let
  cfg = config.services.elysianGreeter;

  hasSafePathShape =
    p:
    p != "/"
    && lib.hasPrefix "/" p
    && !(lib.hasInfix ".." p)
    && !(lib.hasInfix "//" p)
    && !(lib.hasInfix "/./" p)
    && !(lib.hasSuffix "/." p)
    && !(lib.hasSuffix "/" p)
    && builtins.match "/[A-Za-z0-9_./-]+" p != null;

  # Mutable runtime directory denylist (case-insensitive prefix boundaries).
  isSafeAbsPath =
    p:
    let
      low = lib.toLower p;
    in
    hasSafePathShape p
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
    && low != "/tmp"
    && !(lib.hasPrefix "/tmp/" low)
    && low != "/var/tmp"
    && !(lib.hasPrefix "/var/tmp/" low)
    && low != "/home"
    && !(lib.hasPrefix "/home/" low)
    && low != "/root"
    && !(lib.hasPrefix "/root/" low)
    && low != "/rpool"
    && !(lib.hasPrefix "/rpool/" low)
    && low != "/nix/store"
    && !(lib.hasPrefix "/nix/store/" low)
    && low != "/var/lib/sbctl"
    && !(lib.hasPrefix "/var/lib/sbctl/" low);

  # Read-only session/wallpaper/command path check (allows /nix/store and /run/current-system/sw).
  isSafeReadOnlyAbsPath = p: hasSafePathShape p;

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

  isSafeName =
    name:
    let
      len = builtins.stringLength name;
    in
    len >= 1
    && len <= 64
    && !(lib.hasPrefix "." name)
    && !(lib.hasPrefix "-" name)
    && builtins.match "[A-Za-z0-9._-]+" name != null;

  isSafeUsername =
    name:
    name != "root"
    && builtins.stringLength name >= 1
    && builtins.stringLength name <= 32
    && builtins.match "[a-z_][a-z0-9_-]*" name != null;

  socketPath = "${cfg.runtimeDir}/${cfg.socketName}";
  dmBin =
    if cfg.dmPackage != null then
      "${cfg.dmPackage}/bin/elysian-dm"
    else
      "/run/current-system/sw/bin/elysian-dm";
  greeterBin =
    if cfg.greeterPackage != null then
      "${cfg.greeterPackage}/bin/elysian-greeter"
    else
      "/run/current-system/sw/bin/elysian-greeter";

  dmExecArgs = [
    dmBin
    "--runtime-dir"
    cfg.runtimeDir
    "--socket-name"
    cfg.socketName
    "--vt"
    (toString cfg.vt)
    "--greeter-bin"
    greeterBin
    "--theme"
    cfg.theme
    "--compositor"
    cfg.compositorCommand
  ]
  ++ lib.concatMap (dir: [
    "--session-dir"
    dir
  ]) cfg.sessionDirs
  ++ lib.optionals (cfg.defaultSession != null) [
    "--default-session"
    cfg.defaultSession
  ]
  ++ lib.optionals (cfg.wallpaper != null) [
    "--wallpaper"
    cfg.wallpaper
  ]
  ++ lib.optionals (cfg.enableAutologin && cfg.autologinUser != null) [
    "--autologin-user"
    cfg.autologinUser
  ];

  runtimeDirUnitName =
    if lib.hasPrefix "/run/" cfg.runtimeDir && !(lib.hasInfix ".." cfg.runtimeDir) then
      lib.removePrefix "/run/" cfg.runtimeDir
    else
      null;

  pamConfigText = ''
    # PAM stack for Elysia clean-room display manager (elysian-dm / elysian-greeter).
    auth       include      system-auth
    account    include      system-auth
    password   include      system-auth
    session    include      system-auth
  '';
in
{
  options.services.elysianGreeter = {
    enable = lib.mkEnableOption "clean-room SDDM-modeled Elysia display manager and greeter";

    dmPackage = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "Optional package providing bin/elysian-dm.";
    };

    greeterPackage = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "Optional package providing bin/elysian-greeter.";
    };

    vt = lib.mkOption {
      type = lib.types.ints.between 1 12;
      default = 7;
      description = "Virtual terminal number assigned to the greeter display.";
    };

    runtimeDir = lib.mkOption {
      type = lib.types.str;
      default = "/run/elysian-dm";
      description = "Absolute non-root mutable directory for the elysian-dm IPC socket.";
    };

    socketName = lib.mkOption {
      type = lib.types.str;
      default = "dm.sock";
      description = "Unix domain socket basename served inside runtimeDir.";
    };

    sessionDirs = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [
        "/run/current-system/sw/share/wayland-sessions"
        "/run/current-system/sw/share/xsessions"
      ];
      description = "Read-only directories scanned for XDG .desktop session definitions.";
    };

    defaultSession = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional default session desktop basename (no path separators or traversal).";
    };

    theme = lib.mkOption {
      type = lib.types.str;
      default = "elysian-realm";
      description = "Greeter theme manifest identifier.";
    };

    wallpaper = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Optional read-only absolute path to greeter wallpaper asset.";
    };

    enableAutologin = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Enable automatic login into defaultSession for autologinUser.";
    };

    autologinUser = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      description = "Non-root username for autologin when enableAutologin is true.";
    };

    enableVulkan = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Enable Vulkan rendering backend for the greeter UI (falls back to software).";
    };

    compositorCommand = lib.mkOption {
      type = lib.types.str;
      default = "/run/current-system/sw/bin/elysian-kwin";
      description = "Read-only absolute path to the Wayland compositor executable launching the greeter.";
    };

    sandboxParentService = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Apply strict parent-service sandboxing (NoNewPrivileges, ProtectSystem = strict, ProtectHome = read-only, RestrictSUIDSGID, RestrictNamespaces) to elysian-dm.service. Defaults to false so live interactive PAM session launch can change UID/groups and write $HOME while keeping worker NNP and read-only home on the dropped-privilege elysian-greeter worker.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = isSafeAbsPath cfg.runtimeDir;
        message = "services.elysianGreeter.runtimeDir must be a safe absolute non-root path outside denied prefixes.";
      }
      {
        assertion = isSafeSocketName cfg.socketName;
        message = "services.elysianGreeter.socketName must match [A-Za-z0-9._-]+ (1..=64 bytes, no leading dot/dash).";
      }
      {
        assertion = builtins.stringLength socketPath <= 107;
        message = "services.elysianGreeter socket path (${socketPath}) exceeds Linux sun_path limit of 107 bytes.";
      }
      {
        assertion = lib.all isSafeReadOnlyAbsPath cfg.sessionDirs;
        message = "services.elysianGreeter.sessionDirs entries must be safe absolute paths without traversal.";
      }
      {
        assertion = cfg.defaultSession == null || isSafeName cfg.defaultSession;
        message = "services.elysianGreeter.defaultSession must be a safe basename without slashes or traversal.";
      }
      {
        assertion = isSafeName cfg.theme;
        message = "services.elysianGreeter.theme must match [A-Za-z0-9._-]+ (1..=64 bytes, no leading dot/dash).";
      }
      {
        assertion = cfg.wallpaper == null || isSafeReadOnlyAbsPath cfg.wallpaper;
        message = "services.elysianGreeter.wallpaper must be a safe absolute path without traversal.";
      }
      {
        assertion = isSafeReadOnlyAbsPath cfg.compositorCommand;
        message = "services.elysianGreeter.compositorCommand must be a safe absolute path without traversal.";
      }
      {
        assertion = !cfg.enableAutologin || (cfg.autologinUser != null && isSafeUsername cfg.autologinUser);
        message = "services.elysianGreeter.enableAutologin requires a valid non-root autologinUser.";
      }
    ];

    users.groups.elysian-greeter = { };

    users.users.elysian-greeter = {
      isSystemUser = true;
      group = "elysian-greeter";
      extraGroups = [
        "video"
        "render"
        "input"
      ];
      description = "Unprivileged Elysia greeter UI worker user";
    };

    systemd.tmpfiles.rules = [
      "d ${cfg.runtimeDir} 0750 root elysian-greeter -"
    ];

    environment.etc."pam.d/elysian-greeter".text = pamConfigText;

    systemd.services.elysian-dm = {
      description = "Elysia clean-room SDDM-modeled display manager daemon";
      after = [
        "systemd-tmpfiles-setup.service"
        "systemd-user-sessions.service"
        "elysian-pipewire.service"
      ];
      conflicts = [ "getty@tty${toString cfg.vt}.service" ];
      wantedBy = [ "graphical.target" ];

      environment = {
        ELYSIAN_DM_RUNTIME_DIR = cfg.runtimeDir;
        ELYSIAN_DM_SOCKET_NAME = cfg.socketName;
        ELYSIAN_DM_SOCKET_PATH = socketPath;
        ELYSIAN_DM_VT = toString cfg.vt;
        ELYSIAN_GREETER_USER = "elysian-greeter";
        ELYSIAN_GREETER_THEME = cfg.theme;
        ELYSIAN_GREETER_VULKAN = if cfg.enableVulkan then "1" else "0";
        ELYSIAN_GREETER_WORKER_NNP = "1";
        ELYSIAN_GREETER_WORKER_PROTECT_HOME = "read-only";
        ELYSIAN_GREETER_COMPOSITOR = cfg.compositorCommand;
        ELYSIAN_GREETER_PAM_SERVICE = "elysian-greeter";
      };

      serviceConfig = {
        ExecStart = lib.escapeShellArgs dmExecArgs;
        Restart = "on-failure";
        RestartSec = "2s";
        RuntimeDirectory = lib.mkIf (runtimeDirUnitName != null) runtimeDirUnitName;
        RuntimeDirectoryMode = "0750";
        # elysian-dm always enforces NoNewPrivileges and read-only home on the
        # dropped-privilege elysian-greeter worker; parent-service restrictions
        # are gated on sandboxParentService so live PAM launches can switch UIDs.
        NoNewPrivileges = cfg.sandboxParentService;
        PrivateTmp = true;
        ProtectSystem = if cfg.sandboxParentService then "strict" else "full";
        ProtectHome = if cfg.sandboxParentService then "read-only" else false;
        ProtectKernelTunables = true;
        ProtectKernelModules = true;
        ProtectControlGroups = true;
        RestrictSUIDSGID = cfg.sandboxParentService;
        RestrictNamespaces = cfg.sandboxParentService;
        LockPersonality = true;
        ReadWritePaths = [ cfg.runtimeDir ];
      };
    };
  };
}
