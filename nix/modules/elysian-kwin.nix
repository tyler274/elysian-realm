# Opt-in declarative zero-IFD NixOS module for Elysia's clean-room Vulkan
# KWin-parity Wayland compositor (DAB-3669, Milestone M66.4).
# Defaults to `enable = false` so importing this module is side-effect free.
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.elysianKwin;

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

  isSafeRuleName =
    name:
    let
      len = builtins.stringLength name;
    in
    len >= 1 && len <= 64 && builtins.match "[A-Za-z0-9._ -]+" name != null;

  waylandSocketPath = "${cfg.runtimeDir}/${cfg.socketName}";
  controlSocketPath = "${cfg.runtimeDir}/${cfg.controlSocketName}";

  compositorBin =
    if cfg.enableRtCapWrapper then
      "/run/wrappers/bin/elysian-kwin"
    else if cfg.package != null then
      "${cfg.package}/bin/elysian-kwin"
    else
      "/run/current-system/sw/bin/elysian-kwin";

  execLine = lib.escapeShellArgs [
    compositorBin
    "--wayland-socket"
    waylandSocketPath
    "--control-socket"
    controlSocketPath
    "--rules"
    "/etc/elysian-kwin/window-rules.json"
  ];

  desktopEntryText = ''
    [Desktop Entry]
    Name=Elysian KWin (Wayland)
    Comment=Clean-room Vulkan Wayland compositor
    Exec=${execLine}
    Type=Application
    DesktopNames=ElysianKWin;KDE
  '';

  sessionPackage =
    (pkgs.writeTextDir "share/wayland-sessions/elysian-kwin.desktop" desktopEntryText).overrideAttrs
      (_: {
        passthru.providedSessions = [ "elysian-kwin" ];
      });

  windowRuleModule = lib.types.submodule {
    options = {
      name = lib.mkOption {
        type = lib.types.str;
        description = "Short identifier for the window rule (1..=64 bytes).";
      };

      matchAppId = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional Wayland app_id / X11 class matcher.";
      };

      matchTitle = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Optional window title matcher.";
      };

      desktop = lib.mkOption {
        type = lib.types.nullOr lib.types.ints.positive;
        default = null;
        description = "Optional target virtual desktop index (1-based).";
      };

      floating = lib.mkOption {
        type = lib.types.nullOr lib.types.bool;
        default = null;
        description = "Optional floating window override.";
      };

      fullscreen = lib.mkOption {
        type = lib.types.nullOr lib.types.bool;
        default = null;
        description = "Optional fullscreen override.";
      };

      above = lib.mkOption {
        type = lib.types.nullOr lib.types.bool;
        default = null;
        description = "Optional keep-above stacking override.";
      };

      skipTaskbar = lib.mkOption {
        type = lib.types.nullOr lib.types.bool;
        default = null;
        description = "Optional hide-from-taskbar override.";
      };

      directScanout = lib.mkOption {
        type = lib.types.nullOr lib.types.bool;
        default = null;
        description = "Optional per-window direct scanout eligibility override.";
      };

      quickTile = lib.mkOption {
        type = lib.types.nullOr (
          lib.types.enum [
            "none"
            "left"
            "right"
            "top"
            "bottom"
            "top-left"
            "top-right"
            "bottom-left"
            "bottom-right"
            "maximize"
          ]
        );
        default = null;
        description = "Optional initial Quick Tile placement.";
      };
    };
  };

  windowRulesJson = builtins.toJSON {
    schema = "elysian-kwin-window-rules/v1";
    rules = cfg.windowRules;
  };
in
{
  options.services.elysianKwin = {
    enable = lib.mkEnableOption "clean-room Elysia Vulkan KWin-parity Wayland compositor";

    package = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = null;
      description = "Optional package providing bin/elysian-kwin and bin/elysian-kwin-cli.";
    };

    enableVulkan14 = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Enable Vulkan 1.4 dynamic-rendering compositor pipeline features.";
    };

    enableDirectScanout = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Enable zero-copy KMS direct scanout for eligible fullscreen surfaces.";
    };

    enableVrr = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Enable Variable Refresh Rate (VRR) / Adaptive Sync pacing.";
    };

    enableHdr = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Enable HDR10 PQ color management and tone mapping.";
    };

    enableTearingControl = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Enable wp_tearing_control_v1 async presentation for low-latency fullscreen clients.";
    };

    enableXwayland = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Enable rootless XWayland bridge state machine for legacy X11 clients.";
    };

    runtimeDir = lib.mkOption {
      type = lib.types.str;
      default = "/run/elysian-kwin";
      description = "Safe mutable absolute directory for Wayland and control IPC sockets (never under /nix/store).";
    };

    socketName = lib.mkOption {
      type = lib.types.str;
      default = "wayland-0";
      description = "Wayland Unix domain socket basename served inside runtimeDir.";
    };

    controlSocketName = lib.mkOption {
      type = lib.types.str;
      default = "control.sock";
      description = "Control IPC Unix domain socket basename served inside runtimeDir.";
    };

    enableRtCapWrapper = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Install an opt-in security.wrappers.elysian-kwin wrapper granting cap_sys_nice+ep.";
    };

    windowRules = lib.mkOption {
      type = lib.types.listOf windowRuleModule;
      default = [ ];
      description = "Declarative KWin window rules serialized to /etc/elysian-kwin/window-rules.json.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = isSafeAbsPath cfg.runtimeDir;
        message = "services.elysianKwin.runtimeDir (${cfg.runtimeDir}) must be a safe mutable absolute path (never under /nix/store or sensitive prefixes).";
      }
      {
        assertion = isSafeSocketName cfg.socketName;
        message = "services.elysianKwin.socketName (${cfg.socketName}) must match [A-Za-z0-9._-]+ (1..=64 bytes, no leading dot/dash).";
      }
      {
        assertion = isSafeSocketName cfg.controlSocketName;
        message = "services.elysianKwin.controlSocketName (${cfg.controlSocketName}) must match [A-Za-z0-9._-]+ (1..=64 bytes, no leading dot/dash).";
      }
      {
        assertion = cfg.socketName != cfg.controlSocketName;
        message = "services.elysianKwin.socketName and controlSocketName must differ.";
      }
      {
        assertion = builtins.stringLength waylandSocketPath <= 107;
        message = "services.elysianKwin Wayland socket path (${waylandSocketPath}) exceeds Linux sun_path limit of 107 bytes.";
      }
      {
        assertion = builtins.stringLength controlSocketPath <= 107;
        message = "services.elysianKwin control socket path (${controlSocketPath}) exceeds Linux sun_path limit of 107 bytes.";
      }
      {
        assertion = !cfg.enableRtCapWrapper || cfg.package != null;
        message = "services.elysianKwin.package must be set when enableRtCapWrapper is true.";
      }
      {
        assertion = lib.all (r: isSafeRuleName r.name) cfg.windowRules;
        message = "services.elysianKwin.windowRules entries must have name matching [A-Za-z0-9._ -]+ (1..=64 bytes).";
      }
      {
        assertion = lib.all (r: r.matchAppId != null || r.matchTitle != null) cfg.windowRules;
        message = "services.elysianKwin.windowRules entries must specify at least one of matchAppId or matchTitle.";
      }
    ];

    # Sticky bit (1770) allows unprivileged video-group session users to create
    # their own 0700 subdirectories/sockets without deleting others' entries.
    # Session clients should still prefer XDG_RUNTIME_DIR when present.
    systemd.tmpfiles.rules = [
      "d ${cfg.runtimeDir} 1770 root video -"
    ];

    services.displayManager.sessionPackages = [ sessionPackage ];

    environment.systemPackages = lib.optional (cfg.package != null) cfg.package;

    environment.etc = {
      "elysian-kwin/window-rules.json" = {
        mode = "0644";
        text = windowRulesJson;
      };
      "elysian-kwin/elysian-kwin.desktop" = {
        mode = "0644";
        text = desktopEntryText;
      };
    };

    security.wrappers.elysian-kwin = lib.mkIf (cfg.enableRtCapWrapper && cfg.package != null) {
      owner = "root";
      group = "root";
      capabilities = "cap_sys_nice+ep";
      source = "${cfg.package}/bin/elysian-kwin";
    };

    environment.variables = {
      WAYLAND_DISPLAY = cfg.socketName;
      XDG_SESSION_TYPE = "wayland";
      ELYSIAN_KWIN_RUNTIME_DIR = cfg.runtimeDir;
      ELYSIAN_KWIN_WAYLAND_SOCKET = waylandSocketPath;
      ELYSIAN_KWIN_CONTROL_SOCKET = controlSocketPath;
      ELYSIAN_KWIN_WINDOW_RULES = "/etc/elysian-kwin/window-rules.json";
      ELYSIAN_KWIN_VULKAN14 = if cfg.enableVulkan14 then "1" else "0";
      ELYSIAN_KWIN_DIRECT_SCANOUT = if cfg.enableDirectScanout then "1" else "0";
      ELYSIAN_KWIN_VRR = if cfg.enableVrr then "1" else "0";
      ELYSIAN_KWIN_HDR = if cfg.enableHdr then "1" else "0";
      ELYSIAN_KWIN_TEARING_CONTROL = if cfg.enableTearingControl then "1" else "0";
      ELYSIAN_KWIN_XWAYLAND = if cfg.enableXwayland then "1" else "0";
    };
  };
}
