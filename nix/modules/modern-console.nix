{
  config,
  lib,
  pkgs,
  ...
}:

# Declarative modern DRM-KMS boot and VT console module (DAB-732).
#
# Safety gate:
#   `elysian.console.modern.enable` defaults to `false` so existing virtual
#   console and getty configurations remain untouched until explicitly opted in.
let
  cfg = config.elysian.console.modern;
  effectiveFontSize = builtins.floor (cfg.fontSize * cfg.hidpiScale);

  # WCAG AAA (>= 7:1) palette matching PhiLia093 high-contrast mode.
  aaaPalette = {
    palette = "custom";
    palette-black = "0, 0, 0";
    palette-white = "255, 255, 255";
    palette-light-white = "255, 255, 255";
    palette-foreground = "255, 255, 255";
    palette-background = "0, 0, 0";
    palette-yellow = "255, 255, 0";
    palette-light-yellow = "255, 255, 0";
  };

  elysianPalette = {
    palette = "custom";
    palette-foreground = "46, 30, 72";
    palette-background = "252, 248, 252";
    palette-magenta = "154, 27, 87";
    palette-light-magenta = "244, 114, 182";
    palette-yellow = "138, 92, 22";
  };

  selectedPalette = if cfg.highContrast then aaaPalette else elysianPalette;
in
{
  options.elysian.console.modern = {
    enable = lib.mkEnableOption ''
      modern KMSCON / DRM-KMS console with TrueType/Nerd Font HiDPI scaling,
      24-bit TrueColor, scrollback/search, mouse selection, OSC 52 clipboard
      bridge, WCAG AAA high-contrast toggle, and seamless Plymouth handoff
    '';

    fontName = lib.mkOption {
      type = lib.types.str;
      default = "JetBrainsMono Nerd Font";
      description = "TrueType/Nerd Font family rendered by kmscon via fontconfig.";
    };

    fontSize = lib.mkOption {
      type = lib.types.ints.positive;
      default = 14;
      description = "Base console font size in points at 1x scaling.";
    };

    hidpiScale = lib.mkOption {
      type = lib.types.enum [
        1
        2
        3
      ];
      default = 1;
      description = "Integer HiDPI scaling factor matching PhiLia093 (1x, 2x, or 3x).";
    };

    scrollbackLines = lib.mkOption {
      type = lib.types.ints.positive;
      default = 10000;
      description = "Number of scrollback lines retained per VT for smooth scrolling and search.";
    };

    hwAccel = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Enable kmscon OpenGL/DRM hardware acceleration (requires hardware.graphics.enable).";
    };

    useLibseat = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Use libseat for unprivileged DRM/input seat management.";
    };

    useXkbConfig = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Inherit XKB keyboard layout settings from services.xserver.xkb.";
    };

    enableMouseClipboard = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Enable mouse drag-select/paste, Ctrl+Shift+C/V hints, and OSC 52 clipboard bridge.";
    };

    osc52MaxBytes = lib.mkOption {
      type = lib.types.ints.positive;
      default = 65536;
      description = "Maximum decoded payload size accepted by elysian-clipboard-bridge.";
    };

    highContrast = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Enable WCAG AAA (>= 7:1) high-contrast console palette matching PhiLia093.";
    };

    seamlessBootHandoff = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Coordinate Plymouth splash handoff cleanly into kmsconvt@ without flicker.";
    };

    enableStatusBar = lib.mkOption {
      type = lib.types.bool;
      default = true;
      description = "Install and expose elysian-clipboard-bridge status-bar helper.";
    };

    extraKmsconConfig = lib.mkOption {
      type = lib.types.attrsOf (
        lib.types.oneOf [
          lib.types.bool
          lib.types.int
          lib.types.str
        ]
      );
      default = { };
      description = "Additional kmscon.conf(5) settings merged into services.kmscon.config.";
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.osc52MaxBytes <= 1048576;
        message = "elysian.console.modern.osc52MaxBytes must not exceed 1 MiB (1048576).";
      }
    ];

    fonts = {
      fontconfig.enable = true;
      packages = [
        pkgs.nerd-fonts.jetbrains-mono
        pkgs.hack-font
      ];
    };

    services.kmscon = {
      enable = true;
      useXkbConfig = cfg.useXkbConfig;
      config = {
        term = "xterm-256color";
        font-engine = "pango";
        font-name = cfg.fontName;
        font-size = effectiveFontSize;
        sb-size = cfg.scrollbackLines;
        hwaccel = cfg.hwAccel;
        libseat = cfg.useLibseat;
        grab-scroll-up = "<Shift>Page_Up";
        grab-scroll-down = "<Shift>Page_Down";
        grab-zoom-in = "<Ctrl><Shift>plus";
        grab-zoom-out = "<Ctrl><Shift>minus";
      }
      // selectedPalette
      // lib.optionalAttrs cfg.enableMouseClipboard {
        mouse = true;
      }
      // cfg.extraKmsconConfig;
    };

    boot.plymouth.enable = lib.mkIf cfg.seamlessBootHandoff (lib.mkDefault true);

    systemd.services."kmsconvt@" = lib.mkIf cfg.seamlessBootHandoff {
      after = [ "plymouth-quit-wait.service" ];
    };

    environment.variables = {
      COLORTERM = "truecolor";
      ELYSIAN_CONSOLE_MODERN = "1";
      ELYSIAN_CONSOLE_HIGH_CONTRAST = if cfg.highContrast then "1" else "0";
      ELYSIAN_OSC52_CLIPBOARD = if cfg.enableMouseClipboard then "1" else "0";
      ELYSIAN_OSC52_MAX_BYTES = toString cfg.osc52MaxBytes;
      ELYSIAN_CONSOLE_SHORTCUT_COPY = "Ctrl+Shift+C";
      ELYSIAN_CONSOLE_SHORTCUT_PASTE = "Ctrl+Shift+V";
      ELYSIAN_CONSOLE_STATUS_BAR = if cfg.enableStatusBar then "1" else "0";
    };
  };
}
