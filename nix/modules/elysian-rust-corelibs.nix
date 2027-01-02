# Opt-in declarative zero-IFD NixOS overlay module for M67.4 pure-Rust core
# library drop-ins: libxml2.so.16, libexpat.so.1, libdbus-1.so.3 (zbus or
# dbus-broker), and util-linux (libblkid.so.1, libuuid.so.1, libmount.so.1).
# Refs DAB-3673.
# Defaults to `enable = false` so importing this module on L0 Cyrene is a no-op.
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.elysian.rustCorelibs;

  # Strict path guard for mutable runtime overlay directories and report files.
  # Denies immutable /nix/store, traversal, user-writable, and sensitive paths.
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

  enabledTargets =
    lib.optional cfg.xml.enableLibxml2 {
      soname = "libxml2.so.16";
      pkg = cfg.xml.libxml2Package;
    }
    ++ lib.optional cfg.xml.enableExpat {
      soname = "libexpat.so.1";
      pkg = cfg.xml.expatPackage;
    }
    ++ lib.optional cfg.dbus.enable {
      soname = "libdbus-1.so.3";
      pkg = cfg.dbus.package;
    }
    ++ lib.optional cfg.utilLinux.enableBlkid {
      soname = "libblkid.so.1";
      pkg = cfg.utilLinux.blkidPackage;
    }
    ++ lib.optional cfg.utilLinux.enableUuid {
      soname = "libuuid.so.1";
      pkg = cfg.utilLinux.uuidPackage;
    }
    ++ lib.optional cfg.utilLinux.enableMount {
      soname = "libmount.so.1";
      pkg = cfg.utilLinux.mountPackage;
    };

  overlayDir = pkgs.runCommand "elysian-rust-corelibs-overlay" { } (
    ''
      mkdir -p "$out/lib"
    ''
    + lib.concatMapStringsSep "\n" (entry: ''
      if [ -e "${entry.pkg}/lib/${entry.soname}" ]; then
        ln -s "${entry.pkg}/lib/${entry.soname}" "$out/lib/${entry.soname}"
      fi
    '') enabledTargets
  );
in
{
  options.elysian.rustCorelibs = {
    enable = lib.mkEnableOption "opt-in M67.4 pure-Rust core library drop-in overlays (libxml2, expat, dbus, util-linux)";

    overlayLibDir = lib.mkOption {
      type = lib.types.str;
      default = "/run/elysian-rust-corelibs/lib";
      description = "Absolute mutable directory exposing enabled core library symlinks when enableOverlayLdLink is set.";
    };

    reportPath = lib.mkOption {
      type = lib.types.str;
      default = "/var/lib/elysian-rust-corelibs/symbols.json";
      description = "Absolute mutable path for symbol-demand audit JSON output.";
    };

    enableOverlayLdLink = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Materialize enabled SONAME symlinks under overlayLibDir via systemd-tmpfiles.";
    };

    xml = {
      enableLibxml2 = lib.mkEnableOption "pure-Rust libxml2.so.16 drop-in (quick-xml / roxmltree C-ABI shim)";
      libxml2Package = lib.mkOption {
        type = lib.types.nullOr lib.types.package;
        default = null;
        description = "Derivation providing lib/libxml2.so.16.";
      };

      enableExpat = lib.mkEnableOption "pure-Rust libexpat.so.1 drop-in (quick-xml C-ABI shim)";
      expatPackage = lib.mkOption {
        type = lib.types.nullOr lib.types.package;
        default = null;
        description = "Derivation providing lib/libexpat.so.1.";
      };
    };

    dbus = {
      enable = lib.mkEnableOption "pure-Rust/brokered libdbus-1.so.3 drop-in (zbus or dbus-broker)";
      backend = lib.mkOption {
        type = lib.types.enum [
          "zbus"
          "dbus-broker"
        ];
        default = "zbus";
        description = "Selected D-Bus replacement backend for libdbus-1.so.3 consumers.";
      };
      package = lib.mkOption {
        type = lib.types.nullOr lib.types.package;
        default = null;
        description = "Derivation providing lib/libdbus-1.so.3 (or companion broker package).";
      };
    };

    utilLinux = {
      enableBlkid = lib.mkEnableOption "pure-Rust libblkid.so.1 drop-in";
      blkidPackage = lib.mkOption {
        type = lib.types.nullOr lib.types.package;
        default = null;
        description = "Derivation providing lib/libblkid.so.1.";
      };

      enableUuid = lib.mkEnableOption "pure-Rust libuuid.so.1 drop-in (uuid C-ABI shim)";
      uuidPackage = lib.mkOption {
        type = lib.types.nullOr lib.types.package;
        default = null;
        description = "Derivation providing lib/libuuid.so.1.";
      };

      enableMount = lib.mkEnableOption "pure-Rust libmount.so.1 drop-in";
      mountPackage = lib.mkOption {
        type = lib.types.nullOr lib.types.package;
        default = null;
        description = "Derivation providing lib/libmount.so.1.";
      };
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = isSafeAbsPath cfg.overlayLibDir;
        message = "elysian.rustCorelibs.overlayLibDir must be a safe absolute mutable path (denies /nix/store, /tmp, /var/tmp, /home, /root, and traversal).";
      }
      {
        assertion = isSafeAbsPath cfg.reportPath;
        message = "elysian.rustCorelibs.reportPath must be a safe absolute mutable path (denies /nix/store, /tmp, /var/tmp, /home, /root, and traversal).";
      }
      {
        assertion = cfg.overlayLibDir != cfg.reportPath;
        message = "elysian.rustCorelibs.overlayLibDir and reportPath must be distinct paths.";
      }
      {
        assertion = !cfg.xml.enableLibxml2 || cfg.xml.libxml2Package != null;
        message = "elysian.rustCorelibs.xml.libxml2Package must be set when enableLibxml2 = true.";
      }
      {
        assertion = !cfg.xml.enableExpat || cfg.xml.expatPackage != null;
        message = "elysian.rustCorelibs.xml.expatPackage must be set when enableExpat = true.";
      }
      {
        assertion = !cfg.dbus.enable || cfg.dbus.package != null;
        message = "elysian.rustCorelibs.dbus.package must be set when dbus.enable = true.";
      }
      {
        assertion = !cfg.utilLinux.enableBlkid || cfg.utilLinux.blkidPackage != null;
        message = "elysian.rustCorelibs.utilLinux.blkidPackage must be set when enableBlkid = true.";
      }
      {
        assertion = !cfg.utilLinux.enableUuid || cfg.utilLinux.uuidPackage != null;
        message = "elysian.rustCorelibs.utilLinux.uuidPackage must be set when enableUuid = true.";
      }
      {
        assertion = !cfg.utilLinux.enableMount || cfg.utilLinux.mountPackage != null;
        message = "elysian.rustCorelibs.utilLinux.mountPackage must be set when enableMount = true.";
      }
    ];

    environment.etc."elysian-rust-corelibs/manifest.json".text = builtins.toJSON {
      schema = "elysian-rust-corelibs-manifest/v1";
      ticket = "DAB-3673";
      milestone = "M67.4";
      dbusBackend = cfg.dbus.backend;
      overlayLibDir = cfg.overlayLibDir;
      reportPath = cfg.reportPath;
      targets = map (e: e.soname) enabledTargets;
    };

    environment.systemPackages = lib.optional (enabledTargets != [ ]) overlayDir;

    systemd.tmpfiles.rules = [
      "d ${dirOf cfg.reportPath} 0750 root root -"
    ]
    ++ lib.optionals cfg.enableOverlayLdLink (
      [
        "d ${cfg.overlayLibDir} 0755 root root -"
      ]
      ++ map (
        entry: "L+ ${cfg.overlayLibDir}/${entry.soname} - - - - ${entry.pkg}/lib/${entry.soname}"
      ) enabledTargets
    );
  };
}
