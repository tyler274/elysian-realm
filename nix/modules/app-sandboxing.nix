{
  config,
  lib,
  pkgs,
  ...
}:

# Hardened application sandboxing module for Flatpak, Snap (strict declarative
# AppArmor/cgroupv2/seccomp confinement), AppImage (unprivileged bubblewrap or
# firejail), Firejail Cyrene-compatible wrappers, Bubblewrap, and AppArmor
# (`elysian.sandboxing.*`, DAB-736).
#
# Opt-in: `elysian.sandboxing.enable` defaults to `false` so existing hosts
# remain untouched until explicitly enabled.
let
  cfg = config.elysian.sandboxing;

  flatpakOverrideText =
    let
      fsTokens =
        lib.optional (!cfg.flatpak.allowHost) "!host"
        ++ lib.optional (!cfg.flatpak.allowHome) "!home"
        ++ cfg.flatpak.extraFilesystems;
      sockTokens =
        lib.optional (!cfg.flatpak.allowX11) "!x11"
        ++ [
          "wayland"
          "pulseaudio"
        ]
        ++ cfg.flatpak.extraSockets;
    in
    ''
      [Context]
      filesystems=${lib.concatStringsSep ";" fsTokens}
      sockets=${lib.concatStringsSep ";" sockTokens}
      ${lib.concatStringsSep "\n" cfg.flatpak.extraOverrides}
    '';

  snapPolicyJson = builtins.toJSON {
    schema = "elysian-snap-policy/v1";
    defaultConfinement = "strict";
    allowClassicSnaps = cfg.snap.allowClassicSnaps;
    storageDir = cfg.snap.storageDir;
    cgroupMemoryMax = cfg.snap.cgroupMemoryMax;
    apparmorProfile = "elysian-snap-strict";
    seccomp = true;
    deniedPaths = [
      "/etc/shadow"
      "/var/lib/sbctl"
      "~/.ssh"
    ];
  };

  snapApparmorProfile = ''
    abi <abi/3.0>,
    include <tunables/global>

    profile elysian-snap-strict flags=(attach_disconnected,mediate_deleted) {
      include <abstractions/base>
      include <abstractions/wayland>

      # Deny sensitive credentials and boot-signing state unconditionally.
      deny /etc/shadow rwxkl,
      deny /etc/shadow- rwxkl,
      deny /var/lib/sbctl/** rwxkl,
      deny owner @{HOME}/.ssh/** rwxkl,
      deny /root/.ssh/** rwxkl,
      deny /dev/nvme* rwkl,
      deny /dev/sd* rwkl,

      # Permit strict snap storage and runtime tmpfs only.
      ${cfg.snap.storageDir}/** mrk,
      /run/user/[0-9]*/wayland-* rw,
      /run/user/[0-9]*/pipewire-* rw,
      /tmp/** rwk,
    }
  '';

  snapExecLauncher = pkgs.writeShellScriptBin "elysian-snap-exec" ''
    set -euo pipefail
    policy_file="/etc/elysian/sandboxing/snap-policy.json"
    confinement="strict"
    if [ "$#" -lt 2 ]; then
      echo "usage: elysian-snap-exec [--classic] <snap-name> <command> [args...]" >&2
      exit 2
    fi
    if [ "$1" = "--classic" ]; then
      confinement="classic"
      shift
    fi
    snap_name="$1"
    shift
    if [ "$confinement" = "classic" ]; then
      if ! ${pkgs.jq}/bin/jq -e --arg name "$snap_name" '.allowClassicSnaps | index($name) != null' "$policy_file" >/dev/null 2>&1; then
        echo "elysian-snap-exec: refusing classic confinement for '$snap_name' (not in allowClassicSnaps)" >&2
        exit 1
      fi
      exec "$@"
    fi
    app_home="''${HOME}/.local/share/elysian-snap-homes/''${snap_name}"
    mkdir -p "$app_home"
    if command -v systemd-run >/dev/null 2>&1; then
      exec systemd-run --user --scope \
        -p "MemoryMax=${cfg.snap.cgroupMemoryMax}" \
        -- \
        ${pkgs.bubblewrap}/bin/bwrap \
          --unshare-all \
          --share-net \
          --die-with-parent \
          --new-session \
          --ro-bind /nix/store /nix/store \
          --ro-bind /etc/resolv.conf /etc/resolv.conf \
          --dev /dev \
          --proc /proc \
          --tmpfs /tmp \
          --tmpfs "''${XDG_RUNTIME_DIR:-/run/user/$(id -u)}" \
          --bind "$app_home" "''${HOME}" \
          --ro-bind-try "''${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/wayland-0" "''${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/wayland-0" \
          --ro-bind-try "''${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/pipewire-0" "''${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/pipewire-0" \
          --setenv HOME "''${HOME}" \
          -- "$@"
    fi
    exec ${pkgs.bubblewrap}/bin/bwrap \
      --unshare-all \
      --share-net \
      --die-with-parent \
      --new-session \
      --ro-bind /nix/store /nix/store \
      --dev /dev \
      --proc /proc \
      --tmpfs /tmp \
      --tmpfs "''${XDG_RUNTIME_DIR:-/run/user/$(id -u)}" \
      --bind "$app_home" "''${HOME}" \
      -- "$@"
  '';

  appimageLauncher = pkgs.writeShellScriptBin "elysian-appimage-run" ''
    set -euo pipefail
    if [ "$#" -lt 1 ]; then
      echo "usage: elysian-appimage-run <file.AppImage> [args...]" >&2
      exit 2
    fi
    appimage_path="$(readlink -f "$1")"
    shift
    if [ ! -f "$appimage_path" ]; then
      echo "elysian-appimage-run: file not found: $appimage_path" >&2
      exit 1
    fi
    base_name="$(basename "$appimage_path")"
    app_id="$(printf '%s' "$base_name" | tr -cd 'A-Za-z0-9._-')"
    [ -n "$app_id" ] || app_id="app"
    isolated_home="''${HOME}/${cfg.appimage.isolatedHomeRoot}/''${app_id}"
    mkdir -p "$isolated_home"
    runtime_dir="''${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
    ${
      if cfg.appimage.backend == "firejail" then
        ''
          exec ${pkgs.firejail}/bin/firejail \
            --noroot \
            --nonewprivs \
            --nogroups \
            --seccomp \
            --caps.drop=all \
            --private="$isolated_home" \
            --private-tmp \
            --blacklist="''${HOME}/.ssh" \
            --blacklist=/etc/shadow \
            --blacklist=/var/lib/sbctl \
            ${lib.optionalString (!cfg.appimage.allowX11) "--nox11"} \
            -- "${pkgs.appimage-run}/bin/appimage-run" "$appimage_path" "$@"
        ''
      else
        ''
          bwrap_args=(
            --unshare-all
            --share-net
            --die-with-parent
            --new-session
            --ro-bind /nix/store /nix/store
            --ro-bind "$appimage_path" "/app/$base_name"
            --ro-bind-try /etc/resolv.conf /etc/resolv.conf
            --ro-bind-try /etc/ssl/certs /etc/ssl/certs
            --ro-bind-try /etc/fonts /etc/fonts
            --dev /dev
            --proc /proc
            --tmpfs /tmp
            --tmpfs "$runtime_dir"
            --bind "$isolated_home" "$HOME"
            --ro-bind-try "$runtime_dir/wayland-0" "$runtime_dir/wayland-0"
            --ro-bind-try "$runtime_dir/pipewire-0" "$runtime_dir/pipewire-0"
            --ro-bind-try "$runtime_dir/dbus-1" "$runtime_dir/dbus-1"
            --setenv HOME "$HOME"
            --setenv XDG_RUNTIME_DIR "$runtime_dir"
            --setenv DISPLAY ""
          )
          ${lib.optionalString cfg.appimage.allowX11 ''
            if [ -d /tmp/.X11-unix ]; then
              bwrap_args+=(--ro-bind-try /tmp/.X11-unix /tmp/.X11-unix)
            fi
          ''}
          exec ${pkgs.bubblewrap}/bin/bwrap "''${bwrap_args[@]}" -- "${pkgs.appimage-run}/bin/appimage-run" "/app/$base_name" "$@"
        ''
    }
  '';

  bwrapProfileGen = pkgs.writeShellScriptBin "elysian-bwrap-run" ''
    set -euo pipefail
    if [ "$#" -lt 2 ]; then
      echo "usage: elysian-bwrap-run <app-id> <command> [args...]" >&2
      exit 2
    fi
    app_id="$(printf '%s' "$1" | tr -cd 'A-Za-z0-9._-')"
    [ -n "$app_id" ] || { echo "elysian-bwrap-run: invalid app-id" >&2; exit 2; }
    shift
    isolated_home="''${HOME}/.local/share/elysian-bwrap-homes/''${app_id}"
    mkdir -p "$isolated_home"
    runtime_dir="''${XDG_RUNTIME_DIR:-/run/user/$(id -u)}"
    exec ${pkgs.bubblewrap}/bin/bwrap \
      --unshare-all \
      --die-with-parent \
      --new-session \
      --ro-bind /nix/store /nix/store \
      --dev /dev \
      --proc /proc \
      --tmpfs /tmp \
      --tmpfs "$runtime_dir" \
      --bind "$isolated_home" "$HOME" \
      --ro-bind-try "$runtime_dir/wayland-0" "$runtime_dir/wayland-0" \
      --ro-bind-try "$runtime_dir/pipewire-0" "$runtime_dir/pipewire-0" \
      --setenv HOME "$HOME" \
      --setenv XDG_RUNTIME_DIR "$runtime_dir" \
      -- "$@"
  '';

  sandboxCheckHelper = pkgs.writeShellScriptBin "elysian-sandbox-check" ''
    set -euo pipefail
    echo "apparmor_enabled=$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null || echo unknown)"
    echo "userns_clone=$(cat /proc/sys/kernel/unprivileged_userns_clone 2>/dev/null || echo unknown)"
    echo "no_new_privs=$(awk '/NoNewPrivs:/ {print $2}' /proc/self/status 2>/dev/null || echo unknown)"
    echo "seccomp=$(awk '/Seccomp:/ {print $2}' /proc/self/status 2>/dev/null || echo unknown)"
    echo "bwrap=$(command -v bwrap || echo missing)"
    echo "firejail=$(command -v firejail || echo missing)"
    echo "flatpak=$(command -v flatpak || echo missing)"
  '';

  cyreneFirejailApps = [
    {
      name = "firefox";
      attr = "firefox";
      bin = "firefox";
      profile = "firefox.profile";
    }
    {
      name = "signal-desktop";
      attr = "signal-desktop";
      bin = "signal-desktop";
      profile = "signal-desktop.profile";
    }
    {
      name = "thunderbird";
      attr = "thunderbird";
      bin = "thunderbird";
      profile = "thunderbird.profile";
    }
    {
      name = "fractal";
      attr = "fractal";
      bin = "fractal";
      profile = "fractal.profile";
    }
    {
      name = "halloy";
      attr = "halloy";
      bin = "halloy";
      profile = "halloy.profile";
    }
    {
      name = "microsoft-edge";
      attr = "microsoft-edge";
      bin = "microsoft-edge";
      profile = "microsoft-edge.profile";
      unfree = true;
    }
  ];

  baseLocalFragment = ''
    # Elysian hardened Firejail local fragment (DAB-736)
    noroot
    nogroups
    nonewprivs
    seccomp
    caps.drop all
    private-tmp
    blacklist ''${HOME}/.ssh
    blacklist /etc/shadow
    blacklist /etc/shadow-
    blacklist /var/lib/sbctl
    ${lib.optionalString (!cfg.firejail.allowX11) "x11 none"}
  '';

  firejailWrappedAttrs = lib.listToAttrs (
    lib.concatMap (
      app:
      lib.optional
        (
          builtins.elem app.name cfg.firejail.enabledApps
          && (pkgs ? ${app.attr})
          && (!(app.unfree or false) || (pkgs.config.allowUnfree or false))
        )
        {
          name = app.name;
          value = {
            executable = "${lib.getBin pkgs.${app.attr}}/bin/${app.bin}";
            profile = "${pkgs.firejail}/etc/firejail/${app.profile}";
            extraArgs = [
              "--noroot"
              "--nonewprivs"
              "--seccomp"
              "--caps.drop=all"
              "--private-tmp"
              "--blacklist=\${HOME}/.ssh"
              "--blacklist=/etc/shadow"
              "--blacklist=/var/lib/sbctl"
            ]
            ++ lib.optional (!cfg.firejail.allowX11) "--nox11";
          };
        }
    ) cyreneFirejailApps
  );

  firejailLocalEtc = lib.listToAttrs (
    map (app: {
      name = "firejail/${app.name}.local";
      value = {
        text =
          baseLocalFragment
          + lib.optionalString (cfg.firejail.extraLocalFragments ? ${app.name}) (
            "\n" + cfg.firejail.extraLocalFragments.${app.name}
          );
      };
    }) (lib.filter (a: builtins.elem a.name cfg.firejail.enabledApps) cyreneFirejailApps)
  );
in
{
  options.elysian.sandboxing = {
    enable = lib.mkEnableOption ''
      hardened application sandboxing for Flatpak, Snap, AppImage, Firejail,
      Bubblewrap, and AppArmor (opt-in; defaults to false)
    '';

    flatpak = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Enable Flatpak with XDG Desktop Portals and hardened global overrides.";
      };

      allowHost = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Allow Flatpak global access to host filesystem (denied by default).";
      };

      allowHome = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Allow Flatpak global access to user home (denied by default).";
      };

      allowX11 = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Allow Flatpak global access to raw X11 socket (denied by default).";
      };

      extraFilesystems = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        description = "Additional Flatpak filesystems override tokens.";
      };

      extraSockets = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        description = "Additional Flatpak socket override tokens.";
      };

      extraOverrides = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        description = "Extra INI lines appended to the Flatpak global override file.";
      };

      portalBackends = lib.mkOption {
        type = lib.types.listOf lib.types.package;
        default = [
          pkgs.kdePackages.xdg-desktop-portal-kde
          pkgs.xdg-desktop-portal-gtk
        ];
        defaultText = lib.literalExpression "[ pkgs.kdePackages.xdg-desktop-portal-kde pkgs.xdg-desktop-portal-gtk ]";
        description = "XDG Desktop Portal backends (KDE primary, GTK fallback).";
      };
    };

    snap = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = ''
          Enable declarative strict Snap confinement (AppArmor, cgroupv2,
          seccomp, and squashfs/FUSE). Pinned nixpkgs does not ship
          `services.snap.enable`, so this configures declarative confinement
          and the `elysian-snap-exec` launcher directly.
        '';
      };

      allowClassicSnaps = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        description = "Explicit allowlist of snap names permitted to use classic confinement.";
      };

      storageDir = lib.mkOption {
        type = lib.types.str;
        default = "/var/lib/snapd";
        description = "Storage root directory for snap squashfs bundles.";
      };

      cgroupMemoryMax = lib.mkOption {
        type = lib.types.str;
        default = "4G";
        description = "cgroupv2 MemoryMax applied to strict snap scopes.";
      };
    };

    appimage = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Enable AppImage support confined via elysian-appimage-run.";
      };

      binfmt = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Register AppImage binfmt handler using the hardened launcher.";
      };

      backend = lib.mkOption {
        type = lib.types.enum [
          "bwrap"
          "firejail"
        ];
        default = "bwrap";
        description = "Confinement backend used by elysian-appimage-run.";
      };

      isolatedHomeRoot = lib.mkOption {
        type = lib.types.str;
        default = ".local/share/elysian-appimage-homes";
        description = "Relative directory under $HOME holding per-AppImage isolated homes.";
      };

      allowX11 = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Expose raw X11 sockets to AppImages (denied by default).";
      };
    };

    firejail = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Enable Firejail with hardened .local fragments.";
      };

      enableCyreneProfiles = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Generate Cyrene-compatible Firejail wrappers and .local fragments.";
      };

      enabledApps = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [
          "firefox"
          "signal-desktop"
          "thunderbird"
          "fractal"
          "halloy"
          "microsoft-edge"
        ];
        description = "Applications wrapped by Firejail when Cyrene profiles are enabled.";
      };

      extraLocalFragments = lib.mkOption {
        type = lib.types.attrsOf lib.types.lines;
        default = { };
        description = "Per-application extra lines appended to /etc/firejail/<app>.local.";
      };

      allowX11 = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Allow X11 inside Firejail wrappers (denied by default).";
      };
    };

    bubblewrap = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Install unprivileged Bubblewrap (bwrap).";
      };

      installProfileGenerator = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Install the elysian-bwrap-run unprivileged sandbox launcher.";
      };
    };

    apparmor = {
      enable = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Enable AppArmor mandatory access control.";
      };

      killUnconfinedConfinables = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = "Enable security.apparmor.killUnconfinedConfinables.";
      };
    };
  };

  config = lib.mkIf cfg.enable (
    lib.mkMerge [
      {
        environment.systemPackages = [
          sandboxCheckHelper
        ]
        ++ lib.optional cfg.bubblewrap.enable pkgs.bubblewrap
        ++ lib.optional (cfg.bubblewrap.enable && cfg.bubblewrap.installProfileGenerator) bwrapProfileGen
        ++ lib.optional cfg.appimage.enable appimageLauncher
        ++ lib.optional cfg.snap.enable snapExecLauncher;
      }

      (lib.mkIf cfg.flatpak.enable {
        services.flatpak.enable = true;
        xdg.portal = {
          enable = true;
          extraPortals = cfg.flatpak.portalBackends;
          config.common.default = [
            "kde"
            "gtk"
          ];
        };
        environment.etc."elysian/sandboxing/flatpak-global.override".text = flatpakOverrideText;
        systemd.tmpfiles.rules = [
          "d /var/lib/flatpak/overrides 0755 root root -"
          "L+ /var/lib/flatpak/overrides/global - - - - /etc/elysian/sandboxing/flatpak-global.override"
        ];
      })

      (lib.mkIf cfg.snap.enable {
        programs.fuse.enable = true;
        environment.etc."elysian/sandboxing/snap-policy.json".text = snapPolicyJson;
        systemd.tmpfiles.rules = [
          "d ${cfg.snap.storageDir} 0755 root root -"
        ];
        security.apparmor.policies."elysian-snap-strict" = {
          state = "enforce";
          profile = snapApparmorProfile;
        };
      })

      (lib.mkIf cfg.appimage.enable {
        programs.appimage = {
          enable = true;
          binfmt = cfg.appimage.binfmt;
          package = appimageLauncher;
        };
      })

      (lib.mkIf cfg.firejail.enable {
        programs.firejail = {
          enable = true;
          wrappedBinaries = lib.mkIf cfg.firejail.enableCyreneProfiles firejailWrappedAttrs;
        };
        environment.etc = lib.mkIf cfg.firejail.enableCyreneProfiles firejailLocalEtc;
      })

      (lib.mkIf cfg.apparmor.enable {
        security.apparmor = {
          enable = true;
          killUnconfinedConfinables = cfg.apparmor.killUnconfinedConfinables;
        };
      })
    ]
  );
}
