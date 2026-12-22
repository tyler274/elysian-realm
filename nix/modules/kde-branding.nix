# Declarative Elysia OS / Elysian Realm branding module for SDDM & KDE Plasma 6
# (`DAB-699`, `Refs #40`).
#
# Configures:
#   - Self-contained SDDM Wayland login theme (`elysian`) using
#     `elysian-wallpaper-lockscreen.png`, `elysia-user-avatar.png`, and
#     Elysian Realm rose-pink/lavender accents (zero external theme deps).
#   - User avatar (`elysia-user-avatar.png`) via AccountsService and `~/.face.icon`.
#   - Default KDE Plasma 6 desktop wallpaper (`elysian-wallpaper-desktop.png`),
#     `kscreenlockerrc` lockscreen wallpaper, and `kdeglobals` rose-pink accent.
#
# Safety invariants:
#   - Zero secrets, zero personal serials, zero physical device references.
#   - Completely opt-in (`elysian.kdeBranding.enable` defaults to `false`).
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.elysian.kdeBranding;

  wallpaperShare = pkgs.runCommand "elysian-branding-assets" { } ''
    mkdir -p "$out/share/wallpapers/elysian"
    cp ${cfg.wallpaperDesktop} "$out/share/wallpapers/elysian/desktop.png"
    cp ${cfg.wallpaperLockscreen} "$out/share/wallpapers/elysian/lockscreen.png"
    cp ${cfg.avatar} "$out/share/wallpapers/elysian/avatar.png"
  '';

  sddmThemePkg = pkgs.runCommand "elysian-sddm-theme" { } ''
    mkdir -p "$out/share/sddm/themes/elysian"
    cp ${cfg.wallpaperLockscreen} "$out/share/sddm/themes/elysian/lockscreen.png"
    # Pre-mask avatar to a true alpha circle at build time (Qt6 Rectangle.clip
    # only clips to the bounding box, not rounded corner radius).
    ${pkgs.imagemagick}/bin/magick ${cfg.avatar} \
      -resize 256x256^ -gravity center -extent 256x256 \
      -alpha set \
      \( -size 256x256 xc:none -fill white -draw "circle 127.5,127.5 127.5,0" \) \
      -compose DstIn -composite \
      "$out/share/sddm/themes/elysian/avatar.png"
    # Crisp downward chevron for the SddmComponents.ComboBox dropdown button.
    ${pkgs.imagemagick}/bin/magick -size 32x32 xc:none \
      -fill "${cfg.accentColorHex}" -draw "polygon 8,12 24,12 16,22" \
      "$out/share/sddm/themes/elysian/arrow.png"

    cat > "$out/share/sddm/themes/elysian/metadata.desktop" <<'EOF'
    [SddmGreeterTheme]
    Name=Elysian Realm
    Description=Elysia OS / Elysian Realm SDDM Wayland Login Theme
    Author=Tyler Port
    License=MIT
    Type=sddm-theme
    Version=1.0
    MainScript=Main.qml
    ConfigFile=theme.conf
    Theme-Id=elysian
    Theme-API=2.0
    QtVersion=6
    EOF

    cat > "$out/share/sddm/themes/elysian/theme.conf" <<EOF
    [General]
    background=lockscreen.png
    avatar=avatar.png
    defaultUser=${cfg.user}
    accentColor=${cfg.accentColorHex}
    EOF

    cat > "$out/share/sddm/themes/elysian/Main.qml" <<'EOF'
    import QtQuick 2.0
    import SddmComponents 2.0

    Rectangle {
        id: root
        width: 1280
        height: 800
        color: "#160d21"

        property int sessionIndex: session.index

        TextConstants { id: textConstants }

        Connections {
            target: sddm
            function onLoginSucceeded() {
                statusText.color = "#f9a8d4"
                statusText.text = textConstants.loginSucceeded
            }
            function onLoginFailed() {
                password.text = ""
                statusText.color = "#fb7185"
                statusText.text = textConstants.loginFailed
                password.forceActiveFocus()
            }
            function onInformationMessage(message) {
                statusText.color = "#e9d5ff"
                statusText.text = message
            }
        }

        Image {
            anchors.fill: parent
            source: Qt.resolvedUrl(config.background)
            fillMode: Image.PreserveAspectCrop
            asynchronous: false
        }

        Rectangle {
            anchors.fill: parent
            color: "#55120a1f"
        }

        Rectangle {
            id: loginCard
            width: 380
            height: 410
            radius: 18
            anchors.left: parent.left
            anchors.leftMargin: 96
            anchors.verticalCenter: parent.verticalCenter
            color: "#cc1b1029"
            border.color: config.accentColor
            border.width: 2

            Column {
                anchors.fill: parent
                anchors.margins: 28
                spacing: 14

                Item {
                    width: 112
                    height: 112
                    anchors.horizontalCenter: parent.horizontalCenter

                    Image {
                        anchors.fill: parent
                        anchors.margins: 3
                        source: Qt.resolvedUrl(config.avatar)
                        fillMode: Image.PreserveAspectCrop
                        smooth: true
                        asynchronous: false
                    }

                    Rectangle {
                        anchors.fill: parent
                        radius: width / 2
                        color: "transparent"
                        border.color: config.accentColor
                        border.width: 3
                    }
                }

                Text {
                    width: parent.width
                    text: "Elysian Realm"
                    color: "#fdf2f8"
                    font.pixelSize: 22
                    font.bold: true
                    horizontalAlignment: Text.AlignHCenter
                }

                TextBox {
                    id: userField
                    width: parent.width
                    height: 36
                    text: userModel.lastUser.length > 0 ? userModel.lastUser : config.defaultUser
                    font.pixelSize: 14
                    KeyNavigation.tab: password
                    Keys.onPressed: function(event) {
                        if (event.key === Qt.Key_Return || event.key === Qt.Key_Enter) {
                            sddm.login(userField.text, password.text, sessionIndex)
                            event.accepted = true
                        }
                    }
                }

                PasswordBox {
                    id: password
                    width: parent.width
                    height: 36
                    font.pixelSize: 14
                    KeyNavigation.backtab: userField
                    KeyNavigation.tab: session
                    Keys.onPressed: function(event) {
                        if (event.key === Qt.Key_Return || event.key === Qt.Key_Enter) {
                            sddm.login(userField.text, password.text, sessionIndex)
                            event.accepted = true
                        }
                    }
                }

                ComboBox {
                    id: session
                    width: parent.width
                    height: 32
                    font.pixelSize: 12
                    color: "#2b163d"
                    borderColor: config.accentColor
                    focusColor: config.accentColor
                    hoverColor: "#5b2166"
                    menuColor: "#2b163d"
                    textColor: "#fdf2f8"
                    arrowColor: "#3b1d52"
                    arrowIcon: Qt.resolvedUrl("arrow.png")
                    model: sessionModel
                    index: sessionModel.lastIndex
                }

                Button {
                    width: parent.width
                    height: 38
                    text: textConstants.login
                    color: config.accentColor
                    onClicked: sddm.login(userField.text, password.text, sessionIndex)
                }

                Text {
                    id: statusText
                    width: parent.width
                    height: 20
                    text: ""
                    color: "#f9a8d4"
                    font.pixelSize: 12
                    horizontalAlignment: Text.AlignHCenter
                    wrapMode: Text.WordWrap
                }
            }
        }

        Component.onCompleted: {
            if (userField.text.length === 0) {
                userField.forceActiveFocus()
            } else {
                password.forceActiveFocus()
            }
        }
    }
    EOF
  '';

  accountsServiceUser = pkgs.writeText "accountsservice-${cfg.user}" ''
    [User]
    Icon=/var/lib/AccountsService/icons/${cfg.user}
    SystemAccount=false
  '';

  # Reusable helper applying the Elysian desktop wallpaper to all connected
  # Plasma 6 outputs (also invoked on first login and after display hotplug).
  applyWallpaperScript = pkgs.writeShellScriptBin "elysian-apply-wallpaper" ''
    set -euo pipefail
    if command -v qdbus6 >/dev/null 2>&1; then
      qdbus6 org.kde.plasmashell /PlasmaShell org.kde.PlasmaShell.evaluateScript \
        "var ds = desktops(); for (var i = 0; i < ds.length; i++) { var d = ds[i]; d.wallpaperPlugin = 'org.kde.image'; d.currentConfigGroup = ['Wallpaper', 'org.kde.image', 'General']; d.writeConfig('Image', 'file://${wallpaperShare}/share/wallpapers/elysian/desktop.png'); d.writeConfig('FillMode', '2'); }" \
        >/dev/null 2>&1 || true
    fi
    if command -v plasma-apply-wallpaperimage >/dev/null 2>&1; then
      plasma-apply-wallpaperimage ${wallpaperShare}/share/wallpapers/elysian/desktop.png >/dev/null 2>&1 || true
    fi
  '';

  # Idempotent first-login helper so Plasma 6 applies the Elysian desktop wallpaper
  # across all connected outputs and ~/.face.icon on brand-new user homes.
  applyWallpaperDesktop = pkgs.writeText "elysian-apply-branding.desktop" ''
    [Desktop Entry]
    Type=Application
    Name=Apply Elysian Realm Branding
    Exec=${pkgs.writeShellScript "elysian-apply-branding" ''
      set -euo pipefail
      STAMP="''${XDG_STATE_HOME:-$HOME/.local/state}/elysian-branding-applied"
      mkdir -p "$(dirname "$STAMP")" "$HOME/.config"
      if [ ! -f "$HOME/.face.icon" ]; then
        cp -f ${wallpaperShare}/share/wallpapers/elysian/avatar.png "$HOME/.face.icon"
        chmod 0644 "$HOME/.face.icon"
      fi
      if [ ! -f "$STAMP" ]; then
        ${applyWallpaperScript}/bin/elysian-apply-wallpaper || true
        touch "$STAMP"
      fi
    ''}
    X-KDE-autostart-phase=2
    OnlyShowIn=KDE;
    NoDisplay=true
  '';
in
{
  options.elysian.kdeBranding = {
    enable = lib.mkEnableOption "Elysia OS / Elysian Realm branding for SDDM and KDE Plasma 6";

    user = lib.mkOption {
      type = lib.types.str;
      default = "elysian";
      description = "Primary desktop user receiving avatar and Plasma 6 branding.";
    };

    wallpaperDesktop = lib.mkOption {
      type = lib.types.path;
      default = ../../assets/branding/elysian-wallpaper-desktop.png;
      description = "Path to the 1920x1080 desktop wallpaper PNG (Hi♪ Love Elf♥ v8.5).";
    };

    wallpaperLockscreen = lib.mkOption {
      type = lib.types.path;
      default = ../../assets/branding/elysian-wallpaper-lockscreen.png;
      description = "Path to the 1920x1080 SDDM/lockscreen wallpaper PNG (Miss Pink Elf).";
    };

    avatar = lib.mkOption {
      type = lib.types.path;
      default = ../../assets/branding/elysia-user-avatar.png;
      description = "Path to the 512x512 user avatar PNG (Miss Pink Elf).";
    };

    accentColor = lib.mkOption {
      type = lib.types.str;
      default = "244,114,182";
      description = "RGB triple for KDE Plasma 6 AccentColor (default: Elysian rose-pink).";
    };

    accentColorHex = lib.mkOption {
      type = lib.types.str;
      default = "#f472b6";
      description = "Hex color matching accentColor for SDDM/Plasma theming.";
    };
  };

  config = lib.mkIf cfg.enable {
    environment.systemPackages = [
      wallpaperShare
      sddmThemePkg
      applyWallpaperScript
    ];

    services.displayManager.sddm = {
      theme = lib.mkOverride 900 "elysian";
      extraPackages = [
        sddmThemePkg
        wallpaperShare
      ];
      settings = {
        Theme = {
          Current = lib.mkOverride 900 "elysian";
          ThemeDir = lib.mkOverride 900 "${sddmThemePkg}/share/sddm/themes";
          FacesDir = "/var/lib/AccountsService/icons";
          EnableAvatars = true;
        };
      };
    };

    environment.etc = {
      "xdg/kdeglobals".text = ''
        [General]
        AccentColor=${cfg.accentColor}
        ColorScheme=BreezeDark
        accentColorFromWallpaper=false
      '';

      "xdg/kscreenlockerrc".text = ''
        [Greeter]
        WallpaperPlugin=org.kde.image

        [Greeter][Wallpaper][org.kde.image][General]
        Image=file://${wallpaperShare}/share/wallpapers/elysian/lockscreen.png
        FillMode=2
      '';

      "xdg/autostart/elysian-apply-branding.desktop".source = applyWallpaperDesktop;
    };

    systemd.tmpfiles.rules = [
      "d /var/lib/AccountsService/icons 0755 root root -"
      "d /var/lib/AccountsService/users 0755 root root -"
      "C+ /var/lib/AccountsService/icons/${cfg.user} 0644 root root - ${wallpaperShare}/share/wallpapers/elysian/avatar.png"
      "C+ /var/lib/AccountsService/users/${cfg.user} 0644 root root - ${accountsServiceUser}"
    ];
  };
}
