# Declarative native Zed Editor packaging and ElyLD/ElyMalloc profile hook for ElyOS (DAB-1060).
{
  lib,
  pkgs,
  zedPackage ? null,
  elyldLdPackage ? null,
  elymallocPackage ? null,
  useElyld ? true,
  useElymalloc ? true,
  wayland ? true,
  vulkan ? true,
  vulkanIcdDir ? null,
}:

let
  elyldPrefix = if elyldLdPackage != null then "${elyldLdPackage}" else null;
  elymallocLibPath =
    if elymallocPackage != null then "${elymallocPackage}/lib/libmimalloc.so" else null;

  defaultSpec = {
    configPath = "/etc/zed-elyos/settings.json";
    build = {
      inherit
        useElyld
        useElymalloc
        wayland
        vulkan
        vulkanIcdDir
        ;
      elyldLdPrefix = elyldPrefix;
      inherit elymallocLibPath;
    };
    acpAgent = {
      enable = true;
      command = "elysian-acp-agent";
      args = [ "--stdio" ];
      requireHitlApproval = true;
      killSwitch = true;
    };
    mcp = {
      enable = true;
      allowWrite = false;
      offlineNixosServer = {
        enable = true;
        command = "elysian-mcp-nixos-offline";
        args = [ "--stdio" ];
      };
      extraServers = { };
    };
    voiceDictation = {
      enable = false;
      backend = "local-whisper-vulkan";
      bargeInPreemption = true;
      sampleRate = 16000;
      pushToTalkKeybind = "ctrl-alt-v";
      pipewireSink = null;
    };
    router = {
      privacyTier = "local_only";
      defaultProvider = "ollama-local";
      allowMidThreadHotSwap = true;
      cooldownBaseSecs = 15;
      providers = [
        {
          id = "ollama-local";
          kind = "ollama";
          endpoint = "http://127.0.0.1:11434";
          enabled = true;
          priority = 0;
          credentialEnv = null;
          credentialFile = null;
          zeroRetention = true;
        }
      ];
    };
    telemetry = {
      enable = false;
    };
  };

  specFile = pkgs.writeText "zed-elyos-default-spec.json" (builtins.toJSON defaultSpec);
  zedBin = if zedPackage != null then "${zedPackage}/bin/zeditor" else "zeditor";
in
pkgs.stdenvNoCC.mkDerivation {
  pname = "zed-elyos";
  version = "0.1.0";

  src = ./.;
  dontBuild = true;

  nativeCheckInputs = [ pkgs.python3 ];
  doCheck = true;

  checkPhase = ''
    runHook preCheck
    python3 -W error -B -m unittest test_zed_elyos.py -v
    runHook postCheck
  '';

  installPhase = ''
        runHook preInstall
        install -d "$out/share/zed-elyos" "$out/bin"
        install -m 0755 zed_elyos.py "$out/share/zed-elyos/zed_elyos.py"

        ${pkgs.python3}/bin/python3 -B "$out/share/zed-elyos/zed_elyos.py" \
          build-profile --config ${specFile} --output "$out/share/zed-elyos/build-profile.json"
        ${pkgs.python3}/bin/python3 -B "$out/share/zed-elyos/zed_elyos.py" \
          hook --config ${specFile} --output "$out/share/zed-elyos/elyld-elymalloc-hook.sh"
        chmod 0644 "$out/share/zed-elyos/build-profile.json"
        chmod 0755 "$out/share/zed-elyos/elyld-elymalloc-hook.sh"

        cat > "$out/bin/zed-elyos-config" <<EOF
    #!${pkgs.runtimeShell}
    exec ${pkgs.python3}/bin/python3 -B "$out/share/zed-elyos/zed_elyos.py" "\$@"
    EOF
        chmod 0755 "$out/bin/zed-elyos-config"

        cat > "$out/bin/zed-elyos" <<EOF
    #!${pkgs.runtimeShell}
    set -eu
    HOOK="''${ELYSIAN_ZED_HOOK:-$out/share/zed-elyos/elyld-elymalloc-hook.sh}"
    if [ -r "\$HOOK" ]; then
      # shellcheck disable=SC1090
      . "\$HOOK"
    fi
    export ELYSIAN_ZED_CONFIG="''${ELYSIAN_ZED_CONFIG:-/etc/zed-elyos/settings.json}"
    if ! command -v ${lib.escapeShellArg zedBin} >/dev/null 2>&1; then
      printf 'zed-elyos: zed binary (%s) not found; set programs.zedElyos.zedPackage.\n' ${lib.escapeShellArg zedBin} >&2
      exit 127
    fi
    exec ${lib.escapeShellArg zedBin} "\$@"
    EOF
        chmod 0755 "$out/bin/zed-elyos"
        runHook postInstall
  '';

  passthru = {
    inherit
      useElyld
      useElymalloc
      wayland
      vulkan
      defaultSpec
      ;
    configGenerator = "bin/zed-elyos-config";
    hookScript = "share/zed-elyos/elyld-elymalloc-hook.sh";
    buildProfileFile = "share/zed-elyos/build-profile.json";
  };

  meta = {
    description = "Declarative native Zed Editor packaging with ElyLD/ElyMalloc hook, ACP/MCP/voice config generator, and Wayland/Vulkan profile";
    license = with lib.licenses; [
      mit
      asl20
    ];
    mainProgram = "zed-elyos";
    platforms = lib.platforms.linux;
  };
}
