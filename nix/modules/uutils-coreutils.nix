# Tiered, opt-in Rust uutils coreutils replacement module (DAB-1502).
#
# Safety guarantees:
#   - `elysian.uutilsCoreutils.enable` defaults to `false`.
#   - ZERO `nixpkgs.replaceStdenv` or `stdenv` override.
#   - Uses `lib.hiPrio` so uutils takes precedence on `PATH` without mutating
#     the bootstrap toolchain or forcing global rebuilds.
#   - `enableFindutils` and `enableDiffutils` default to `false` (gated opt-in).
#   - `fallbackToGnu` strictly permits only Nix-store-resolved GNU binaries or
#     safe bare utility names resolved inside the pinned Nix-store GNU packages.
{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.elysian.uutilsCoreutils;

  # Exact Nix base32 alphabet excludes e, o, t, u.
  nixStoreBinRe = "^/nix/store/[0-9a-df-np-sv-z]{32}-[A-Za-z0-9._+-]+/bin/[A-Za-z0-9._+-]+$";
  safeUtilNameRe = "^[a-z0-9][a-z0-9._+-]{0,63}$";

  hasForbiddenSegment =
    s:
    let
      parts = lib.splitString "/" s;
    in
    builtins.any (p: p == "" || p == "." || p == "..") (lib.drop 1 parts);

  isNixStoreBinaryPath =
    s:
    builtins.stringLength s <= 256
    && lib.hasPrefix "/nix/store/" s
    && !(lib.hasInfix "\\" s)
    && !(lib.hasInfix ":" s)
    && !(lib.hasInfix " " s)
    && !(lib.hasInfix "\t" s)
    && !(lib.hasInfix "\n" s)
    && !(lib.hasInfix "\r" s)
    && !(lib.hasInfix "//" s)
    && !(hasForbiddenSegment s)
    && (builtins.match nixStoreBinRe s != null);

  isSafeBareUtilName =
    s:
    !(lib.hasInfix "/" s)
    && !(lib.hasInfix ".." s)
    && !(lib.hasInfix "\\" s)
    && !(lib.hasInfix ":" s)
    && (builtins.match safeUtilNameRe s != null);

  isValidFallbackEntry = s: isNixStoreBinaryPath s || isSafeBareUtilName s;

  utilBaseName =
    entry: if lib.hasPrefix "/nix/store/" entry then builtins.baseNameOf entry else entry;

  resolveFallbackScript =
    entry:
    let
      name = utilBaseName entry;
      qName = lib.escapeShellArg name;
      qEntry = lib.escapeShellArg entry;
      gnuCore = lib.escapeShellArg "${cfg.gnuCoreutilsPackage}/bin/${name}";
      gnuFind = lib.escapeShellArg "${cfg.gnuFindutilsPackage}/bin/${name}";
      gnuDiff = lib.escapeShellArg "${cfg.gnuDiffutilsPackage}/bin/${name}";
    in
    if isNixStoreBinaryPath entry then
      ''
        if [ ! -x ${qEntry} ]; then
          echo "elysian-uutils-coreutils: fallback binary missing or non-executable: "${qEntry} >&2
          exit 1
        fi
        resolved="$(readlink -f -- ${qEntry})"
        case "$resolved" in
          /nix/store/*) ;;
          *)
            echo "elysian-uutils-coreutils: fallback symlink escapes /nix/store/: $resolved" >&2
            exit 1
            ;;
        esac
        ln -sf -- "$resolved" "$out/bin/"${qName}
      ''
    else
      ''
        src=""
        if [ -x ${gnuCore} ]; then
          src=${gnuCore}
        elif [ ${if cfg.enableFindutils then "1" else "0"} -eq 1 ] && [ -x ${gnuFind} ]; then
          src=${gnuFind}
        elif [ ${if cfg.enableDiffutils then "1" else "0"} -eq 1 ] && [ -x ${gnuDiff} ]; then
          src=${gnuDiff}
        else
          echo "elysian-uutils-coreutils: fallback utility not found in pinned Nix-store GNU packages: "${qName} >&2
          exit 1
        fi
        resolved="$(readlink -f -- "$src")"
        case "$resolved" in
          /nix/store/*) ;;
          *)
            echo "elysian-uutils-coreutils: resolved fallback escapes /nix/store/: $resolved" >&2
            exit 1
            ;;
        esac
        ln -sf -- "$resolved" "$out/bin/"${qName}
      '';

  fallbackNames = map utilBaseName cfg.fallbackToGnu;
  uniqueFallbackNames = lib.unique fallbackNames;

  uutilsCompatEnv = pkgs.runCommand "elysian-uutils-compat-bin" { } (
    ''
      set -eu
      mkdir -p "$out/bin"
      for bin in ${lib.escapeShellArg "${cfg.coreutilsPackage}"}/bin/*; do
        [ -e "$bin" ] || continue
        name="$(basename "$bin")"
        ln -sf "$bin" "$out/bin/$name"
      done
    ''
    + lib.optionalString cfg.enableFindutils ''
      for bin in ${lib.escapeShellArg "${cfg.findutilsPackage}"}/bin/*; do
        [ -e "$bin" ] || continue
        name="$(basename "$bin")"
        ln -sf "$bin" "$out/bin/$name"
      done
    ''
    + lib.optionalString cfg.enableDiffutils ''
      for bin in ${lib.escapeShellArg "${cfg.diffutilsPackage}"}/bin/*; do
        [ -e "$bin" ] || continue
        name="$(basename "$bin")"
        ln -sf "$bin" "$out/bin/$name"
      done
    ''
    + lib.optionalString (cfg.useElysianUname && cfg.elysianUnamePackage != null) ''
      ln -sf ${lib.escapeShellArg "${cfg.elysianUnamePackage}/bin/elysian-uname"} "$out/bin/uname"
    ''
    + lib.concatMapStringsSep "\n" resolveFallbackScript cfg.fallbackToGnu
  );

  policyJson = builtins.toJSON {
    schema = "elysian-uutils-policy/v1";
    mode = cfg.mode;
    stdenvOverride = false;
    enableFindutils = cfg.enableFindutils;
    enableDiffutils = cfg.enableDiffutils;
    useElysianUname = cfg.useElysianUname;
    elysianUnamePackage =
      if cfg.useElysianUname && cfg.elysianUnamePackage != null then
        "${cfg.elysianUnamePackage}"
      else
        null;
    coreutilsPackage = "${cfg.coreutilsPackage}";
    findutilsPackage = if cfg.enableFindutils then "${cfg.findutilsPackage}" else null;
    diffutilsPackage = if cfg.enableDiffutils then "${cfg.diffutilsPackage}" else null;
    fallbackToGnu = cfg.fallbackToGnu;
  };
in
{
  options.elysian.uutilsCoreutils = {
    enable = lib.mkEnableOption "tiered Rust uutils coreutils replacement via lib.hiPrio (zero stdenv override)";

    mode = lib.mkOption {
      type = lib.types.enum [
        "path-override"
        "elysian-services"
        "strict-l1-vm"
      ];
      default = "path-override";
      description = ''
        Progressive rollout tier:
        - `path-override`: prioritize uutils on system PATH via lib.hiPrio.
        - `elysian-services`: publish policy metadata and systemd global mode marker alongside path-override.
        - `strict-l1-vm`: strictest L1 VM mode with zero wildcard or non-store fallbacks.
      '';
    };

    coreutilsPackage = lib.mkOption {
      type = lib.types.package;
      default = pkgs.uutils-coreutils-noprefix;
      defaultText = lib.literalExpression "pkgs.uutils-coreutils-noprefix";
      description = "Unprefixed uutils coreutils package prioritized with lib.hiPrio.";
    };

    enableFindutils = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Opt-in gating for Rust uutils-findutils (find, xargs, locate, updatedb).";
    };

    findutilsPackage = lib.mkOption {
      type = lib.types.package;
      default = pkgs.uutils-findutils;
      defaultText = lib.literalExpression "pkgs.uutils-findutils";
      description = "uutils findutils package used when enableFindutils is true.";
    };

    enableDiffutils = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Opt-in gating for Rust uutils-diffutils (cmp, diff).";
    };

    diffutilsPackage = lib.mkOption {
      type = lib.types.package;
      default = pkgs.uutils-diffutils;
      defaultText = lib.literalExpression "pkgs.uutils-diffutils";
      description = "uutils diffutils package used when enableDiffutils is true.";
    };

    useElysianUname = lib.mkOption {
      type = lib.types.bool;
      default = cfg.mode == "strict-l1-vm" || cfg.mode == "elysian-services";
      defaultText = lib.literalExpression ''cfg.mode == "strict-l1-vm" || cfg.mode == "elysian-services"'';
      description = "Override $out/bin/uname with elysian-uname so uname -o reports ElyOS on Elysia kernels.";
    };

    elysianUnamePackage = lib.mkOption {
      type = lib.types.nullOr lib.types.package;
      default = pkgs.elysian-uname or null;
      defaultText = lib.literalExpression "pkgs.elysian-uname or null";
      description = "Pure-safe elysian-uname package providing bin/elysian-uname when useElysianUname is true.";
    };

    gnuCoreutilsPackage = lib.mkOption {
      type = lib.types.package;
      default = pkgs.coreutils;
      defaultText = lib.literalExpression "pkgs.coreutils";
      description = "Pinned Nix-store GNU coreutils package used only for explicit bare fallbackToGnu entries.";
    };

    gnuFindutilsPackage = lib.mkOption {
      type = lib.types.package;
      default = pkgs.findutils;
      defaultText = lib.literalExpression "pkgs.findutils";
      description = "Pinned Nix-store GNU findutils package used only for explicit bare fallbackToGnu entries when enableFindutils is true.";
    };

    gnuDiffutilsPackage = lib.mkOption {
      type = lib.types.package;
      default = pkgs.diffutils;
      defaultText = lib.literalExpression "pkgs.diffutils";
      description = "Pinned Nix-store GNU diffutils package used only for explicit bare fallbackToGnu entries when enableDiffutils is true.";
    };

    fallbackToGnu = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = ''
        Explicit allowlist of utilities falling back to GNU implementations.
        Each entry must be either a safe bare utility name resolved inside the
        pinned Nix-store GNU packages, or a canonical /nix/store/<hash>-<pkg>/bin/<tool>
        path. Non-store paths, traversals, and duplicates are rejected.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = builtins.length cfg.fallbackToGnu <= 64;
        message = "elysian.uutilsCoreutils.fallbackToGnu must contain at most 64 entries.";
      }
      {
        assertion = builtins.length fallbackNames == builtins.length uniqueFallbackNames;
        message = "elysian.uutilsCoreutils.fallbackToGnu must not contain duplicate utility names.";
      }
      {
        assertion = builtins.all isValidFallbackEntry cfg.fallbackToGnu;
        message = "elysian.uutilsCoreutils.fallbackToGnu entries must be safe bare utility names or canonical /nix/store/<32-base32>-<pkg>/bin/<tool> paths without '..', '//', '\\', ':', or whitespace.";
      }
      {
        assertion =
          cfg.mode != "strict-l1-vm" || builtins.all (e: isNixStoreBinaryPath e) cfg.fallbackToGnu;
        message = "elysian.uutilsCoreutils: strict-l1-vm mode requires every fallbackToGnu entry to be an explicit canonical /nix/store/.../bin/... path.";
      }
    ];

    environment.systemPackages = [
      (lib.hiPrio (
        if
          cfg.fallbackToGnu == [ ]
          && !cfg.enableFindutils
          && !cfg.enableDiffutils
          && !(cfg.useElysianUname && cfg.elysianUnamePackage != null)
        then
          cfg.coreutilsPackage
        else
          uutilsCompatEnv
      ))
    ];

    environment.variables.ELYSIAN_UUTILS_MODE = cfg.mode;

    environment.etc."elysian/uutils-policy.json" = lib.mkIf (
      cfg.mode == "elysian-services" || cfg.mode == "strict-l1-vm"
    ) { text = policyJson; };

    systemd.globalEnvironment =
      lib.mkIf (cfg.mode == "elysian-services" || cfg.mode == "strict-l1-vm")
        (
          {
            ELYSIAN_UUTILS_MODE = cfg.mode;
          }
          // lib.optionalAttrs (cfg.mode == "strict-l1-vm") {
            ELYSIAN_UUTILS_STRICT_L1 = "1";
          }
        );
  };
}
