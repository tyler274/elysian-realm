# Single source of truth for the ElyOS formal verification toolchain.
# Intentionally excludes `pkgs.elan` so shim scripts never shadow `lean`,
# `lake`, `leanchecker`, `leanexport`, or `cadical` in offline/sandboxed shells.
#
# Calling `import ./toolchain.nix pkgs` remains backwards-compatible with
# `mkLeanPackages` consumers (`lean4`, `packages`, `solvers`, `version`), while
# exposing zero-IFD builders (`mkVerus`, `mkRustNightly`, `mkKani`,
# `mkFullFormalPackages`), pinned version metadata (`pins`), and bare-metal
# target triples (`formalTargets`).
pkgs:
let
  lib = pkgs.lib;

  formalTargets = [
    "x86_64-unknown-none"
    "aarch64-unknown-none-softfloat"
    "riscv64gc-unknown-none-elf"
    "x86_64-unknown-uefi"
    "aarch64-unknown-uefi"
  ];

  nightlyDate = "2026-08-21";
  nightlyBase = "https://static.rust-lang.org/dist/${nightlyDate}";

  pins = {
    lean4 = {
      version = pkgs.lean4.version;
    };
    z3 = {
      version = pkgs.z3.version;
    };
    cvc5 = {
      version = pkgs.cvc5.version;
    };
    cbmc = lib.optionalAttrs (pkgs ? cbmc) {
      version = pkgs.cbmc.version;
    };
    cadical = lib.optionalAttrs (pkgs ? cadical) {
      version = pkgs.cadical.version;
    };
    verus = {
      version = "0.2026.12.13.c2ee748";
      tag = "release/0.2026.12.13.c2ee748";
      commit = "c2ee7483d80a0141c54b29955b53c1b4f8774bf6";
      rustToolchain = "1.100.1-x86_64-unknown-linux-gnu";
      archive = "verus-0.2026.12.13.c2ee748-x86-linux.zip";
      url = "https://github.com/verus-lang/verus/releases/download/release/0.2026.12.13.c2ee748/verus-0.2026.12.13.c2ee748-x86-linux.zip";
      sha256 = "sha256-iavKs9fChBTD9rikOOZ6XR9F1EMuZ6b1ZRML5g126GU=";
      supportedSystems = [ "x86_64-linux" ];
    };
    kani = {
      version = "0.68.0";
      archive = "kani-0.68.0-x86_64-unknown-linux-gnu.tar.gz";
      url = "https://github.com/model-checking/kani/releases/download/kani-0.68.0/kani-0.68.0-x86_64-unknown-linux-gnu.tar.gz";
      rustToolchain = "nightly-${nightlyDate}-x86_64-unknown-linux-gnu";
      rustcVersion = "1.100.0-nightly (8925ea358 2026-08-20)";
      bundleHash = "sha256-MuK0hNc+3gu/ZKLPCHnEJZQiSX2K7E7mfUSN6a54Q9M=";
      supportedSystems = [ "x86_64-linux" ];
    };
    rustNightly = {
      date = nightlyDate;
      toolchain = "nightly-${nightlyDate}-x86_64-unknown-linux-gnu";
      rustcVersion = "1.100.0-nightly (8925ea358 2026-08-20)";
      manifestUrl = "${nightlyBase}/channel-rust-nightly.toml";
      manifestHash = "sha256-PDDMZVp1SdCzABXNAy+Unocj2lrQOfZy0EUgu66k520=";
      components = [
        "rustc"
        "cargo"
        "miri"
        "rust-src"
        "rustfmt"
        "clippy"
        "llvm-tools"
      ];
      targets = formalTargets;
      supportedSystems = [ "x86_64-linux" ];
      componentSources = {
        rustc = {
          subdir = "rustc";
          url = "${nightlyBase}/rustc-nightly-x86_64-unknown-linux-gnu.tar.xz";
          hash = "sha256-5TGBX6VRNitaSF4NKGtsllVTEtSTWcC4/p6PNMRVlLQ=";
        };
        cargo = {
          subdir = "cargo";
          url = "${nightlyBase}/cargo-nightly-x86_64-unknown-linux-gnu.tar.xz";
          hash = "sha256-UTBtzXCtfqgHcn+zE7agy8ZAaTStIwtsGNt5qXxTnFc=";
        };
        miri = {
          subdir = "miri-preview";
          url = "${nightlyBase}/miri-nightly-x86_64-unknown-linux-gnu.tar.xz";
          hash = "sha256-lx1L231JwVt6iYA/lNXF+2DXTMXZ/xpkpT/mATo+I5w=";
        };
        rust-src = {
          subdir = "rust-src";
          url = "${nightlyBase}/rust-src-nightly.tar.xz";
          hash = "sha256-ty1JVjxQvwbvmqDcv1eUEFFUfodLjOZ4iq2S9nlC+M0=";
        };
        rustfmt = {
          subdir = "rustfmt-preview";
          url = "${nightlyBase}/rustfmt-nightly-x86_64-unknown-linux-gnu.tar.xz";
          hash = "sha256-gqY1LxR6QFUIJHZDmEknwUWCu8fXNJpGC9t0f/5a3SE=";
        };
        clippy = {
          subdir = "clippy-preview";
          url = "${nightlyBase}/clippy-nightly-x86_64-unknown-linux-gnu.tar.xz";
          hash = "sha256-MLnFnVMgF8U2UaZ4z53F38liKxrZoq50NPxxly8wwYk=";
        };
        llvm-tools = {
          subdir = "llvm-tools-preview";
          url = "${nightlyBase}/llvm-tools-nightly-x86_64-unknown-linux-gnu.tar.xz";
          hash = "sha256-idlJqs9cBR6dySwESwoeF+FPmEWi8jL87evOYVIkF/Y=";
        };
      };
      rustStdSources = {
        "x86_64-unknown-linux-gnu" = {
          subdir = "rust-std-x86_64-unknown-linux-gnu";
          url = "${nightlyBase}/rust-std-nightly-x86_64-unknown-linux-gnu.tar.xz";
          hash = "sha256-Us0SVwxvlnw9BBc+Bh/asc1Eq5YT9T344E9847Uuo6M=";
        };
        "x86_64-unknown-none" = {
          subdir = "rust-std-x86_64-unknown-none";
          url = "${nightlyBase}/rust-std-nightly-x86_64-unknown-none.tar.xz";
          hash = "sha256-pKpqDJHs0L0M+gecOyE0DL1XAak4xryZ6OUZiQfKT7Y=";
        };
        "aarch64-unknown-none-softfloat" = {
          subdir = "rust-std-aarch64-unknown-none-softfloat";
          url = "${nightlyBase}/rust-std-nightly-aarch64-unknown-none-softfloat.tar.xz";
          hash = "sha256-hCu7DVzqq3xKji+fq6Y52bctVLzDuvnpmZCHPYeXHwg=";
        };
        "riscv64gc-unknown-none-elf" = {
          subdir = "rust-std-riscv64gc-unknown-none-elf";
          url = "${nightlyBase}/rust-std-nightly-riscv64gc-unknown-none-elf.tar.xz";
          hash = "sha256-2Pd1jLFJyi6rdWKAOO4nHO1IWyetVbYfalzPA3F4WOU=";
        };
        "x86_64-unknown-uefi" = {
          subdir = "rust-std-x86_64-unknown-uefi";
          url = "${nightlyBase}/rust-std-nightly-x86_64-unknown-uefi.tar.xz";
          hash = "sha256-oX9EdAJqK2Q4Av82/YWIO/ggdSASswC1RzDGmLLvoxw=";
        };
        "aarch64-unknown-uefi" = {
          subdir = "rust-std-aarch64-unknown-uefi";
          url = "${nightlyBase}/rust-std-nightly-aarch64-unknown-uefi.tar.xz";
          hash = "sha256-CIYdJftdxxvh3eHlPtKFP+eN0233JRclzcImyUD42XY=";
        };
      };
    };
  };

  mkRustNightly =
    {
      components ? pins.rustNightly.components,
      targets ? pins.rustNightly.targets,
    }:
    let
      system = pkgs.stdenv.hostPlatform.system;
      isSupported = builtins.elem system pins.rustNightly.supportedSystems;
      hostTarget = "x86_64-unknown-linux-gnu";
      allTargets = lib.unique ([ hostTarget ] ++ targets);
      fetchPart =
        spec:
        let
          src = pkgs.fetchurl {
            url = spec.url;
            hash = spec.hash;
          };
        in
        {
          inherit (spec) subdir;
          inherit src;
        };
      parts =
        map (name: fetchPart pins.rustNightly.componentSources.${name}) components
        ++ map (tgt: fetchPart pins.rustNightly.rustStdSources.${tgt}) allTargets;
    in
    if !isSupported then
      null
    else
      pkgs.stdenvNoCC.mkDerivation {
        pname = "rust-nightly";
        version = pins.rustNightly.date;

        nativeBuildInputs = [
          pkgs.autoPatchelfHook
          pkgs.gnutar
          pkgs.xz
        ];

        buildInputs = [
          pkgs.glibc
          pkgs.stdenv.cc.cc.lib
          pkgs.zlib
        ];

        dontUnpack = true;
        dontConfigure = true;
        dontBuild = true;

        installPhase = ''
          runHook preInstall
          mkdir -p "$out"
          tmp="$(mktemp -d)"
          ${lib.concatMapStringsSep "\n" (p: ''
            rm -rf "$tmp/part"
            mkdir -p "$tmp/part"
            tar -xJf "${p.src}" -C "$tmp/part" --strip-components=1
            if [ -d "$tmp/part/${p.subdir}" ]; then
              cp -a "$tmp/part/${p.subdir}"/. "$out/"
            fi
            rm -f "$out/manifest.in" "$out/rust-installer-version"
          '') parts}
          rm -rf "$tmp"
          runHook postInstall
        '';

        meta = {
          description = "Pinned Rust ${pins.rustNightly.rustcVersion} toolchain with Miri, rust-src, and bare-metal rust-std targets (zero IFD)";
          homepage = "https://www.rust-lang.org";
          license = with lib.licenses; [
            asl20
            mit
          ];
          platforms = pins.rustNightly.supportedSystems;
          mainProgram = "rustc";
        };
      };

  mkVerus =
    {
      verusSrc ? null,
      verusRustLibDir ? null,
    }:
    let
      system = pkgs.stdenv.hostPlatform.system;
      isSupported = builtins.elem system pins.verus.supportedSystems;
      src =
        if verusSrc != null then
          verusSrc
        else
          pkgs.fetchurl {
            url = pins.verus.url;
            hash = pins.verus.sha256;
          };
    in
    if !isSupported then
      null
    else
      pkgs.stdenvNoCC.mkDerivation {
        pname = "verus";
        version = pins.verus.version;
        inherit src;

        nativeBuildInputs = [
          pkgs.autoPatchelfHook
          pkgs.makeWrapper
          pkgs.unzip
        ];

        buildInputs = [
          pkgs.glibc
          pkgs.stdenv.cc.cc.lib
          pkgs.zlib
        ];

        # librustc_driver-*.so and libstd-*.so live in the paired Rust 1.100.1
        # toolchain lib directory (supplied via verusRustLibDir or ambient
        # RUSTUP_TOOLCHAIN=1.100.1-x86_64-unknown-linux-gnu).
        autoPatchelfIgnoreMissingDeps = [
          "librustc_driver-*.so"
          "libstd-*.so"
        ];

        dontUnpack = true;
        dontConfigure = true;
        dontBuild = true;

        installPhase = ''
          runHook preInstall
          mkdir -p "$out/libexec/verus" "$out/bin"
          unzip -q "$src" -d "$out/libexec"
          if [ -d "$out/libexec/verus-x86-linux" ]; then
            mv "$out/libexec/verus-x86-linux"/* "$out/libexec/verus/"
            rmdir "$out/libexec/verus-x86-linux"
          fi
          chmod +x \
            "$out/libexec/verus/verus" \
            "$out/libexec/verus/rust_verify" \
            "$out/libexec/verus/z3" \
            "$out/libexec/verus/cargo-verus"
          ln -s "$out/libexec/verus/verus" "$out/bin/verus"
          ln -s "$out/libexec/verus/cargo-verus" "$out/bin/cargo-verus"
          ${lib.optionalString (verusRustLibDir != null) ''
            wrapProgram "$out/libexec/verus/rust_verify" \
              --prefix LD_LIBRARY_PATH : "${verusRustLibDir}"
          ''}
          runHook postInstall
        '';

        meta = {
          description = "Verus formal verifier for Rust (pinned release binary patched for Nix without nix-ld)";
          homepage = "https://github.com/verus-lang/verus";
          license = lib.licenses.mit;
          platforms = pins.verus.supportedSystems;
          mainProgram = "verus";
        };
      };

  mkKani =
    {
      kaniBundle ? null,
      kaniBundleSrc ? null,
      kaniCliPkg ? null,
      rustNightly ? null,
      cbmcPkg ? (pkgs.cbmc or null),
      cadicalPkg ? (pkgs.cadical or null),
    }:
    let
      system = pkgs.stdenv.hostPlatform.system;
      isSupported = builtins.elem system pins.kani.supportedSystems;
      bundleSrc =
        if kaniBundleSrc != null then
          kaniBundleSrc
        else
          pkgs.fetchurl {
            url = pins.kani.url;
            hash = pins.kani.bundleHash;
          };
      bundle =
        if kaniBundle != null then
          kaniBundle
        else
          pkgs.stdenvNoCC.mkDerivation {
            pname = "kani-bundle";
            version = pins.kani.version;
            src = bundleSrc;

            nativeBuildInputs = [
              pkgs.autoPatchelfHook
            ];

            buildInputs = [
              pkgs.glibc
              pkgs.stdenv.cc.cc.lib
              pkgs.zlib
            ];

            autoPatchelfIgnoreMissingDeps = [
              "librustc_driver-*.so"
              "libstd-*.so"
            ];

            dontConfigure = true;
            dontBuild = true;

            installPhase = ''
              runHook preInstall
              mkdir -p "$out"
              cp -a . "$out/"
              chmod +x "$out"/bin/*
              runHook postInstall
            '';

            meta = {
              description = "Kani verifier bundle (zero-IFD prebuilt payload)";
              homepage = "https://github.com/model-checking/kani";
              license = with lib.licenses; [
                asl20
                mit
              ];
              platforms = pins.kani.supportedSystems;
            };
          };
      solverPath = lib.makeBinPath (
        lib.optional (cbmcPkg != null) cbmcPkg
        ++ lib.optional (cadicalPkg != null) cadicalPkg
        ++ [ pkgs.z3 ]
      );
    in
    if !isSupported then
      null
    else
      pkgs.stdenvNoCC.mkDerivation {
        pname = "kani-wrapped";
        version = pins.kani.version;
        dontUnpack = true;
        dontConfigure = true;
        dontBuild = true;

        nativeBuildInputs = [ pkgs.makeWrapper ];

        installPhase = ''
          runHook preInstall
          mkdir -p "$out/bin" "$out/share/kani/kani-${pins.kani.version}"
          cp -rs "${bundle}/." "$out/share/kani/kani-${pins.kani.version}/"
          chmod -R u+w "$out/share/kani/kani-${pins.kani.version}"
          rm -f "$out/share/kani/kani-${pins.kani.version}/toolchain"
          ${lib.optionalString (rustNightly != null) ''
            ln -s "${rustNightly}" "$out/share/kani/kani-${pins.kani.version}/toolchain"
          ''}
          makeWrapper "$out/share/kani/kani-${pins.kani.version}/bin/kani-driver" "$out/bin/kani-driver" \
            --set KANI_HOME "$out/share/kani" \
            --prefix PATH : "${solverPath}" \
            ${lib.optionalString (
              rustNightly != null
            ) ''--set RUST_SYSROOT "${rustNightly}" --prefix LD_LIBRARY_PATH : "${rustNightly}/lib"''}
          ${lib.optionalString (rustNightly != null) ''
            if [ -x "$out/share/kani/kani-${pins.kani.version}/bin/kani-compiler" ]; then
              wrapProgram "$out/share/kani/kani-${pins.kani.version}/bin/kani-compiler" \
                --set RUST_SYSROOT "${rustNightly}" \
                --prefix LD_LIBRARY_PATH : "${rustNightly}/lib"
            fi
          ''}
          ${lib.optionalString (kaniCliPkg != null) ''
            for bin in kani cargo-kani; do
              if [ -x "${kaniCliPkg}/bin/$bin" ]; then
                makeWrapper "${kaniCliPkg}/bin/$bin" "$out/bin/$bin" \
                  --set KANI_HOME "$out/share/kani" \
                  --prefix PATH : "${solverPath}" \
                  ${lib.optionalString (
                    rustNightly != null
                  ) ''--set RUST_SYSROOT "${rustNightly}" --prefix LD_LIBRARY_PATH : "${rustNightly}/lib"''}
              fi
            done
          ''}
          runHook postInstall
        '';

        meta = {
          description = "Wrapped Kani formal verifier pinned to ${pins.kani.rustToolchain} (zero rustup/network)";
          homepage = "https://github.com/model-checking/kani";
          license = with lib.licenses; [
            asl20
            mit
          ];
          platforms = pins.kani.supportedSystems;
          mainProgram = "kani-driver";
        };
      };

  mkFullFormalPackages =
    {
      verusSrc ? null,
      verusRustLibDir ? null,
      kaniBundle ? null,
      kaniBundleSrc ? null,
      kaniCliPkg ? null,
      rustNightly ? null,
      enableVerus ? true,
      enableKani ? true,
      enableRustNightly ? true,
      enableCbmc ? true,
      enableCadical ? true,
      enableMiri ? false,
    }:
    let
      leanPackages = [
        pkgs.lean4
        pkgs.jq
      ];
      cadicalPkg = if enableCadical && (pkgs ? cadical) then pkgs.cadical else null;
      cbmcPkg = if enableCbmc && (pkgs ? cbmc) then pkgs.cbmc else null;
      solvers = [
        pkgs.z3
        pkgs.cvc5
      ]
      ++ lib.optional (cadicalPkg != null) cadicalPkg;
      modelCheckers = lib.optional (cbmcPkg != null) cbmcPkg;
      nightlyPkg =
        if rustNightly != null then
          rustNightly
        else if enableRustNightly || enableKani then
          mkRustNightly { }
        else
          null;
      verusPkg =
        if enableVerus then
          mkVerus {
            inherit verusSrc verusRustLibDir;
          }
        else
          null;
      kaniPkg =
        if enableKani then
          mkKani {
            inherit
              kaniBundle
              kaniBundleSrc
              kaniCliPkg
              cbmcPkg
              cadicalPkg
              ;
            rustNightly = nightlyPkg;
          }
        else
          null;
      miriPkg = if enableMiri && (pkgs ? miri) then pkgs.miri else null;
      allPackages =
        leanPackages
        ++ solvers
        ++ modelCheckers
        ++ lib.optional (verusPkg != null) verusPkg
        ++ lib.optional (kaniPkg != null) kaniPkg
        ++ lib.optional (nightlyPkg != null) nightlyPkg
        ++ lib.optional (miriPkg != null) miriPkg;
    in
    {
      lean4 = pkgs.lean4;
      inherit
        leanPackages
        solvers
        modelCheckers
        pins
        ;
      rustNightly = nightlyPkg;
      cbmc = cbmcPkg;
      cadical = cadicalPkg;
      verus = verusPkg;
      kani = kaniPkg;
      miri = miriPkg;
      targets = formalTargets;
      packages = allPackages;
      version = pkgs.lean4.version;
    };
in
{
  lean4 = pkgs.lean4;
  packages = [
    pkgs.lean4
    pkgs.jq
  ];
  solvers = [
    pkgs.z3
    pkgs.cvc5
  ];
  version = pkgs.lean4.version;
  inherit
    formalTargets
    pins
    mkRustNightly
    mkVerus
    mkKani
    mkFullFormalPackages
    ;
}
