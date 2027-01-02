{
  description = "Elysian-Realm OS stack CLI, LiveUSB builder, declarative ZFS provisioner, and NixOS/Elysia tooling";

  inputs = {
    nixpkgs.url = "git+https://github.com/nixos/nixpkgs.git?ref=nixos-unstable&shallow=1";
    # Pinned nixos-24.11 snapshot providing CUDA 11.8 (removed from nixpkgs 25.05+).
    nixpkgs-cuda-legacy.url = "github:NixOS/nixpkgs/50ab793786d9de88ee30ec4e4c24fb4236fc2674";
    lanzaboote = {
      url = "git+https://github.com/nix-community/lanzaboote.git?shallow=1";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    philia093 = {
      url = "github:tyler274/PhiLia093";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    elyld = {
      url = "github:tyler274/ElyLD";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    elysia = {
      url = "github:tyler274/Elysia";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    elymalloc = {
      url = "github:tyler274/ElyMalloc/main3";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      nixpkgs-cuda-legacy,
      lanzaboote,
      philia093,
      elyld,
      elysia,
      elymalloc,
    }@inputs:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs {
        inherit system;
        config.allowUnfree = true;
      };
      legacyCudaPkgs = import nixpkgs-cuda-legacy {
        inherit system;
        config.allowUnfree = true;
      };

      elyosToolchainOverlay = import ./nix/overlays/elyos-toolchain.nix {
        inherit nixpkgs elyld elymalloc philia093;
        elysianRealmSrc = self;
      };

      elysian-realm = pkgs.rustPlatform.buildRustPackage {
        pname = "elysian-realm";
        version = "0.1.0-alpha.2";
        src = self;
        cargoLock.lockFile = ./Cargo.lock;
        cargoBuildFlags = [ "-p" "elysian-realm" ];
        cargoTestFlags = [ "-p" "elysian-realm" ];
        meta = {
          description = "Elysian-Realm OS stack CLI: LiveUSB builder, declarative ZFS storage provisioner, installer, and NixOS/Elysia tooling";
          license = pkgs.lib.licenses.mit;
          mainProgram = "elysian-realm";
          platforms = pkgs.lib.platforms.unix;
        };
      };

      mkWorkspaceCrate =
        {
          pname,
          version ? "0.1.0",
          description,
          mainProgram ? null,
        }:
        pkgs.rustPlatform.buildRustPackage {
          inherit pname version;
          src = self;
          cargoLock.lockFile = ./Cargo.lock;
          cargoBuildFlags = [ "-p" pname ];
          cargoTestFlags = [ "-p" pname ];
          meta = {
            inherit description;
            license = [
              pkgs.lib.licenses.mit
              pkgs.lib.licenses.asl20
            ];
            platforms = pkgs.lib.platforms.unix;
          }
          // pkgs.lib.optionalAttrs (mainProgram != null) { inherit mainProgram; };
        };

      elysian-zpool-compat = mkWorkspaceCrate {
        pname = "elysian-zpool-compat";
        description = "Pure-safe no_std OpenZFS 2.3+ feature registry, RO/RW mount safety policy, and anti-clobber vdev fingerprinting";
      };
      elysian-install-gui = mkWorkspaceCrate {
        pname = "elysian-install-gui";
        description = "Pure-safe 6-step Wayland installer GUI core, HiDPI layout engine, and locked-ZPool safety proofs";
        mainProgram = "elysia-install-gui";
      };
      elysian-cuda-p2p-oracle-rs = mkWorkspaceCrate {
        pname = "elysian-cuda-p2p-oracle";
        version = "0.1.0-alpha.2";
        description = "Pure-safe CUDA SDK conformance, Linux 7.4 io_uring dma-buf P2P, differential latency, and TTS WAV oracle crate";
      };
      elysian-stage4-bench-rs = mkWorkspaceCrate {
        pname = "elysian-stage4-bench";
        description = "Pure-safe Tier 3 differential Linux 7.4 vs Elysia benchmark, telemetry, and Book/Paper table emitter crate";
        mainProgram = "elysian-stage4-bench";
      };
      elysian-book-citations = mkWorkspaceCrate {
        pname = "elysian-book-citations";
        description = "Pure-safe DOI and source-code line-range tooltip citation validator";
      };
      elysian-relibc = mkWorkspaceCrate {
        pname = "elysian-relibc";
        description = "Pure-Rust no_std elysian-relibc ABI v1 bridge and conformance harness";
      };
      elygit = mkWorkspaceCrate {
        pname = "elygit";
        description = "Pure-Rust zero-C drop-in Git CLI with DCO 1.1 and OpenSSH ED25519 signing";
        mainProgram = "elygit";
      };
      elysian-forge-git = mkWorkspaceCrate {
        pname = "elysian-forge-git";
        description = "Pure-Rust Git server contracts and Smart HTTP/SSH transport with ED25519/DCO pre-receive verification and ZFS snapshot-on-push";
      };
      elysian-forge-mirror = mkWorkspaceCrate {
        pname = "elysian-forge-mirror";
        description = "Clean-room pure-safe multi-forge mirroring adapters with fail-closed redaction and anti-loop reconciliation";
      };
      elysian-forge-ci = mkWorkspaceCrate {
        pname = "elysian-forge-ci";
        description = "Pure-safe self-hosted forge CI engine with workflow DAG parser, owner-only auth gate, and ephemeral KVM runner FSM";
      };
      elysian-dev-env = mkWorkspaceCrate {
        pname = "elysian-dev-env";
        version = "0.1.0-alpha.1";
        description = "Clean-room pure-safe CLI and policy library for Elysian developer environments, Polkit-aware ED25519 SSH key setup, L0/L1 orchestration, and L2 chaos runners";
        mainProgram = "elysian-dev-env";
      };
      elysian-oracle = mkWorkspaceCrate {
        pname = "elysian-oracle";
        version = "0.1.0-alpha.1";
        description = "Unified pure-safe CLI wrapping elysian-realm oracle, harness, and milestone-audit library crates";
        mainProgram = "elysian-oracle";
      };
      elysian-uname = mkWorkspaceCrate {
        pname = "elysian-uname";
        version = "0.1.0-alpha.1";
        description = "Clean-room pure-safe POSIX/GNU uname replacement reporting ElyOS for Elysia kernels";
        mainProgram = "elysian-uname";
      };
      elysian-vmm = mkWorkspaceCrate {
        pname = "elysian-vmm";
        version = "0.1.0-alpha.1";
        description = "Pure-safe Cloud Hypervisor VMM backend composing NVMe, faultblk, pflash, serial, swtpm, seedfat, usernet, vhost-vsock, and isa-debug-exit";
        mainProgram = "elysian-vmm";
      };

      elysian-cuda-vk = pkgs.rustPlatform.buildRustPackage {
        pname = "elysian-cuda-vk";
        version = "0.1.0";
        src = self;
        cargoLock.lockFile = ./Cargo.lock;
        cargoBuildFlags = [ "-p" "elysian-cuda-vk" ];
        # Integration tests (c_abi_conformance, hw_gpu_cross_vendor) require a live
        # Vulkan/Lavapipe ICD and run outside the build sandbox in CI.
        cargoTestFlags = [ "-p" "elysian-cuda-vk" "--lib" ];
        postInstall = ''
          mkdir -p "$out/lib"
          so=""
          for cand in "$out/lib/libelysian_cuda_vk.so" "$out/lib/libelysian_cuda_vk.dylib"; do
            if [[ -f "$cand" ]]; then
              so="$cand"
              break
            fi
          done
          if [[ -n "$so" ]]; then
            base="$(basename "$so")"
            for link in \
              libcuda.so.1 libcuda.so \
              libcudart.so.10.2 libcudart.so.11.0 libcudart.so.12 libcudart.so.13 libcudart.so \
              libcublas.so.11 libcublas.so.12 libcublas.so.13 libcublas.so \
              libcublasLt.so.11 libcublasLt.so.12 libcublasLt.so.13 libcublasLt.so \
              libnvrtc.so.11.2 libnvrtc.so.12 libnvrtc.so.13 libnvrtc.so \
              libnvidia-ml.so.1 libnvidia-ml.so; do
              ln -sf "$base" "$out/lib/$link"
            done
          fi
        '';
        meta = with pkgs.lib; {
          description = "Cross-platform CUDA Driver/Runtime/cuBLAS/NVRTC/NVML C ABI shim over Vulkan compute";
          license = [ licenses.mit licenses.asl20 ];
          platforms = platforms.linux ++ platforms.darwin;
        };
      };

      zfs-provision = pkgs.callPackage ./nix/packages/zfs-provision { };
      elysian-hw-p16-gen2-oracle = pkgs.callPackage ./nix/packages/hw-oracles/p16-gen2.nix { };
      elysian-hw-surface-arm64-oracle = pkgs.callPackage ./nix/packages/hw-oracles/surface-arm64.nix { };
      elysian-cyrene-preflight = pkgs.callPackage ./nix/packages/hw-oracles/cyrene-preflight.nix { };
      elysian-sandbox = import ./nix/packages/elysian-sandbox { inherit pkgs; };
      live-usb-oracle = pkgs.callPackage ./nix/packages/live-usb-oracle {
        cyreneZfsProvision = zfs-provision;
      };
      cyrene-hw-oracle = pkgs.callPackage ./nix/packages/elysian-sandbox/cyrene-hw-oracle.nix { };
      zts-runner = pkgs.callPackage ./nix/packages/elysian-sandbox/zts-runner.nix { };
      zts-live = pkgs.callPackage ./nix/packages/elysian-sandbox/zts-live.nix {
        elysianFirecracker = elysian-sandbox.elysian-firecracker;
      };
      net-oracle = pkgs.callPackage ./nix/packages/elysian-sandbox/net-oracle.nix {
        elysianFirecracker = elysian-sandbox.elysian-firecracker;
      };
      bpf-oracle = pkgs.callPackage ./nix/packages/elysian-sandbox/bpf-oracle.nix {
        elysianFirecracker = elysian-sandbox.elysian-firecracker;
      };
      browser-oracle = pkgs.callPackage ./nix/packages/elysian-sandbox/browser-oracle.nix {
        elysianFirecracker = elysian-sandbox.elysian-firecracker;
      };
      asym-sched-oracle = pkgs.callPackage ./nix/packages/elysian-sandbox/asym-sched-oracle.nix {
        elysianFirecracker = elysian-sandbox.elysian-firecracker;
      };
      cuda-oracle = pkgs.callPackage ./nix/packages/elysian-sandbox/cuda-oracle.nix {
        elysianFirecracker = elysian-sandbox.elysian-firecracker;
      };
      gpu-vulkan-oracle = pkgs.callPackage ./nix/packages/elysian-sandbox/gpu-vulkan-oracle.nix {
        elysianFirecracker = elysian-sandbox.elysian-firecracker;
      };
      zswap-bench = pkgs.callPackage ./nix/packages/elysian-sandbox/zswap-bench.nix { };
      secprofile-on-off-bench =
        pkgs.callPackage ./nix/packages/elysian-sandbox/secprofile-on-off-bench.nix { };
      stage1-preflight = pkgs.callPackage ./nix/packages/elysian-sandbox/stage1-preflight.nix {
        usePhiLia093Default = false;
      };
      stage1-oracle = pkgs.callPackage ./nix/packages/elysian-sandbox/stage1-oracle.nix {
        usePhiLia093Default = false;
      };
      stage2-oracle = pkgs.callPackage ./nix/packages/elysian-sandbox/stage2-oracle.nix { };
      cyrene-vm-e2e = pkgs.callPackage ./nix/packages/elysian-sandbox/cyrene-vm-e2e.nix { };
      oci-oracle = pkgs.callPackage ./nix/packages/elysian-sandbox/oci-oracle.nix { };
      assurance-gate = pkgs.callPackage ./nix/packages/elysian-sandbox/assurance-gate.nix {
        oracles = {
          elysian-live-usb-oracle = live-usb-oracle;
          elysian-cyrene-hw-oracle = cyrene-hw-oracle.elysian-cyrene-hw-oracle;
          elysian-zts-runner = zts-runner.elysian-zts-runner;
          elysian-zts-live = zts-live.elysian-zts-live;
          elysian-net-oracle = net-oracle.elysian-net-oracle;
          elysian-bpf-oracle = bpf-oracle.elysian-bpf-oracle;
          elysian-browser-oracle = browser-oracle.elysian-browser-oracle;
          elysian-asym-sched-oracle = asym-sched-oracle.elysian-asym-sched-oracle;
          elysian-cuda-oracle = cuda-oracle.elysian-cuda-oracle;
          elysian-gpu-vulkan-oracle = gpu-vulkan-oracle.elysian-gpu-vulkan-oracle;
          elysian-zswap-bench = zswap-bench.elysian-zswap-bench;
          elysian-secprofile-on-off-bench = secprofile-on-off-bench.elysian-secprofile-on-off-bench;
          cyrene-stage1-preflight = stage1-preflight.cyrene-stage1-preflight;
          elysian-stage1-oracle = stage1-oracle.elysian-stage1-oracle;
          elysian-stage2-oracle = stage2-oracle.elysian-stage2-oracle;
          elysian-oci-oracle = oci-oracle.elysian-oci-oracle;
          inherit
            elysian-realm
            elysian-eac-oracle
            elysian-libc-oracle
            elysian-nested-virt-oracle
            elysian-isolation-audit
            elysian-hw-p16-gen2-oracle
            elysian-hw-surface-arm64-oracle
            elysian-cyrene-vm-e2e-soak
            elysia-installer-ux-vm
            elysian-cuda-p2p-oracle
            elysian-stage4-bench
            elysian-thinkpad-p16-oracle
            elysian-rpool-dualboot-gate
            elysian-cyrene-bootnext-preflight
            elysian-zfs-torture
            elysian-scratch-hw-torture
            ;
        };
      };

      elysian-eac-oracle = (pkgs.callPackage ./nix/packages/elysian-oracles/eac-oracle.nix { }).elysian-eac-oracle;
      elysian-libc-oracle = (pkgs.callPackage ./nix/packages/elysian-oracles/libc-oracle.nix { }).elysian-libc-oracle;
      elysian-nested-virt-oracle = (pkgs.callPackage ./nix/packages/elysian-oracles/nested-virt-oracle.nix { }).elysian-nested-virt-oracle;
      elysian-isolation-audit = (pkgs.callPackage ./nix/packages/elysian-oracles/isolation-audit.nix { }).elysian-isolation-audit;

      elysian-cyrene-vm-e2e-soak = (pkgs.callPackage ./nix/packages/cyrene-vm-e2e-soak { }).elysian-cyrene-vm-e2e-soak;
      elysia-installer-ux-vm = pkgs.callPackage ./nix/packages/installer-ux-vm { };
      elysian-cuda-p2p-oracle = pkgs.callPackage ./nix/packages/cuda-p2p-oracle { };
      elysian-stage4-bench = pkgs.callPackage ./nix/packages/stage4-bench { };
      elysian-thinkpad-p16-oracle = pkgs.callPackage ./nix/packages/thinkpad-p16-oracle { };
      elysian-rpool-dualboot-gate = pkgs.callPackage ./nix/packages/rpool-dualboot-gate { };
      elysian-cyrene-bootnext-preflight = (pkgs.callPackage ./nix/packages/cyrene-bootnext-preflight { }).elysian-cyrene-bootnext-preflight;
      elysian-zfs-torture = (pkgs.callPackage ./nix/packages/zfs-torture { }).elysian-zfs-torture;
      elysian-zfs-rollback = pkgs.callPackage ./nix/packages/zfs-rebuild-snapshots { };
      elysian-scratch-hw-torture = pkgs.callPackage ./nix/packages/scratch-hw-torture { };
      philia-rebuild-oracle = pkgs.callPackage ./nix/packages/philia-rebuild-oracle {
        philiaNixosTool = philia093.packages.${system}.philia093-nixos-tool;
      };
      # Wave 36-41 E2E harnesses, differential oracles, and hardware benchmarks (DAB-724).
      hid-app-e2e = pkgs.callPackage ./nix/packages/hid-app-e2e { };
      app-sandbox-oracle = pkgs.callPackage ./nix/packages/app-sandbox-oracle { };
      media-pipeline-e2e = pkgs.callPackage ./nix/packages/media-pipeline-e2e { };
      recovery-chaos-e2e = pkgs.callPackage ./nix/packages/recovery-chaos-e2e { };
      elynix-diff-oracle = pkgs.callPackage ./nix/packages/elynix-diff-oracle { };
      cargo-cas-e2e = pkgs.callPackage ./nix/packages/cargo-cas-e2e { };
      vodka-oracle = pkgs.callPackage ./nix/packages/vodka-oracle { };
      cuda-vk-hw-bench = pkgs.callPackage ./nix/packages/cuda-vk-hw-bench { };
      vk-hw-accel-oracle = pkgs.callPackage ./nix/packages/vk-hw-accel-oracle { };
      # Wave 52F unmodified nvcc CUDA binary compatibility matrix (DAB-800).
      cuda-vk-compat-e2e = pkgs.callPackage ./nix/packages/cuda-vk-compat-e2e { };
      mkCudaCompatCorpus =
        toolkitLabel: cudaPackages:
        pkgs.callPackage ./nix/packages/cuda-vk-compat-e2e/mk-corpus.nix {
          inherit cudaPackages toolkitLabel;
          arch = "80";
        };
      cuda-vk-compat-corpus-11-8 = mkCudaCompatCorpus "11.8" legacyCudaPkgs.cudaPackages_11_8;
      cuda-vk-compat-corpus-12-6 = mkCudaCompatCorpus "12.6" pkgs.cudaPackages_12_6;
      cuda-vk-compat-corpus-12-9 = mkCudaCompatCorpus "12.9" pkgs.cudaPackages_12_9;
      cuda-vk-compat-corpus-13-0 = mkCudaCompatCorpus "13.0" pkgs.cudaPackages_13_0;
      cuda-vk-compat-corpus-13-5 = mkCudaCompatCorpus "13.5" pkgs.cudaPackages_13_5;

      live-usb-zfs-harness = pkgs.writeShellScriptBin "elysian-live-usb-zfs-harness" ''
        export PATH="${
          pkgs.lib.makeBinPath [
            elysian-realm
            pkgs.python3
            pkgs.gptfdisk
            pkgs.zfs
            pkgs.qemu_kvm
            pkgs.coreutils
          ]
        }:$PATH"
        export OVMF_CODE_PATH="''${OVMF_CODE_PATH:-${pkgs.OVMFFull.fd}/FV/OVMF_CODE.fd}"
        export OVMF_VARS_PATH="''${OVMF_VARS_PATH:-${pkgs.OVMFFull.fd}/FV/OVMF_VARS.fd}"
        exec ${pkgs.python3}/bin/python3 -B ${./nix/tests/live_usb_zfs_harness.py} \
          --elysian-bin ${pkgs.lib.getExe elysian-realm} \
          "$@"
      '';

      elysia-nixos-guest = import ./nix/packages/elysian-sandbox/elysia-nixos-guest.nix {
        inherit pkgs nixpkgs inputs system;
      };
      elysia-nixos-systemd = import ./nix/packages/elysian-sandbox/elysia-nixos-systemd.nix {
        inherit pkgs nixpkgs inputs system;
        elysianFirecracker = elysian-sandbox.elysian-firecracker;
        elysiaElyldProbe = elysia-nixos-guest.elysia-elyld-probe;
      };

      elysian-live-usb = nixpkgs.lib.nixosSystem {
        inherit system;
        modules = [
          elymalloc.nixosModules.memoryAllocator
          ./nix/modules/live-usb.nix
          ./nix/modules/uutils-coreutils.nix
          (
            { pkgs, lib, ... }:
            {
              nixpkgs.config.allowUnfree = true;
              nixpkgs.overlays = [ elyosToolchainOverlay ];
              elysian.liveUsb.elysiaDemoEfi = "${elysia.packages.${system}.elysia-uefi}/share/elysia/elysia-x86_64.efi";
              # Rust uutils (lib.hiPrio -10) outranks selfhostCore (-5) with zero
              # buildEnv collisions; selfhostCore still beats stock nixpkgs (5).
              elysian.uutilsCoreutils = {
                enable = true;
                mode = "elysian-services";
                enableFindutils = true;
                enableDiffutils = true;
                elysianUnamePackage = elysian-uname;
              };
              environment.systemPackages = [
                elysia-nixos-guest.elysia-elyld-probe
                # ElyLD-linked self-hosting toolchain (DAB-781).
                (lib.setPrio (-5) pkgs.selfhostCore)
              ];
              system.stateVersion = "25.11";
            }
          )
        ];
      };

      thinkpad-dev-live-iso = nixpkgs.lib.nixosSystem {
        inherit system;
        modules = [
          elymalloc.nixosModules.memoryAllocator
          ./nix/modules/thinkpad-dev-live-iso.nix
          ./nix/modules/uutils-coreutils.nix
          (
            { pkgs, lib, ... }:
            {
              nixpkgs.config.allowUnfree = true;
              nixpkgs.overlays = [ elyosToolchainOverlay ];
              elysian.thinkpadDevLiveIso = {
                enable = true;
                devEnvPackage = elysian-dev-env;
              };
              elysian.liveUsb.elysiaDemoEfi = "${elysia.packages.${system}.elysia-uefi}/share/elysia/elysia-x86_64.efi";
              elysian.uutilsCoreutils = {
                enable = true;
                mode = "elysian-services";
                enableFindutils = true;
                enableDiffutils = true;
                elysianUnamePackage = elysian-uname;
              };
              environment.systemPackages = [
                elysia-nixos-guest.elysia-elyld-probe
                (lib.setPrio (-5) pkgs.selfhostCore)
              ];
              system.stateVersion = "25.11";
            }
          )
        ];
      };

      subhost-l1-system = nixpkgs.lib.nixosSystem {
        inherit system;
        specialArgs = {
          inherit inputs elyosToolchainOverlay;
          elysianUnamePkg = elysian-uname;
        };
        modules = [ ./nix/subhost-l1-system.nix ];
      };

      example-full-stack-desktop = nixpkgs.lib.nixosSystem {
        inherit system;
        specialArgs = {
          inherit inputs elyosToolchainOverlay;
          elysianUnamePkg = elysian-uname;
        };
        modules = [
          ./nix/examples/example-full-stack-desktop.nix
          {
            nixpkgs.config.allowUnfree = true;
          }
        ];
      };

      elyos-link-audit = pkgs.callPackage ./nix/packages/elyos-link-audit { };
      selfhost-gap-oracle = pkgs.callPackage ./nix/packages/selfhost-gap-oracle { };
      selfhost-fixpoint = pkgs.callPackage ./nix/packages/selfhost-fixpoint { };
      pkgsElyOS = import nixpkgs {
        inherit system;
        config.allowUnfree = true;
        overlays = [ elyosToolchainOverlay ];
      };
      inherit (pkgsElyOS) selfhostCore pkgsElyOSWorld glibcElyld;

      # Opt-in: the desktop example with every final-stage package built by
      # the ElyLD stdenv (`config.replaceStdenv`). Used only for the
      # bounded background world-build report, never as a default.
      example-full-stack-desktop-elyos-world = nixpkgs.lib.nixosSystem {
        inherit system;
        specialArgs = { inherit inputs elyosToolchainOverlay; };
        modules = [
          ./nix/examples/example-full-stack-desktop.nix
          {
            nixpkgs.config = {
              allowUnfree = true;
              replaceStdenv = { pkgs }: pkgs.useElyldLinker pkgs.stdenv;
            };
          }
        ];
      };

      elysian-examples-full-stack-e2e = pkgs.callPackage ./nix/packages/examples-full-stack-e2e {
        philiaNixosTool = philia093.packages.${system}.philia093-nixos-tool;
        philiaEfi = philia093.packages.${system}.philia093-efi;
        elysiaUefi = elysia.packages.${system}.elysia-uefi;
        elysiaNixosRootfs = elysia-nixos-guest.elysia-nixos-rootfs;
        elysiaNixosSquashfs = elysia-nixos-guest.elysia-nixos-squashfs;
        elysiaNixosRootfsCombined = elysia-nixos-guest.elysia-nixos-rootfs-combined;
        elysiaElyldProbe = elysia-nixos-guest.elysia-elyld-probe;
        exampleDesktop = example-full-stack-desktop;
        liveIso = elysian-live-usb.config.system.build.isoImage;
        flakeLock = ./flake.lock;
        inherit nixpkgs system;
      };

      mkApp = drv: {
        type = "app";
        program = pkgs.lib.getExe drv;
      };
    in
    {
      overlays = {
        elyosToolchain = elyosToolchainOverlay;
        rustc-elymalloc = import ./nix/overlays/rustc-elymalloc.nix;
      };

      # Opt-in ElyLD-stdenv world (`config.replaceStdenv`); never used by
      # default configurations.
      legacyPackages.${system} = {
        inherit pkgsElyOSWorld glibcElyld;
        exampleDesktopElyOSWorld = example-full-stack-desktop-elyos-world.config.system.build.toplevel;
        selfhostCoreSeedRoots = selfhostCore.seedRoots;
      };

      nixosModules = {
        live-usb = ./nix/modules/live-usb.nix;
        thinkpad-dev-live-iso = ./nix/modules/thinkpad-dev-live-iso.nix;
        cyrene-live-iso-ai = ./nix/modules/cyrene-live-iso-ai.nix;
        elysian-agent-sandbox = ./nix/modules/elysian-agent-sandbox.nix;
        elyos-github-runners = ./nix/modules/elyos-github-runners.nix;
        elysian-scheduler = ./nix/modules/elysian-scheduler.nix;
        rustc-elymalloc = ./nix/modules/rustc-elymalloc.nix;
        agents-pool = ./nix/modules/agents-pool.nix;
        world-rebuild = ./nix/modules/world-rebuild.nix;
        polkit = ./nix/modules/polkit.nix;
        philia093 = ./nix/modules/philia093.nix;
        # Compatibility alias for pre-PhiLia093 consumers.
        sprout = ./nix/modules/philia093.nix;
        elysia-dualboot = ./nix/modules/elysia-dualboot.nix;
        zfsRebuildSnapshots = ./nix/modules/zfs-rebuild-snapshots.nix;
        zfsVmDelegation = ./nix/modules/zfs-vm-delegation.nix;
        sshd = ./nix/modules/sshd.nix;
        workstation-cyrene = ./nix/profiles/workstations/cyrene/default.nix;
        workstation-thinkpad-p16-gen2 = ./nix/profiles/workstations/thinkpad-p16-gen2/default.nix;
        workstation-surface-arm64 = ./nix/profiles/workstations/surface-arm64/default.nix;
        # Wave 36-41 feature and hardware modules (DAB-724).
        modernConsole = ./nix/modules/modern-console.nix;
        unprivilegedRr = ./nix/modules/unpriv-rr.nix;
        aiCopilot = ./nix/modules/ai-copilot.nix;
        appSandboxing = ./nix/modules/app-sandboxing.nix;
        disasterRecovery = ./nix/modules/disaster-recovery.nix;
        cargoCasDev = ./nix/modules/cargo-cas-dev.nix;
        vodka = ./nix/modules/vodka.nix;
        uutilsCoreutils =
          { lib, pkgs, ... }:
          {
            imports = [ ./nix/modules/uutils-coreutils.nix ];
            elysian.uutilsCoreutils.elysianUnamePackage = lib.mkDefault (
              self.packages.${pkgs.stdenv.hostPlatform.system}.elysian-uname or null
            );
          };
        cudaVulkan =
          { lib, pkgs, ... }:
          {
            imports = [ ./nix/modules/cuda-vulkan.nix ];
            elysian.cudaVulkan.package = lib.mkDefault self.packages.${pkgs.stdenv.hostPlatform.system}.elysian-cuda-vk;
          };
        elysianSubhostVm = ./nix/modules/elysian-subhost-vm.nix;
        elysianDevEnv =
          { lib, pkgs, ... }:
          {
            imports = [ ./nix/modules/elysian-dev-env.nix ];
            services.elysianDevEnv.package = lib.mkDefault (
              self.packages.${pkgs.stdenv.hostPlatform.system}.elysian-dev-env or null
            );
          };
        thinkpadP16Gen2 = ./nix/hardware/thinkpad-p16-gen2.nix;
        surfaceX1e80100 = ./nix/hardware/surface-x1e80100.nix;
        elysianVgsp = ./nix/modules/elysian-vgsp.nix;
        elysianPipewireLive = ./nix/modules/elysian-pipewire-live.nix;
        elysianSystemd = ./nix/modules/elysian-systemd.nix;
        elysianGreeter = ./nix/modules/elysian-greeter.nix;
        elysianKwin = ./nix/modules/elysian-kwin.nix;
        winCompatRuntime = ./nix/modules/win-compat-runtime.nix;
        elysianRattle = ./nix/modules/elysian-rattle.nix;
        elysianAntt = ./nix/modules/elysian-antt.nix;
        elysianSimpipeOracle = ./nix/modules/elysian-simpipe-oracle.nix;
        nfsRdmaExport = ./nix/modules/nfs-rdma-export.nix;
        l1NvmeZfs = ./nix/modules/l1-nvme-zfs.nix;
        l1SelfhostedCi = ./nix/modules/l1-selfhosted-ci.nix;
        mediaDrmHdcp = ./nix/modules/media-drm-hdcp.nix;
        kdeBranding = ./nix/modules/kde-branding.nix;
        zedElyos = ./nix/modules/zed-elyos.nix;
      };

      nixosConfigurations = {
        elysian-live-usb = elysian-live-usb;
        thinkpad-dev-live-iso = thinkpad-dev-live-iso;
        example-full-stack-desktop = example-full-stack-desktop;
        subhost-l1 = subhost-l1-system;
      };

      packages.${system} = {
        default = elysian-realm;
        inherit selfhostCore elyos-link-audit selfhost-gap-oracle selfhost-fixpoint;
        inherit elysian-realm live-usb-oracle zfs-provision;
        inherit elysian-hw-p16-gen2-oracle elysian-hw-surface-arm64-oracle;
        inherit elysian-cyrene-preflight;
        elysian-live-usb-zfs-harness = live-usb-zfs-harness;
        inherit
          elysian-eac-oracle
          elysian-libc-oracle
          elysian-nested-virt-oracle
          elysian-isolation-audit
          ;
        elysian-live-iso = elysian-live-usb.config.system.build.isoImage;
        thinkpad-dev-live-iso = thinkpad-dev-live-iso.config.system.build.isoImage;
        subhost-l1-image = subhost-l1-system.config.system.build.subhostL1Image;
        # Migrated Elysian sandbox & oracle suite (23Q-1a, DAB-662).
        elysian-live-usb-oracle = live-usb-oracle;
        elysian-cyrene-hw-oracle = cyrene-hw-oracle.elysian-cyrene-hw-oracle;
        elysian-zts-runner = zts-runner.elysian-zts-runner;
        elysian-zts-live = zts-live.elysian-zts-live;
        elysian-net-oracle = net-oracle.elysian-net-oracle;
        elysian-bpf-oracle = bpf-oracle.elysian-bpf-oracle;
        elysian-browser-oracle = browser-oracle.elysian-browser-oracle;
        elysian-asym-sched-oracle = asym-sched-oracle.elysian-asym-sched-oracle;
        elysian-cuda-oracle = cuda-oracle.elysian-cuda-oracle;
        elysian-gpu-vulkan-oracle = gpu-vulkan-oracle.elysian-gpu-vulkan-oracle;
        elysian-zswap-bench = zswap-bench.elysian-zswap-bench;
        elysian-secprofile-on-off-bench = secprofile-on-off-bench.elysian-secprofile-on-off-bench;
        cyrene-stage1-preflight = stage1-preflight.cyrene-stage1-preflight;
        elysian-stage1-oracle = stage1-oracle.elysian-stage1-oracle;
        elysian-stage2-oracle = stage2-oracle.elysian-stage2-oracle;
        elysian-cyrene-vm-e2e = cyrene-vm-e2e.elysian-cyrene-vm-e2e;
        elysian-oci-oracle = oci-oracle.elysian-oci-oracle;
        elysian-assurance-gate = assurance-gate.elysian-assurance-gate;
        # Standalone workspace crates (32C-flake-wire, DAB-655).
        inherit
          elysian-zpool-compat
          elysian-oracle
          elysian-install-gui
          elysian-cuda-p2p-oracle-rs
          elysian-stage4-bench-rs
          elysian-book-citations
          elysian-relibc
          elysian-cuda-vk
          elygit
          elysian-forge-git
          elysian-forge-mirror
          elysian-forge-ci
          elysian-dev-env
          elysian-uname
          elysian-vmm
          ;
        # Additional Nix oracle, VM soak, and hardware torture packages (32C-flake-wire, DAB-655).
        inherit
          elysian-cyrene-vm-e2e-soak
          elysia-installer-ux-vm
          elysian-cuda-p2p-oracle
          elysian-stage4-bench
          elysian-thinkpad-p16-oracle
          elysian-rpool-dualboot-gate
          elysian-cyrene-bootnext-preflight
          elysian-zfs-torture
          elysian-zfs-rollback
          elysian-scratch-hw-torture
          philia-rebuild-oracle
          hid-app-e2e
          app-sandbox-oracle
          media-pipeline-e2e
          recovery-chaos-e2e
          elynix-diff-oracle
          cargo-cas-e2e
          vodka-oracle
          cuda-vk-hw-bench
          vk-hw-accel-oracle
          cuda-vk-compat-e2e
          cuda-vk-compat-corpus-11-8
          cuda-vk-compat-corpus-12-6
          cuda-vk-compat-corpus-12-9
          cuda-vk-compat-corpus-13-0
          cuda-vk-compat-corpus-13-5
          elysian-examples-full-stack-e2e
          ;
        elysia-nixos-rootfs = elysia-nixos-guest.elysia-nixos-rootfs;
        elysia-nixos-squashfs = elysia-nixos-guest.elysia-nixos-squashfs;
        elysia-nixos-rootfs-combined = elysia-nixos-guest.elysia-nixos-rootfs-combined;
        elysia-nixos-manifest = elysia-nixos-guest.elysia-nixos-manifest;
        elysia-elyld-probe = elysia-nixos-guest.elysia-elyld-probe;
        elysia-nixos-systemd-rootfs = elysia-nixos-systemd.elysia-nixos-systemd-rootfs;
        elysia-nixos-systemd-squashfs = elysia-nixos-systemd.elysia-nixos-systemd-squashfs;
      };

      apps.${system} = {
        default = mkApp elysian-realm;
        elysian-realm = mkApp elysian-realm;
        elysian-live-usb-zfs-harness = mkApp live-usb-zfs-harness;
        elysian-eac-oracle = mkApp elysian-eac-oracle;
        elysian-libc-oracle = mkApp elysian-libc-oracle;
        elysian-nested-virt-oracle = mkApp elysian-nested-virt-oracle;
        elysian-isolation-audit = mkApp elysian-isolation-audit;
        elysian-hw-p16-gen2-oracle = mkApp elysian-hw-p16-gen2-oracle;
        elysian-hw-surface-arm64-oracle = mkApp elysian-hw-surface-arm64-oracle;
        elysian-cyrene-preflight = mkApp elysian-cyrene-preflight;
        # Migrated Elysian sandbox & oracle suite (23Q-1a, DAB-662).
        elysian-live-usb-oracle = mkApp live-usb-oracle;
        elysian-cyrene-hw-oracle = mkApp cyrene-hw-oracle.elysian-cyrene-hw-oracle;
        elysian-zts-runner = mkApp zts-runner.elysian-zts-runner;
        elysian-zts-live = mkApp zts-live.elysian-zts-live;
        elysian-net-oracle = mkApp net-oracle.elysian-net-oracle;
        elysian-bpf-oracle = mkApp bpf-oracle.elysian-bpf-oracle;
        elysian-browser-oracle = mkApp browser-oracle.elysian-browser-oracle;
        elysian-asym-sched-oracle = mkApp asym-sched-oracle.elysian-asym-sched-oracle;
        elysian-cuda-oracle = mkApp cuda-oracle.elysian-cuda-oracle;
        elysian-gpu-vulkan-oracle = mkApp gpu-vulkan-oracle.elysian-gpu-vulkan-oracle;
        elysian-zswap-bench = mkApp zswap-bench.elysian-zswap-bench;
        elysian-secprofile-on-off-bench = mkApp secprofile-on-off-bench.elysian-secprofile-on-off-bench;
        cyrene-stage1-preflight = mkApp stage1-preflight.cyrene-stage1-preflight;
        elysian-stage1-oracle = mkApp stage1-oracle.elysian-stage1-oracle;
        elysian-stage2-oracle = mkApp stage2-oracle.elysian-stage2-oracle;
        elysian-cyrene-vm-e2e = mkApp cyrene-vm-e2e.elysian-cyrene-vm-e2e;
        elysian-oci-oracle = mkApp oci-oracle.elysian-oci-oracle;
        elysian-assurance-gate = mkApp assurance-gate.elysian-assurance-gate;
        # Binary workspace crates & additional Nix harnesses (32C-flake-wire, DAB-655).
        elysian-install-gui = mkApp elysian-install-gui;
        elysian-dev-env = mkApp elysian-dev-env;
        elysian-vmm = mkApp elysian-vmm;
        elygit = mkApp elygit;
        elysian-stage4-bench-rs = mkApp elysian-stage4-bench-rs;
        elysian-cyrene-vm-e2e-soak = mkApp elysian-cyrene-vm-e2e-soak;
        elysia-installer-ux-vm = mkApp elysia-installer-ux-vm;
        elysian-cuda-p2p-oracle = mkApp elysian-cuda-p2p-oracle;
        elysian-stage4-bench = mkApp elysian-stage4-bench;
        elysian-thinkpad-p16-oracle = mkApp elysian-thinkpad-p16-oracle;
        elysian-rpool-dualboot-gate = mkApp elysian-rpool-dualboot-gate;
        elysian-cyrene-bootnext-preflight = mkApp elysian-cyrene-bootnext-preflight;
        elysian-zfs-torture = mkApp elysian-zfs-torture;
        elysian-zfs-rollback = mkApp elysian-zfs-rollback;
        elysian-scratch-hw-torture = mkApp elysian-scratch-hw-torture;
        philia-rebuild-oracle = mkApp philia-rebuild-oracle;
        cuda-vk-compat-e2e = mkApp cuda-vk-compat-e2e;
        elysian-examples-full-stack-e2e = mkApp elysian-examples-full-stack-e2e;
      };

      devShells.${system}.default =
        let
          formalToolchain = import ./nix/formal-toolchain/toolchain.nix pkgs;
        in
        pkgs.mkShell {
          packages =
            (with pkgs; [
              cargo
              rustc
              rustfmt
              clippy
              python3
              qemu_kvm
              swtpm
              zfs
              z3
            ])
            ++ formalToolchain.packages
            ++ pkgs.lib.optional (pkgs ? jaq) pkgs.jaq;
        };

      checks.${system} = {
        inherit elysian-realm live-usb-oracle zfs-provision;
        inherit elysian-hw-p16-gen2-oracle elysian-hw-surface-arm64-oracle;
        inherit elysian-cyrene-preflight;
        inherit
          elysian-zpool-compat
          elysian-oracle
          elysian-install-gui
          elysian-cuda-p2p-oracle-rs
          elysian-stage4-bench-rs
          elysian-book-citations
          elysian-relibc
          elysian-cyrene-vm-e2e-soak
          elysia-installer-ux-vm
          elysian-cuda-p2p-oracle
          elysian-stage4-bench
          elysian-thinkpad-p16-oracle
          elysian-rpool-dualboot-gate
          elysian-cyrene-bootnext-preflight
          elysian-zfs-torture
          elysian-zfs-rollback
          elysian-scratch-hw-torture
          philia-rebuild-oracle
          hid-app-e2e
          app-sandbox-oracle
          media-pipeline-e2e
          recovery-chaos-e2e
          elynix-diff-oracle
          cargo-cas-e2e
          vodka-oracle
          cuda-vk-hw-bench
          vk-hw-accel-oracle
          cuda-vk-compat-e2e
          ;
        flake-consolidation = pkgs.writeText "flake-consolidation-eval.json" (
          builtins.toJSON (
            import ./nix/tests/flake_consolidation_eval.nix {
              inherit nixpkgs;
            }
          )
          + "\n"
        );
      };

      lib = {
        mkCyreneSproutEval =
          {
            targetSystem ? system,
          }:
          import ./nix/tests/cyrene-philia093-eval.nix {
            inherit pkgs nixpkgs;
            inputs = inputs // {
              sprout = philia093; # deprecated compat alias
            };
            system = targetSystem;
          };
      };
    };
}
