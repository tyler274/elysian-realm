{
  description = "Elysian-Realm OS stack CLI, LiveUSB builder, declarative ZFS provisioner, and NixOS/Elysia tooling";

  inputs = {
    nixpkgs.url = "git+https://github.com/nixos/nixpkgs.git?ref=nixos-unstable&shallow=1";
    lanzaboote = {
      url = "git+https://github.com/nix-community/lanzaboote.git?shallow=1";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    sprout = {
      url = "github:tyler274/sprout";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    elyld = {
      url = "github:tyler274/ElyLD";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    {
      self,
      nixpkgs,
      lanzaboote,
      sprout,
      elyld,
    }@inputs:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs {
        inherit system;
        config.allowUnfree = true;
      };

      elysian-realm = pkgs.rustPlatform.buildRustPackage {
        pname = "elysian-realm";
        version = "0.1.0-alpha.2";
        src = self;
        cargoLock.lockFile = ./Cargo.lock;
        meta = {
          description = "Elysian-Realm OS stack CLI: LiveUSB builder, declarative ZFS storage provisioner, installer, and NixOS/Elysia tooling";
          license = pkgs.lib.licenses.mit;
          mainProgram = "elysian-realm";
          platforms = pkgs.lib.platforms.unix;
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
        useSproutDefault = false;
      };
      stage1-oracle = pkgs.callPackage ./nix/packages/elysian-sandbox/stage1-oracle.nix {
        useSproutDefault = false;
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
            elysian-eac-oracle
            elysian-libc-oracle
            elysian-nested-virt-oracle
            elysian-isolation-audit
            elysian-hw-p16-gen2-oracle
            elysian-hw-surface-arm64-oracle
            ;
        };
      };

      elysian-eac-oracle = (pkgs.callPackage ./nix/packages/elysian-oracles/eac-oracle.nix { }).elysian-eac-oracle;
      elysian-libc-oracle = (pkgs.callPackage ./nix/packages/elysian-oracles/libc-oracle.nix { }).elysian-libc-oracle;
      elysian-nested-virt-oracle = (pkgs.callPackage ./nix/packages/elysian-oracles/nested-virt-oracle.nix { }).elysian-nested-virt-oracle;
      elysian-isolation-audit = (pkgs.callPackage ./nix/packages/elysian-oracles/isolation-audit.nix { }).elysian-isolation-audit;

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

      elysian-live-usb = nixpkgs.lib.nixosSystem {
        inherit system;
        modules = [
          ./nix/modules/live-usb.nix
          {
            nixpkgs.pkgs = pkgs;
            system.stateVersion = "25.11";
          }
        ];
      };

      mkApp = drv: {
        type = "app";
        program = pkgs.lib.getExe drv;
      };
    in
    {
      nixosModules = {
        live-usb = ./nix/modules/live-usb.nix;
        polkit = ./nix/modules/polkit.nix;
        sprout = ./nix/modules/sprout.nix;
        sshd = ./nix/modules/sshd.nix;
        workstation-cyrene = ./nix/profiles/workstations/cyrene/default.nix;
        workstation-thinkpad-p16-gen2 = ./nix/profiles/workstations/thinkpad-p16-gen2/default.nix;
        workstation-surface-arm64 = ./nix/profiles/workstations/surface-arm64/default.nix;
      };

      nixosConfigurations = {
        elysian-live-usb = elysian-live-usb;
      };

      packages.${system} = {
        default = elysian-realm;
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
      };

      devShells.${system}.default = pkgs.mkShell {
        packages = with pkgs; [
          cargo
          rustc
          rustfmt
          clippy
          python3
          qemu_kvm
          swtpm
          zfs
        ];
      };

      checks.${system} = {
        inherit elysian-realm live-usb-oracle zfs-provision;
        inherit elysian-hw-p16-gen2-oracle elysian-hw-surface-arm64-oracle;
        inherit elysian-cyrene-preflight;
      };

      lib = {
        mkCyreneSproutEval =
          {
            targetSystem ? system,
          }:
          import ./nix/tests/cyrene-sprout-eval.nix {
            inherit pkgs nixpkgs inputs;
            system = targetSystem;
          };
      };
    };
}
