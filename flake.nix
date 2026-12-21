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
      live-usb-oracle = pkgs.callPackage ./nix/packages/live-usb-oracle {
        cyreneZfsProvision = zfs-provision;
      };
      cyrene-hw-oracle = pkgs.callPackage ./nix/packages/sandbox/cyrene-hw-oracle.nix { };
      zts-runner = pkgs.callPackage ./nix/packages/sandbox/zts-runner.nix { };
      assurance-gate = pkgs.callPackage ./nix/packages/sandbox/assurance-gate.nix {
        oracles = {
          curie-live-usb-oracle = live-usb-oracle;
          curie-cyrene-hw-oracle = cyrene-hw-oracle.curie-cyrene-hw-oracle;
          curie-zts-runner = zts-runner.curie-zts-runner;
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
        elysian-live-usb-zfs-harness = live-usb-zfs-harness;
        inherit
          elysian-eac-oracle
          elysian-libc-oracle
          elysian-nested-virt-oracle
          elysian-isolation-audit
          ;
        elysian-live-iso = elysian-live-usb.config.system.build.isoImage;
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
        curie-live-usb-oracle = mkApp live-usb-oracle;
        curie-cyrene-hw-oracle = mkApp cyrene-hw-oracle.curie-cyrene-hw-oracle;
        curie-zts-runner = mkApp zts-runner.curie-zts-runner;
        curie-assurance-gate = mkApp assurance-gate.curie-assurance-gate;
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
