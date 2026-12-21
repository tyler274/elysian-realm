# Filesystem layout for the installed encrypted dual-NVMe `rpool` mirror VM target.
{ ... }:
{
  fileSystems."/" = {
    device = "rpool/nixos/root";
    fsType = "zfs";
    neededForBoot = true;
  };
  fileSystems."/nix" = {
    device = "rpool/nixos/nix";
    fsType = "zfs";
    neededForBoot = true;
  };
  fileSystems."/var" = {
    device = "rpool/nixos/var";
    fsType = "zfs";
    neededForBoot = true;
  };
  fileSystems."/home" = {
    device = "rpool/nixos/home";
    fsType = "zfs";
  };
  fileSystems."/boot" = {
    device = "/dev/disk/by-label/ELYSIAN_ESP";
    fsType = "vfat";
    options = [
      "fmask=0077"
      "dmask=0077"
    ];
  };
}
