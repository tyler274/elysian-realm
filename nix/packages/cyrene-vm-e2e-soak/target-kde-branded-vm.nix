# Branded interactive Elysian Realm KDE Plasma 6 Wayland target profile for
# end-to-end KVM verification (`DAB-699` / `33F-elysia-branding-e2e`).
#
# Stacks cleanly on `target-kde-vm.nix` with:
#   - `elysian.kdeBranding.enable = true` (self-contained SDDM theme, canon
#     desktop/lockscreen wallpapers, avatar, rose-pink Plasma accent).
#   - `services.displayManager.autoLogin.enable = false` (real interactive
#     SDDM Wayland login driven via QMP `send-key` in `live_bringup.py`).
#   - Zero secrets or hardcoded passwords anywhere in git or ESP.
{
  lib,
  pkgs,
  ...
}:
{
  imports = [
    ./target-kde-vm.nix
    ../../modules/kde-branding.nix
  ];

  # Real interactive SDDM greeter login (no autologin).
  services.displayManager.autoLogin.enable = lib.mkForce false;

  elysian.kdeBranding = {
    enable = true;
    user = "elysian";
  };

  # Ensure `kscreen-doctor` is available for multi-display mode/hotplug checks.
  environment.systemPackages = [ pkgs.kdePackages.libkscreen ];
}
