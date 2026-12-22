# Pure-stdlib USB HID desktop-app E2E suite & differential regression comparator (`DAB-731`).
{
  pkgs,
  ...
}:
pkgs.stdenvNoCC.mkDerivation {
  pname = "elysian-e2e-hid-suite";
  version = "0.1.0";
  src = ./.;

  nativeBuildInputs = [ pkgs.makeWrapper ];
  buildInputs = [ pkgs.python3 ];

  installPhase = ''
    mkdir -p "$out/bin" "$out/lib/elysian-e2e-hid-suite"
    cp -a hid_app_e2e.py hid_regression_compare.py "$out/lib/elysian-e2e-hid-suite/"
    chmod 0755 "$out/lib/elysian-e2e-hid-suite/"*.py
    makeWrapper "${pkgs.python3}/bin/python3" "$out/bin/elysian-e2e-hid-suite" \
      --add-flags "-B $out/lib/elysian-e2e-hid-suite/hid_app_e2e.py"
    makeWrapper "${pkgs.python3}/bin/python3" "$out/bin/elysian-hid-regression-compare" \
      --add-flags "-B $out/lib/elysian-e2e-hid-suite/hid_regression_compare.py"
  '';

  meta = {
    description = "Headless/interactive USB HID QMP desktop-app E2E suite and differential comparator for Elysian Realm";
  };
}
