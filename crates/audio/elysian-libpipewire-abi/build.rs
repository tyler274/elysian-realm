//! Links `libpipewire-0.3.map` GNU symbol-version script on Linux ELF `cdylib` builds.

fn main() {
    println!("cargo:rerun-if-changed=libpipewire-0.3.map");
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os == "linux" {
        let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default();
        let script = format!("{manifest_dir}/libpipewire-0.3.map");
        println!("cargo:rustc-cdylib-link-arg=-Wl,--version-script={script}");
        println!("cargo:rustc-cdylib-link-arg=-Wl,-soname,libpipewire-0.3.so.0");
    }
}
