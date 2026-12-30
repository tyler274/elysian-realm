//! Links `nss_pam.map` symbol-version script on Linux ELF `cdylib` builds.

fn main() {
    println!("cargo:rerun-if-changed=nss_pam.map");
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os == "linux" {
        let manifest_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default();
        let script = format!("{manifest_dir}/nss_pam.map");
        println!("cargo:rustc-cdylib-link-arg=-Wl,--version-script={script}");
    }
}
