//! Build script attaching `abi/libudev.ver` and `SONAME` to Linux `cdylib` builds.

use std::env;
use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap_or_default());
    let ver_script = manifest_dir.join("abi").join("libudev.ver");
    println!("cargo:rerun-if-changed={}", ver_script.display());

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os == "linux" {
        println!(
            "cargo:rustc-cdylib-link-arg=-Wl,--version-script={}",
            ver_script.display()
        );
        println!("cargo:rustc-cdylib-link-arg=-Wl,-soname,libudev.so.1");
    }
}
