//! Minimal runnable example using `elynix-rs-dsl`.

use elynix_drv::to_aterm;
use elynix_rs_dsl::{Drv, Elysia, MitOrApache2, X86_64};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let drv = Drv::<X86_64, Elysia, MitOrApache2>::new(
        "/nix/store/aaaa-hello-elysia.drv",
        "/nix/store/0000-sh",
    )
    .arg("-e")
    .env("HELLO", "elysia")
    .output("out", "/nix/store/1111-hello-elysia")
    .pci_device::<0x1002, 0x13c0>()
    .lower_zero_ifd()?;

    println!("{}", to_aterm(&drv));
    Ok(())
}
