use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=icon.rc");
    println!("cargo:rerun-if-changed=icon.ico");
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap();

    // SDL requires the game to run on the main thread on macOS.
    // Recompiled guest calls require a large host stack.
    if target_os == "macos" {
        println!("cargo:rustc-link-arg=-Wl,-stack_size,0x20000000");
        return;
    }

    if target_os != "windows" {
        return;
    }
    let object = format!("{}/icon.o", std::env::var("OUT_DIR").unwrap());
    let status = Command::new("x86_64-w64-mingw32-windres")
        .args(["icon.rc", "-O", "coff", "-o", &object])
        .status()
        .expect("windres isn't available");
    assert!(status.success(), "windres failed");
    println!("cargo:rustc-link-arg={object}");
}
