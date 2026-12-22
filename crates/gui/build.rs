//! Build script: compiles the Slint UI markup into Rust and, for Windows
//! targets, embeds the application icon into the executable.

use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    // Build-time tooling: a panic here is a build failure, not a runtime path.
    slint_build::compile("ui/app.slint").expect("failed to compile ui/app.slint");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        embed_windows_icon();
    }
}

/// Compiles `assets/amytus.rc` — the icon Explorer shows for the executable —
/// with windres and links the result into the binary. Only GNU targets are
/// handled, which is how the Windows release is built (cross-compiled with
/// mingw-w64). A missing tool is a warning, not a build failure: the window
/// icon is set separately in the UI markup and does not depend on this.
fn embed_windows_icon() {
    println!("cargo:rerun-if-changed=assets/amytus.rc");
    println!("cargo:rerun-if-changed=assets/amytus.ico");
    println!("cargo:rerun-if-env-changed=WINDRES");

    if env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("gnu") {
        println!(
            "cargo:warning=executable icon not embedded: only GNU Windows targets are handled"
        );
        return;
    }
    let windres = env::var("WINDRES").unwrap_or_else(|_| {
        if cfg!(windows) {
            "windres".to_owned()
        } else {
            let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
            format!("{arch}-w64-mingw32-windres")
        }
    });
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("cargo sets OUT_DIR"));
    let object = out_dir.join("amytus-icon.o");

    // Run inside `assets/` so the .rc file finds the icon next to it.
    let status = Command::new(&windres)
        .current_dir("assets")
        .args(["--input", "amytus.rc", "--output-format=coff", "--output"])
        .arg(&object)
        .status();
    match status {
        Ok(status) if status.success() => {
            println!("cargo:rustc-link-arg-bins={}", object.display());
        }
        Ok(status) => {
            println!("cargo:warning=executable icon not embedded: {windres} exited with {status}");
        }
        Err(e) => {
            println!("cargo:warning=executable icon not embedded: cannot run {windres}: {e}");
        }
    }
}
