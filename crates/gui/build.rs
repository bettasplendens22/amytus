//! Build script: compiles the Slint UI markup into Rust.

fn main() {
    // Build-time tooling: a panic here is a build failure, not a runtime path.
    slint_build::compile("ui/app.slint").expect("failed to compile ui/app.slint");
}
