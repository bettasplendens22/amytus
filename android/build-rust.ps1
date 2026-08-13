# Builds the Rust core for Android (arm64) and regenerates the Kotlin
# bindings. One-time prerequisite (not auto-installed):
#   cargo install cargo-ndk --locked
# Plus the Android NDK (Android Studio > SDK Manager > SDK Tools > NDK).
$ErrorActionPreference = 'Stop'
Set-Location "$PSScriptRoot\.."

if (-not (Get-Command cargo-ndk -ErrorAction SilentlyContinue)) {
    Write-Error "cargo-ndk not found. Install it once with: cargo install cargo-ndk --locked"
}

# Idempotent and fast if already installed.
rustup target add aarch64-linux-android
if ($LASTEXITCODE -ne 0) { Write-Error "rustup target add failed" }

cargo ndk -t arm64-v8a -o android/app/src/main/jniLibs build -p am-mobile --release
if ($LASTEXITCODE -ne 0) { Write-Error "cargo ndk build failed (is the Android NDK installed?)" }

cargo run -p uniffi-bindgen -- generate `
    --library target/aarch64-linux-android/release/libam_mobile.so `
    --language kotlin --no-format `
    --out-dir android/app/src/main/java
if ($LASTEXITCODE -ne 0) { Write-Error "bindings generation failed" }

Write-Host "OK: jniLibs + Kotlin bindings regenerated. Now build the APK:"
Write-Host "  open android/ in Android Studio, or: cd android; ./gradlew assembleDebug"
