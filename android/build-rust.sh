#!/usr/bin/env bash
# Builds the Rust core for Android (arm64) and regenerates the Kotlin
# bindings. Prerequisites (one-time):
#   rustup target add aarch64-linux-android
#   cargo install cargo-ndk --locked
#   Android NDK installed, ANDROID_NDK_HOME set or auto-detected.
set -euo pipefail
cd "$(dirname "$0")/.."

command -v cargo-ndk >/dev/null || {
    echo "cargo-ndk not found. Install it once with: cargo install cargo-ndk --locked"
    exit 1
}
rustup target add aarch64-linux-android

cargo ndk -t arm64-v8a -o android/app/src/main/jniLibs build -p am-mobile --release
cargo run -p uniffi-bindgen -- generate \
    --library target/aarch64-linux-android/release/libam_mobile.so \
    --language kotlin --no-format \
    --out-dir android/app/src/main/java

echo "OK: jniLibs + Kotlin bindings regenerated. Now build the APK:"
echo "  open android/ in Android Studio, or: cd android && ./gradlew assembleDebug"
