# amytus for Android

Android client over the same `am-core` that powers the desktop app,
bridged through UniFFI. A foreground service keeps the mixnet connection
open while the app is in the background (see the notes below and
[`THREAT_MODEL.md`](../THREAT_MODEL.md) §6).

## Build

One-time setup:

1. Android Studio with the **NDK** installed (SDK Manager → SDK Tools →
   NDK side by side).
2. Rust Android target and cargo-ndk:

```bash
rustup target add aarch64-linux-android
cargo install cargo-ndk --locked
```

Then, from this directory:

1. Build the Rust core + bindings: `./build-rust.sh` (or
   `.\build-rust.ps1` on Windows).
2. Open `android/` in Android Studio (it generates the Gradle wrapper on
   first sync) and Run, or `./gradlew assembleDebug` and install
   `app/build/outputs/apk/debug/app-debug.apk` via `adb install`.

## Notes

- `applicationId` is provisionally `org.amytus.app` (no domain owned yet);
  it must be final before any store publication.
- arm64 only (`arm64-v8a`), which covers current phones; add targets
  in `build-rust` + `abiFilters` if an emulator image needs x86_64.
- No camera or microphone access: contact cards are copied and pasted as
  text.
- Permissions: `INTERNET`, plus what background delivery needs —
  `FOREGROUND_SERVICE` (+ `_SPECIAL_USE`), `WAKE_LOCK` and
  `POST_NOTIFICATIONS`. A foreground service keeps the mixnet connection
  open while the app is in the background and posts a generic local
  notification on new messages; no push service is involved. Cost: battery
  (the wake lock keeps the CPU awake). In deep Doze, delivery waits for
  the OS maintenance windows unless the app is exempted from battery
  optimization. Swiping the app away closes the session.
