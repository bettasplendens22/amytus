plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "org.amytus.app"
    compileSdk = 35

    defaultConfig {
        // Provisional applicationId until a domain is owned (README note).
        applicationId = "org.amytus.app"
        minSdk = 28
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0"
        ndk {
            abiFilters += listOf("arm64-v8a")
        }
    }

    // Release signing: populated only when the keystore arrives
    // via env (CI secrets or a local shell). assembleRelease fails without
    // it — a debug-keystore "release" must never exist.
    signingConfigs {
        create("release") {
            val keystorePath = System.getenv("AM_ANDROID_KEYSTORE_FILE")
            if (keystorePath != null) {
                storeFile = file(keystorePath)
                storePassword = System.getenv("AM_ANDROID_KEYSTORE_PASSWORD")
                keyAlias = System.getenv("AM_ANDROID_KEY_ALIAS")
                keyPassword = System.getenv("AM_ANDROID_KEY_PASSWORD")
            }
        }
    }
    buildTypes {
        release {
            // No minification: the JNI-only classes (org.rustls.*, UniFFI
            // bindings) must survive untouched, and APK size is not a goal.
            isMinifyEnabled = false
            signingConfig = signingConfigs.getByName("release")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
    buildFeatures {
        compose = true
    }
}

dependencies {
    implementation(platform("androidx.compose:compose-bom:2024.06.00"))
    implementation("androidx.activity:activity-compose:1.9.0")
    implementation("androidx.compose.material3:material3")
    // Icon set of the same Compose family (already pulled in by material3).
    implementation("androidx.compose.material:material-icons-core")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.8.2")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.8.1")
    // UniFFI-generated bindings load the Rust library through JNA.
    implementation("net.java.dev.jna:jna:5.14.0@aar")
    // NOTE: the Java side of rustls-platform-verifier is VENDORED (patched)
    // at src/main/java/org/rustls/platformverifier — see ADR D12. Restore
    // the rustls:rustls-platform-verifier AAR here once upstream fixes
    // https://github.com/rustls/rustls-platform-verifier/issues/221.
}
