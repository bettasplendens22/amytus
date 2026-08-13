pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

// NOTE: the rustls-platform-verifier AAR (embedded Maven repo inside the
// cargo crate) is no longer consumed — its single class is vendored with a
// patch under app/src/main/java/org/rustls/platformverifier (ADR D12).
dependencyResolutionManagement {
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "amytus"
include(":app")
