// Modorid Android companion app (Google Sign-In OAuth 2.0, BLE rotating beacon, Wi-Fi Direct).
//
// Phase 3 build note:
// No Gradle wrapper is committed yet (host JDK is 26.0.1, which AGP 8.x does not target).
// Phase 3 verifies bytecode compilation, JVM tests, and Android DEX directly via:
//   - javac --release 17 -Xlint:all -Werror (pure core + Android wrappers against platforms/android-34/android.jar)
//   - build-tools/36.0.0/d8.bat --min-api 26
// `./gradlew test lint` will be activated once a Gradle wrapper with an AGP-compatible JDK (17 or 21)
// and user-provisioned google-services.json are available.
//
// Secret hygiene (CON-01 / CON-03):
// - google-services.json stays gitignored and user-provisioned (never committed).
// - com.google.gms.google-services is intentionally NOT applied unconditionally so builds do not
//   fail when google-services.json is absent.
// - Release signing credentials are supplied via CI/local environment secrets (never hardcoded).
//
// Dependency families declared for Gradle builds (unresolved locally until JDK 17/21 runs Gradle):
//   - com.android.application: 8.13.2
//   - androidx.credentials:credentials: 1.5.0
//   - androidx.credentials:credentials-play-services-auth: 1.5.0
//   - com.google.android.libraries.identity.googleid:googleid: 1.1.1
//   - androidx.biometric:biometric: 1.1.0 (Phase 4 API 26-27 fallback; API 28+ uses android.hardware.biometrics.BiometricPrompt + USE_BIOMETRIC)
//   - com.google.flatbuffers:flatbuffers-java: 25.2.10

plugins {
    id("com.android.application") version "8.13.2"
}

android {
    namespace = "dev.modorid.app"
    compileSdk = 34

    defaultConfig {
        applicationId = "dev.modorid.app"
        minSdk = 26
        targetSdk = 34
        versionCode = 1
        versionName = "0.3.0-dev"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    implementation("androidx.credentials:credentials:1.5.0")
    implementation("androidx.credentials:credentials-play-services-auth:1.5.0")
    implementation("com.google.android.libraries.identity.googleid:googleid:1.1.1")
    implementation("androidx.biometric:biometric:1.1.0")
    implementation("com.google.flatbuffers:flatbuffers-java:25.2.10")
}
