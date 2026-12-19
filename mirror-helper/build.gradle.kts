// Modorid privileged capture & input injection helper (Shizuku UserService / ADB app_process).
//
// Phase 1 build note:
// No Gradle wrapper is committed yet (host JDK is 26.0.1, which AGP 8.x does not target).
// Phase 1 verifies bytecode compilation and DEX directly via:
//   - javac --release 17 (against platforms/android-34/android.jar for Android classes)
//   - build-tools/36.0.0/d8.bat
// `./gradlew test lint` will be activated once a Gradle wrapper with an AGP-compatible
// JDK (17 or 21) is provisioned in Phase 4.
//
// Dependency versions verified against Google Maven / Maven Central on 2026-12-19:
//   - com.android.library: 8.13.2
//   - com.google.flatbuffers:flatbuffers-java: 25.2.10 (latest published; local CLI flatc is 25.12.19)
//   - dev.rikka.shizuku:api: 13.1.5
//   - dev.rikka.shizuku:provider: 13.1.5

plugins {
    id("com.android.library") version "8.13.2"
}

val flatBuffersOutDir = layout.buildDirectory.dir("generated/flatbuffers/java")
val protocolSpecDir = layout.projectDirectory.dir("../protocol-spec")
val flatBuffersSchemas = files(
    protocolSpecDir.file("video.fbs"),
    protocolSpecDir.file("input.fbs"),
    protocolSpecDir.file("control.fbs"),
)

val generateFlatBuffers = tasks.register<Exec>("generateFlatBuffers") {
    group = "code generation"
    description = "Generates Java FlatBuffers sources from ../protocol-spec/{video,input,control}.fbs."
    inputs.files(flatBuffersSchemas)
    outputs.dir(flatBuffersOutDir)

    val flatcExecutable = providers.gradleProperty("flatcPath").orElse("flatc")
    doFirst {
        flatBuffersOutDir.get().asFile.mkdirs()
    }
    commandLine(
        flatcExecutable.get(),
        "--java",
        "-o",
        flatBuffersOutDir.get().asFile.absolutePath,
        protocolSpecDir.file("video.fbs").asFile.absolutePath,
        protocolSpecDir.file("input.fbs").asFile.absolutePath,
        protocolSpecDir.file("control.fbs").asFile.absolutePath,
    )
}

android {
    namespace = "dev.modorid.helper"
    compileSdk = 34

    defaultConfig {
        minSdk = 26
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    sourceSets {
        getByName("main") {
            java.srcDir(flatBuffersOutDir)
        }
    }
}

tasks.matching { it.name == "preBuild" }.configureEach {
    dependsOn(generateFlatBuffers)
}

dependencies {
    implementation("com.google.flatbuffers:flatbuffers-java:25.2.10")
    implementation("dev.rikka.shizuku:api:13.1.5")
    implementation("dev.rikka.shizuku:provider:13.1.5")
}
