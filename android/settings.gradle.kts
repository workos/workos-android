// This build makes the two published artifacts. Run it from the repository
// root with `./gradlew -p android <task>`.
//
//   `:core`       com.workos:workos-android          the SDK, from ../src
//   root project  com.workos:workos-android-authkit  the sign-in layer, from src
//
// It is not a part of the root build. The Android Gradle plugin needs the
// Android SDK for each Gradle call. The root build is a Kotlin JVM build, so
// oagen can generate into it and format the output with no Android SDK. The
// root build compiles and tests the same sources as `:core`.
pluginManagement {
  repositories {
    google()
    mavenCentral()
    gradlePluginPortal()
  }
}

plugins {
  id("org.gradle.toolchains.foojay-resolver-convention") version "0.10.0"
}

dependencyResolutionManagement {
  repositories {
    google()
    mavenCentral()
  }

  // The dependency list of the core. The root build reads the same file.
  versionCatalogs {
    create("libs") {
      from(files("../gradle/libs.versions.toml"))
    }
  }
}

rootProject.name = "workos-android-authkit"

include(":core")
