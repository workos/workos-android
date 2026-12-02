// The AuthKit module is an included build, not a subproject. The root stays a
// pure Kotlin JVM library that oagen generates into and builds without the
// Android SDK; this build adds the Android-only layer on top of it and
// publishes a separate AAR. Run it from the repository root with
// `./gradlew -p android <task>`.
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
}

rootProject.name = "workos-android-authkit"

// `com.workos:workos-android` resolves to the root project's sources, so the
// module always builds against the core in this checkout.
includeBuild("..") {
  dependencySubstitution {
    substitute(module("com.workos:workos-android")).using(project(":"))
  }
}
