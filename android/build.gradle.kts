import com.vanniktech.maven.publish.AndroidSingleVariantLibrary
import com.vanniktech.maven.publish.JavadocJar
import com.vanniktech.maven.publish.SourcesJar
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.tasks.KotlinCompile

plugins {
  // AGP 9 and compileSdk 37: the current AndroidX releases and OkHttp 5's
  // Android artifact require both. AGP 9 compiles Kotlin itself with the
  // Kotlin Gradle plugin on the classpath, so the Kotlin plugin is declared
  // but not applied. Its version must match the root, as the root's class
  // metadata is read by this compiler.
  id("com.android.library") version "9.5.3"
  id("org.jetbrains.kotlin.android") version "2.4.0" apply false
  id("org.jlleitschuh.gradle.ktlint") version "14.2.0"
  id("com.vanniktech.maven.publish") version "0.36.0"
}

// One version stream for both artifacts: release-please stamps the root build
// file, and this module reads that line, so the AAR never drifts from the core
// it was built against and release-please needs no second package.
val rootVersion: String =
  file("../build.gradle.kts")
    .readLines()
    .first { it.contains("x-release-please-version") }
    .substringAfter('"')
    .substringBefore('"')

group = "com.workos"
version = if (project.hasProperty("release")) rootVersion else "$rootVersion-SNAPSHOT"

android {
  namespace = "com.workos.android.authkit"
  compileSdk = 37

  defaultConfig {
    // The documented minimum of the core; see README.md "Requirements".
    minSdk = 26

    // The redirect Activity's intent-filter. An app sets both in its own
    // `manifestPlaceholders` to the scheme and host of its redirect URI. These
    // defaults only let this module build and test on its own.
    manifestPlaceholders["workosAuthKitScheme"] = "workos-authkit"
    manifestPlaceholders["workosAuthKitHost"] = "callback"
  }

  compileOptions {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
  }

  testOptions {
    // Robolectric reads the merged manifest and resources.
    unitTests.isIncludeAndroidResources = true
  }
}

tasks.withType<KotlinCompile>().configureEach {
  compilerOptions {
    jvmTarget.set(JvmTarget.JVM_17)
    allWarningsAsErrors.set(true)
  }
}

dependencies {
  // `api`: the module's public types take and return core types (PublicClient,
  // SessionManager, AuthenticateResponse). The version is explicit so that
  // the published POM carries it; in this build the included root project
  // substitutes the module whatever the version says.
  api("com.workos:workos-android:$rootVersion")

  implementation("androidx.browser:browser:1.10.0")
  implementation("androidx.core:core-ktx:1.19.1")
  implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")

  testImplementation("org.jetbrains.kotlin:kotlin-test-junit:2.4.0")
  testImplementation("junit:junit:4.13.2")
  testImplementation("org.robolectric:robolectric:4.15.1")
  testImplementation("androidx.test:core:1.7.0")
  testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.9.0")
  testImplementation("com.squareup.okhttp3:mockwebserver:5.5.1")
}

mavenPublishing {
  publishToMavenCentral(automaticRelease = true)
  signAllPublications()

  // Maven Central accepts a component only with a sources jar and a javadoc
  // jar, for each packaging except `pom`. It permits a placeholder jar when
  // there is no documentation. The javadoc jar is that placeholder: the
  // sources jar carries the KDoc, and the API reference is on GitHub Pages.
  configure(AndroidSingleVariantLibrary(variant = "release", sourcesJar = SourcesJar.Sources(), javadocJar = JavadocJar.Empty()))

  coordinates("com.workos", "workos-android-authkit", version.toString())

  pom {
    name.set("WorkOS Android AuthKit")
    description.set(
      "The Android layer of the WorkOS Android SDK: a Custom Tab sign-in flow, " +
        "redirect handling, and encrypted session storage for AuthKit.",
    )
    url.set("https://github.com/workos/workos-android")
    licenses {
      license {
        name.set("MIT License")
        url.set("https://github.com/workos/workos-android/blob/main/LICENSE")
      }
    }
    developers {
      developer {
        id.set("workos")
        name.set("WorkOS")
        email.set("sdk@workos.com")
        organization.set("WorkOS")
        organizationUrl.set("https://workos.com")
      }
    }
    scm {
      connection.set("scm:git:git://github.com/workos/workos-android.git")
      developerConnection.set("scm:git:git@github.com:workos/workos-android.git")
      url.set("https://github.com/workos/workos-android")
    }
  }
}
