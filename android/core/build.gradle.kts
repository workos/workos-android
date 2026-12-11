import com.vanniktech.maven.publish.AndroidSingleVariantLibrary
import com.vanniktech.maven.publish.JavadocJar
import com.vanniktech.maven.publish.SourcesJar
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.tasks.KotlinCompile

// The core artifact, `com.workos:workos-android`, as an AAR.
//
// This module has no sources of its own. It compiles the sources of the
// repository root, which oagen generates. The root build compiles the same
// sources for the JVM and runs the tests. The AAR has a manifest with the
// minimum API level, so an app with a lower minimum fails at build time and
// not at run time.
plugins {
  id("com.android.library")
  id("org.jetbrains.kotlin.plugin.serialization")
  id("org.jetbrains.dokka")
  id("com.vanniktech.maven.publish")
}

android {
  namespace = "com.workos.android"
  compileSdk = 37

  defaultConfig {
    // The documented minimum; see README.md "Requirements".
    minSdk = 26
  }

  compileOptions {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
  }

  sourceSets["main"].kotlin.directories += "../../src/main/kotlin"
}

tasks.withType<KotlinCompile>().configureEach {
  compilerOptions {
    jvmTarget.set(JvmTarget.JVM_17)
    allWarningsAsErrors.set(true)

    // The module name of the root build: its group and its project name. The
    // compiler puts it in the name of each `internal` member and of the
    // `.kotlin_module` file. The default is `core_release`, a name that the
    // modules of other libraries also have.
    moduleName.set("com.workos:workos-android")
  }
}

dokka {
  // The name of the root build, so the javadoc jar has the same paths as the
  // API reference on GitHub Pages.
  moduleName.set("workos-android")
}

dependencies {
  // The list is in gradle/libs.versions.toml, with the reason for each
  // library. The root build tests against the same list.
  api(libs.bundles.core.api)
}

mavenPublishing {
  publishToMavenCentral(automaticRelease = true)
  signAllPublications()

  // Maven Central accepts a component only with a sources jar and a javadoc
  // jar. The javadoc jar is the Dokka HTML, as it was for the JAR.
  configure(
    AndroidSingleVariantLibrary(
      variant = "release",
      sourcesJar = SourcesJar.Sources(),
      javadocJar = JavadocJar.Dokka("dokkaGeneratePublicationHtml"),
    ),
  )

  coordinates("com.workos", "workos-android", version.toString())

  pom {
    name.set("WorkOS Android SDK")
    description.set(
      "The WorkOS Android (Kotlin) library provides convenient access to the WorkOS API " +
        "from applications written in Kotlin for Android.",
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
