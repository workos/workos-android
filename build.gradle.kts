import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.plugin.getKotlinPluginVersion

group = "com.workos"

// release-please writes this line. The android/ build reads it for the version
// of the two published artifacts.
version = "0.5.0" // x-release-please-version

if (!project.hasProperty("release")) {
  version = "$version-SNAPSHOT"
}

plugins {
  // The JVM plugin, not `com.android.library`. This build compiles the SDK for
  // the JVM, runs the tests, and makes the API reference. It needs no Android
  // SDK, so `oagen generate` can format its output on a machine that has none.
  // This build publishes nothing. The android/ build compiles the same sources
  // and publishes them as an AAR; see android/core/build.gradle.kts.
  id("org.jetbrains.kotlin.jvm") version "2.4.0"

  id("org.jetbrains.kotlin.plugin.serialization") version "2.4.0"

  id("org.jlleitschuh.gradle.ktlint") version "14.2.0"

  // Dokka generates the HTML API reference published to GitHub Pages by
  // .github/workflows/docs.yml via ./script/docs. Only the `html` publication
  // is used; it runs solely through script/docs, never on the CI build path.
  id("org.jetbrains.dokka") version "2.2.0"

  `java-library`
}

repositories {
  mavenCentral()
  mavenLocal()
}

val kotlinVersion = getKotlinPluginVersion()

dependencies {
  implementation(platform("org.jetbrains.kotlin:kotlin-bom:$kotlinVersion"))

  implementation("org.jetbrains.kotlin:kotlin-stdlib:$kotlinVersion")

  // The dependencies of the published artifact. The list is in
  // gradle/libs.versions.toml, with the reason for each library. The android/
  // build publishes the same list, so change it there and not here.
  api(libs.bundles.core.api)

  testImplementation(kotlin("test"))

  testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.9.0")

  // The legacy MockWebServer artifact (package okhttp3.mockwebserver), which
  // OkHttp 5 still publishes next to mockwebserver3. Kept on the same version
  // as okhttp so the tests run against the OkHttp build that ships.
  testImplementation("com.squareup.okhttp3:mockwebserver:5.5.1")

  testImplementation(platform("org.junit:junit-bom:5.10.2"))

  testImplementation("org.junit.jupiter:junit-jupiter")

  testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

kotlin {
  compilerOptions {
    // The documented minimum is API 26 (see README.md "Requirements"). AGP
    // desugars JVM 17 bytecode for API 26 consumers, so JVM 17 is the target.
    jvmTarget.set(JvmTarget.JVM_17)

    // Fail the build on any compiler warning. The redundant-.toString()
    // warnings that Kotlin 2.4.0 introduced in generated query-param code
    // were fixed at the emitter (workos/oagen-emitters#206) and the SDK
    // regenerated, so this passes cleanly today; it stays in to prevent
    // future regressions.
    allWarningsAsErrors.set(true)
  }
  jvmToolchain(17)
}

tasks.test {
  useJUnitPlatform()
  testLogging { events("failed") }
}
