import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

val repoRoot = rootProject.file("..")

android {
    namespace = "com.ghostlock.k419"
    compileSdk {
        version = release(37) {
            minorApiLevel = 2
        }
    }
    buildToolsVersion = "37.0.0"

    defaultConfig {
        applicationId = "com.ghostlock.k419"
        minSdk = 30
        targetSdk = 35
        versionCode = 2
        versionName = "1.1"
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            // Debug-signed so the APK can be installed directly from CI.
            signingConfig = signingConfigs.getByName("debug")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    // Payloads are read from assets and written out; keep them stored.
    androidResources {
        noCompress += listOf("", "ko")
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
    }
}

tasks.register("stagePayloads") {
    doLast {
        val dir = layout.projectDirectory.dir("src/main/assets").asFile
        dir.mkdirs()
        mapOf(
            "ghostlock" to repoRoot.resolve("ghostlock"),
            "kernelsu-k419.ko" to repoRoot.resolve("lkm/sukisu/kernelsu-k419.ko"),
            "ksu-setup.sh" to repoRoot.resolve("tools/ksu-setup.sh"),
        ).forEach { (name, src) ->
            if (src.exists()) {
                src.copyTo(File(dir, name), overwrite = true)
                logger.lifecycle("ghostlock: staged $name (${src.length()} bytes)")
            } else {
                logger.warn("ghostlock: payload not found: $src")
            }
        }
    }
}

tasks.named("preBuild") {
    dependsOn("stagePayloads")
}

dependencies {
    implementation("androidx.activity:activity-compose:1.13.1")
    implementation("top.yukonga.miuix.kmp:miuix-ui-android:0.9.5-rc06")
    implementation("dev.rikka.shizuku:api:13.1.5")
    implementation("dev.rikka.shizuku:provider:13.1.5")
}
