plugins {
    id("com.android.application")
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
        versionCode = 3
        versionName = "1.2"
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
    implementation("com.google.android.material:material:1.13.0")
    implementation("androidx.appcompat:appcompat:1.7.1")
    implementation("dev.rikka.shizuku:api:13.1.5")
    implementation("dev.rikka.shizuku:provider:13.1.5")
}
