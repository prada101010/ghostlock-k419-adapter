plugins {
    id("com.android.application")
}

val repoRoot = rootProject.file("..")
val releaseKeystore = providers.environmentVariable("GHOSTLOCK_RELEASE_KEYSTORE").orNull
val releaseStorePassword = providers.environmentVariable("GHOSTLOCK_RELEASE_STORE_PASSWORD").orNull
val releaseKeyAlias = providers.environmentVariable("GHOSTLOCK_RELEASE_KEY_ALIAS").orNull
val releaseKeyPassword = providers.environmentVariable("GHOSTLOCK_RELEASE_KEY_PASSWORD").orNull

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
        versionCode = 6
        versionName = "3.0"
    }

    signingConfigs {
        create("staticRelease") {
            if (releaseKeystore == null || releaseStorePassword == null ||
                releaseKeyAlias == null || releaseKeyPassword == null) {
                throw GradleException("Static release signing secrets are required")
            }
            storeFile = file(releaseKeystore)
            storePassword = releaseStorePassword
            keyAlias = releaseKeyAlias
            keyPassword = releaseKeyPassword
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            signingConfig = signingConfigs.getByName("staticRelease")
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

}

configurations.configureEach {
    exclude(group = "org.jetbrains.kotlin", module = "kotlin-stdlib-jdk7")
    exclude(group = "org.jetbrains.kotlin", module = "kotlin-stdlib-jdk8")
}

tasks.register("stageGhostLock") {
    doLast {
        val source = repoRoot.resolve("ghostlock")
        check(source.isFile) { "GhostLock binary was not built: $source" }
        val assets = layout.projectDirectory.dir("src/main/assets").asFile
        assets.mkdirs()
        source.copyTo(File(assets, "ghostlock"), overwrite = true)
    }
}

tasks.named("preBuild") { dependsOn("stageGhostLock") }

dependencies {
    implementation("com.google.android.material:material:1.13.0")
    implementation("com.github.termux.termux-app:terminal-view:0.118.3")
    implementation("com.google.guava:listenablefuture:9999.0-empty-to-avoid-conflict-with-guava")
    implementation("dev.rikka.shizuku:api:13.1.5")
    implementation("dev.rikka.shizuku:provider:13.1.5")
}
