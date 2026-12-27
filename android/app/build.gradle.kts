plugins {
    id("com.android.application")
}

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
        versionCode = 5
        versionName = "2.0"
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
            isMinifyEnabled = false
            signingConfig = signingConfigs.getByName("staticRelease")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

}

dependencies {
    implementation("androidx.appcompat:appcompat:1.7.1")
}
