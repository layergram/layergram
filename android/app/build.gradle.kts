import java.util.Properties

val keystorePropertiesFile = rootProject.file("key.properties")
val keystoreProperties = Properties().apply {
    if (keystorePropertiesFile.exists()) {
        load(keystorePropertiesFile.inputStream())
    }
}

val releaseStoreFile = keystoreProperties.getProperty("storeFile")
val releaseStorePassword = keystoreProperties.getProperty("storePassword")
val releaseKeyAlias = keystoreProperties.getProperty("keyAlias")
val releaseKeyPassword = keystoreProperties.getProperty("keyPassword")
val hasReleaseKeystore = keystorePropertiesFile.exists()
val isLayergramSckaPhysicalSmoke =
    providers.gradleProperty("layergramSckaPhysicalSmoke").orNull == "true"
val isLayergramKeyboardValidation =
    providers.gradleProperty("layergramKeyboardValidation").orNull == "true"

fun resolveKeystoreFile(path: String): File {
    val normalizedPath = if (path.startsWith("~/")) {
        System.getProperty("user.home") + path.removePrefix("~")
    } else {
        path
    }
    return File(normalizedPath).let { candidate ->
        if (candidate.isAbsolute) {
            candidate
        } else {
            rootProject.file(normalizedPath)
        }
    }
}

plugins {
    id("com.android.application")
    id("kotlin-android")
    // The Flutter Gradle Plugin must be applied after the Android and Kotlin Gradle plugins.
    id("dev.flutter.flutter-gradle-plugin")
}

dependencies {
    // Flutter tooling already supplies Guava at runtime in these variants.
    // CameraX exposes ListenableFuture, whose standalone jar is empty there.
    for (variant in listOf("debug", "profile", "testDebug", "testProfile")) {
        add("${variant}CompileOnly", "com.google.guava:guava:28.1-android") {
            isTransitive = false
        }
    }
    implementation("androidx.camera:camera-camera2:1.5.3")
    implementation("androidx.camera:camera-lifecycle:1.5.3")
    implementation("com.google.android.play:feature-delivery:2.1.0")
    implementation("com.google.android.play:core-common:2.0.3")
    testImplementation("junit:junit:4.12")
    androidTestImplementation("androidx.test:rules:1.7.0")
    androidTestImplementation("androidx.test:runner:1.7.0")
    androidTestImplementation("junit:junit:4.12")
}

android {
    namespace = "app.layergram"
    compileSdk = flutter.compileSdkVersion
    ndkVersion = flutter.ndkVersion

    signingConfigs {
        create("release") {
            if (hasReleaseKeystore) {
                require(!releaseStoreFile.isNullOrBlank()) {
                    "Missing 'storeFile' in ${keystorePropertiesFile.path}"
                }
                require(!releaseStorePassword.isNullOrBlank()) {
                    "Missing 'storePassword' in ${keystorePropertiesFile.path}"
                }
                require(!releaseKeyAlias.isNullOrBlank()) {
                    "Missing 'keyAlias' in ${keystorePropertiesFile.path}"
                }
                require(!releaseKeyPassword.isNullOrBlank()) {
                    "Missing 'keyPassword' in ${keystorePropertiesFile.path}"
                }

                val resolvedStoreFile = resolveKeystoreFile(releaseStoreFile)
                require(resolvedStoreFile.exists()) {
                    "Keystore file not found: ${resolvedStoreFile.path}"
                }

                storeFile = resolvedStoreFile
                storePassword = releaseStorePassword
                keyAlias = releaseKeyAlias
                keyPassword = releaseKeyPassword
            }
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = JavaVersion.VERSION_17.toString()
    }

    defaultConfig {
        applicationId = if (isLayergramKeyboardValidation) {
            "app.layergram.keyboardvalidation"
        } else if (isLayergramSckaPhysicalSmoke) {
            "app.layergram.sckasmoke"
        } else {
            "app.layergram"
        }
        // You can update the following values to match your application needs.
        // For more information, see: https://flutter.dev/to/review-gradle-config.
        minSdk = flutter.minSdkVersion
        targetSdk = flutter.targetSdkVersion
        versionCode = flutter.versionCode
        versionName = flutter.versionName
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"

        externalNativeBuild {
            cmake {
                arguments += listOf("-DANDROID_STL=none")
            }
        }
    }

    // Generated only by the explicit protocol-v3 packaging tool. Requiring a
    // Gradle property prevents a later ordinary build from inheriting stale
    // candidate artifacts left in the ignored directory.
    if (providers.gradleProperty("layergramSckaCandidatePackage").orNull == "true") {
        sourceSets.getByName("main").jniLibs.srcDir(
            rootProject.file("../.dart_tool/layergram_pq/scka-package/android/jniLibs")
        )
    }

    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = "3.22.1"
        }
    }

    buildTypes {
        release {
            signingConfig = if (hasReleaseKeystore) {
                signingConfigs.getByName("release")
            } else {
                signingConfigs.getByName("debug")
            }
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }
}

flutter {
    source = "../.."
}
