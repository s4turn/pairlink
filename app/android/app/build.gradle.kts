import java.security.KeyStore
import java.security.MessageDigest
import java.security.cert.X509Certificate
import java.util.Properties
import javax.naming.ldap.LdapName

plugins {
    id("com.android.application")
    // The Flutter Gradle Plugin must be applied after the Android and Kotlin Gradle plugins.
    id("dev.flutter.flutter-gradle-plugin")
}

val signingPropertiesFile = providers.environmentVariable("PAIRLINK_ANDROID_KEY_PROPERTIES")
    .orNull?.let { file(it) } ?: rootProject.file("key.properties")
val releaseKeys = Properties().apply {
    if (signingPropertiesFile.isFile) signingPropertiesFile.inputStream().use { load(it) }
}
val releaseStore = releaseKeys.getProperty("storeFile")?.let {
    signingPropertiesFile.parentFile.resolve(it)
}
val checkReleaseSigner = tasks.register("checkPairlinkReleaseSigner") {
    doLast {
        val store = requireNotNull(releaseStore?.takeIf { it.isFile }) {
            "Configure the Pairlink release keystore in android/key.properties or PAIRLINK_ANDROID_KEY_PROPERTIES."
        }
        val password = requireNotNull(releaseKeys.getProperty("storePassword")).toCharArray()
        val keyStore = try { KeyStore.getInstance(store, password) } finally { password.fill('\u0000') }
        val alias = requireNotNull(releaseKeys.getProperty("keyAlias"))
        require(keyStore.isKeyEntry(alias)) { "Missing release signing key." }
        val certificate = keyStore.getCertificate(alias) as X509Certificate
        val debug = LdapName(certificate.subjectX500Principal.name).rdns.any {
            it.type.equals("CN", true) && it.value.toString().equals("Android Debug", true)
        }
        require(!debug) { "An Android debug certificate cannot sign a Pairlink release." }
        val expected = requireNotNull(releaseKeys.getProperty("certificateSha256")) {
            "Configure certificateSha256 for the expected release signer."
        }.replace(":", "").trim()
        val actual = MessageDigest.getInstance("SHA-256").digest(certificate.encoded)
            .joinToString("") { "%02x".format(it) }
        require(expected.matches(Regex("[0-9A-Fa-f]{64}")) && actual.equals(expected, true)) {
            "The signing certificate differs from the expected release fingerprint."
        }
    }
}
tasks.matching { it.name in setOf("validateSigningRelease", "packageRelease", "signReleaseBundle", "packageReleaseBundle") }
    .configureEach { dependsOn(checkReleaseSigner) }

// Flutter builds its engine for the requested targets. Keep transitive JNI
// libraries from advertising additional, unusable architectures in the APK.
val flutterAbis = mapOf("android-arm" to "armeabi-v7a", "android-arm64" to "arm64-v8a", "android-x64" to "x86_64")
val requestedAbis = providers.gradleProperty("target-platform").orNull
    ?.split(",")?.map { flutterAbis.getValue(it.trim()) }?.toSet() ?: flutterAbis.values.toSet()

android {
    namespace = "org.pairlink.pairlink"
    compileSdk = flutter.compileSdkVersion
    ndkVersion = flutter.ndkVersion
    packaging {
        jniLibs.excludes.addAll((flutterAbis.values.toSet() - requestedAbis).map { "**/$it/*.so" })
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    defaultConfig {
        // TODO: Specify your own unique Application ID (https://developer.android.com/studio/build/application-id.html).
        applicationId = "org.pairlink.pairlink"
        // You can update the following values to match your application needs.
        // For more information, see: https://flutter.dev/to/review-gradle-config.
        minSdk = maxOf(24, flutter.minSdkVersion)
        targetSdk = flutter.targetSdkVersion
        // Uses the version code from pubspec.yaml. When using split APKs, 1000 * ABI_VERSION
        // is added automatically by Flutter. (https://developer.android.com/studio/build/configure-apk-splits#configure-APK-versions)
        // You can force using the value of versionCode by specifying the `-P force-version-code-ignoring-abi=true`
        // flag during build.
        versionCode = flutter.versionCode
        versionName = flutter.versionName
    }

    signingConfigs {
        create("pairlinkRelease") {
            storeFile = releaseStore
            storePassword = releaseKeys.getProperty("storePassword")
            keyAlias = releaseKeys.getProperty("keyAlias")
            keyPassword = releaseKeys.getProperty("keyPassword")
        }
    }
    buildTypes {
        release {
            signingConfig = signingConfigs.getByName("pairlinkRelease")
        }
    }
}

kotlin {
    compilerOptions {
        jvmTarget = org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17
    }
}

flutter {
    source = "../.."
}
