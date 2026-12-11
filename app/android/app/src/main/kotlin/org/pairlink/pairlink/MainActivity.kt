package org.pairlink.pairlink

import android.os.Bundle
import android.os.Build
import android.view.WindowManager
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel
import java.security.KeyStore
import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class MainActivity : FlutterActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        super.onCreate(savedInstanceState)
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "org.pairlink/distribution")
            .setMethodCallHandler { call, result ->
                if (call.method == "acceptsPilotApk") {
                    result.success(runCatching { acceptsPilotApk() }.getOrDefault(false))
                } else {
                    result.notImplemented()
                }
            }
        val storage = AndroidVaultStorage(this)
        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "org.pairlink/vault")
            .setMethodCallHandler { call, result ->
                try {
                    when (call.method) {
                        "read" -> result.success(storage.read(requireNotNull(call.argument<String>("key"))))
                        "write" -> {
                            storage.write(
                                requireNotNull(call.argument<String>("key")),
                                requireNotNull(call.argument<String>("value")),
                            )
                            result.success(null)
                        }
                        else -> result.notImplemented()
                    }
                } catch (_: Exception) {
                    result.error("storage", "Could not access Pairlink’s Android vault settings.", null)
                }
            }
    }

    @Suppress("DEPRECATION")
    private fun acceptsPilotApk(): Boolean {
        if (packageName != "org.pairlink.pairlink" ||
            applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE == 0 ||
            "arm64-v8a" !in Build.SUPPORTED_ABIS) return false

        val signatures = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            packageManager.getPackageInfo(packageName, PackageManager.GET_SIGNING_CERTIFICATES)
                .signingInfo?.apkContentsSigners
        } else {
            packageManager.getPackageInfo(packageName, PackageManager.GET_SIGNATURES).signatures
        }
        val signer = signatures?.singleOrNull() ?: return false
        val fingerprint = MessageDigest.getInstance("SHA-256").digest(signer.toByteArray())
            .joinToString("") { "%02x".format(it) }
        return fingerprint == "8510234566b5efc40384668dffa6c5ab31049d9977890046709e1d9da2cc43bd"
    }
}

private class AndroidVaultStorage(context: Context) {
    private val prefs = context.getSharedPreferences("pairlink.vault-settings.v1", Context.MODE_PRIVATE)
    private val alias = "org.pairlink.vault-settings.aes.v1"
    private val nonceSize = 12

    private fun keyStore(): KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    fun read(name: String): String? {
        val encoded = prefs.getString(name, null) ?: return null
        val bytes = Base64.decode(encoded, Base64.NO_WRAP)
        check(bytes.size > nonceSize)
        val key = keyStore().getKey(alias, null) as? SecretKey ?: error("Keystore key unavailable")
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, bytes, 0, nonceSize))
        cipher.updateAAD(name.toByteArray(Charsets.UTF_8))
        return cipher.doFinal(bytes, nonceSize, bytes.size - nonceSize).toString(Charsets.UTF_8)
    }

    fun write(name: String, value: String) {
        val key = keyStore().getKey(alias, null) as? SecretKey ?: run {
            check(prefs.all.isEmpty())
            val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
            generator.init(
                KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .build(),
            )
            generator.generateKey()
        }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        check(cipher.iv.size == nonceSize)
        cipher.updateAAD(name.toByteArray(Charsets.UTF_8))
        val bytes = cipher.iv + cipher.doFinal(value.toByteArray(Charsets.UTF_8))
        check(prefs.edit().putString(name, Base64.encodeToString(bytes, Base64.NO_WRAP)).commit())
    }
}
