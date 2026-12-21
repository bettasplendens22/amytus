package org.amytus.app

import android.content.Context
import android.content.pm.PackageManager
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.Build
import android.os.CancellationSignal
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** The storage passphrase, encrypted under the Keystore key. */
class SealedPassphrase(val iv: ByteArray, val ciphertext: ByteArray)

/**
 * Optional convenience: open the app with the device's biometric check
 * instead of typing the storage passphrase.
 *
 * How it works: an AES-256-GCM key is created inside the Android Keystore
 * (hardware-backed where the device has it). The key cannot be exported
 * and every single use has to be authorized by a strong biometric match.
 * The passphrase is encrypted with it and the ciphertext is kept in the
 * app's private preferences; unlocking decrypts it and hands the
 * passphrase to the core exactly as if it had been typed.
 *
 * What changes, stated plainly: the encrypted store is as strong as
 * before, but the passphrase now also exists on the device, guarded by
 * the Keystore and the biometric sensor rather than by memory alone.
 * Whoever can pass the device's biometric check can open the app. The
 * key is invalidated when a new biometric is enrolled, which falls back
 * to the passphrase.
 *
 * Uses the platform prompt (API 28+), so no extra library is involved.
 */
object BiometricUnlock {
    private const val PREFS = "biometric_unlock"
    private const val KEY_IV = "iv"
    private const val KEY_CIPHERTEXT = "ciphertext"
    private const val KEYSTORE = "AndroidKeyStore"
    private const val KEY_ALIAS = "amytus-passphrase-wrap"
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val TAG_BITS = 128

    private fun prefs(context: Context) =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    private fun keyStore(): KeyStore = KeyStore.getInstance(KEYSTORE).apply { load(null) }

    /** Whether the device has a strong biometric enrolled and ready. */
    fun isAvailable(context: Context): Boolean =
        runCatching {
            when {
                Build.VERSION.SDK_INT >= 30 ->
                    context.getSystemService(BiometricManager::class.java)
                        ?.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
                        BiometricManager.BIOMETRIC_SUCCESS
                Build.VERSION.SDK_INT == 29 ->
                    context.getSystemService(BiometricManager::class.java)
                        ?.canAuthenticate() == BiometricManager.BIOMETRIC_SUCCESS
                // API 28 has no BiometricManager; key creation fails later
                // if nothing is enrolled, which the caller handles.
                else -> context.packageManager.hasSystemFeature(PackageManager.FEATURE_FINGERPRINT)
            }
        }.getOrDefault(false)

    /** Whether a sealed passphrase is stored on this device. */
    fun isEnrolled(context: Context): Boolean = prefs(context).contains(KEY_CIPHERTEXT)

    /** Removes the sealed passphrase and its key. */
    fun forget(context: Context) {
        prefs(context).edit().clear().apply()
        runCatching { keyStore().deleteEntry(KEY_ALIAS) }
    }

    /**
     * Creates a fresh key and returns a cipher ready to seal a passphrase
     * once [prompt] has authorized it. Null when the device has no strong
     * biometric enrolled or the Keystore refuses.
     */
    fun sealingCipher(context: Context): Cipher? =
        runCatching {
            forget(context)
            val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE)
            generator.init(
                KeyGenParameterSpec.Builder(
                    KEY_ALIAS,
                    KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
                )
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256)
                    .setUserAuthenticationRequired(true)
                    .setInvalidatedByBiometricEnrollment(true)
                    .build(),
            )
            val key = generator.generateKey()
            Cipher.getInstance(TRANSFORMATION).apply { init(Cipher.ENCRYPT_MODE, key) }
        }.getOrNull()

    /**
     * Returns a cipher ready to open the stored passphrase once [prompt]
     * has authorized it. Null when nothing usable is stored; a key that
     * the system invalidated (new biometric enrolled) is forgotten.
     */
    fun openingCipher(context: Context): Cipher? {
        val iv = decode(prefs(context).getString(KEY_IV, null)) ?: return null
        return try {
            val key = keyStore().getKey(KEY_ALIAS, null) as? SecretKey
            if (key == null) {
                forget(context)
                null
            } else {
                Cipher.getInstance(TRANSFORMATION).apply {
                    init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, iv))
                }
            }
        } catch (e: KeyPermanentlyInvalidatedException) {
            forget(context)
            null
        } catch (e: Exception) {
            null
        }
    }

    /** Encrypts [passphrase] with a cipher that [prompt] authorized. */
    fun seal(cipher: Cipher, passphrase: String): SealedPassphrase? =
        runCatching {
            val ciphertext = cipher.doFinal(passphrase.toByteArray(Charsets.UTF_8))
            SealedPassphrase(cipher.iv, ciphertext)
        }.getOrNull()

    fun store(context: Context, sealed: SealedPassphrase) {
        prefs(context).edit()
            .putString(KEY_IV, encode(sealed.iv))
            .putString(KEY_CIPHERTEXT, encode(sealed.ciphertext))
            .apply()
    }

    /** Decrypts the stored passphrase with a cipher that [prompt] authorized. */
    fun open(context: Context, cipher: Cipher): String? =
        runCatching {
            val ciphertext = decode(prefs(context).getString(KEY_CIPHERTEXT, null))
            if (ciphertext == null) null else String(cipher.doFinal(ciphertext), Charsets.UTF_8)
        }.getOrNull()

    /**
     * Shows the system biometric dialog and, on a match, hands back the
     * cipher unlocked for one operation. Callbacks run on the main thread.
     */
    fun prompt(
        context: Context,
        title: String,
        subtitle: String,
        cipher: Cipher,
        onSuccess: (Cipher) -> Unit,
        onFailure: (String) -> Unit,
    ) {
        runCatching {
            val executor = context.mainExecutor
            val dialog = BiometricPrompt.Builder(context)
                .setTitle(title)
                .setSubtitle(subtitle)
                .setNegativeButton("Cancel", executor) { _, _ -> onFailure("cancelled") }
                .build()
            dialog.authenticate(
                BiometricPrompt.CryptoObject(cipher),
                CancellationSignal(),
                executor,
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(
                        result: BiometricPrompt.AuthenticationResult,
                    ) {
                        val authorized = result.cryptoObject?.cipher
                        if (authorized != null) {
                            onSuccess(authorized)
                        } else {
                            onFailure("biometric check returned no key")
                        }
                    }

                    // Nullable on purpose: some devices report vendor errors
                    // without a message.
                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence?) {
                        onFailure(errString?.toString() ?: "biometric error $errorCode")
                    }
                },
            )
        }.onFailure { onFailure("biometric prompt unavailable") }
    }

    private fun encode(bytes: ByteArray): String = Base64.encodeToString(bytes, Base64.NO_WRAP)

    private fun decode(text: String?): ByteArray? =
        if (text == null) null else Base64.decode(text, Base64.NO_WRAP)
}
