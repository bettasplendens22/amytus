package org.amytus.app

import android.content.Context
import android.os.SystemClock
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey

/** Outcome of one PIN attempt. */
sealed interface PinResult {
    data object Ok : PinResult

    data object Wrong : PinResult

    /** Wrong once too often; no further attempt is evaluated for [seconds]. */
    data class Throttled(val seconds: Long) : PinResult
}

/**
 * Optional PIN that covers a *running* session once the app has been in
 * the background for longer than a grace period.
 *
 * Scope, stated plainly: this is a screen lock, not encryption. It keeps
 * a session that is already open from being read by whoever picks up the
 * unlocked phone. It does not protect data at rest — that is the storage
 * passphrase's job — and it only exists while the process is alive: once
 * the app is closed, the passphrase screen is what stands in the way.
 *
 * The PIN itself is never stored. What is kept is an HMAC-SHA256 of it
 * under a key that lives in the Android Keystore and cannot be exported,
 * so the short PIN cannot be brute-forced from a copy of the app's files.
 */
object AppLock {
    const val MIN_PIN = 4
    const val MAX_PIN = 8

    /** Selectable grace periods, in seconds; 0 locks immediately. */
    val GRACE_CHOICES = listOf(0, 30, 300)
    private const val DEFAULT_GRACE = 30

    private const val PREFS = "app_lock"
    private const val KEY_SALT = "salt"
    private const val KEY_VERIFIER = "verifier"
    private const val KEY_GRACE = "grace_seconds"
    private const val KEYSTORE = "AndroidKeyStore"
    private const val KEY_ALIAS = "amytus-app-lock"

    /** Wrong attempts allowed before delays start. */
    private const val FREE_ATTEMPTS = 4
    private const val FIRST_DELAY_MS = 30_000L
    private const val MAX_DELAY_MS = 600_000L

    // Attempt bookkeeping is in memory on purpose: it lives exactly as
    // long as the session the PIN guards. Times are elapsedRealtime, which
    // changing the wall clock does not affect.
    private var failures = 0
    private var blockedUntil = 0L

    private fun prefs(context: Context) =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun isEnabled(context: Context): Boolean = prefs(context).contains(KEY_VERIFIER)

    fun isValidPin(pin: String): Boolean =
        pin.length in MIN_PIN..MAX_PIN && pin.all { it in '0'..'9' }

    fun graceSeconds(context: Context): Int = prefs(context).getInt(KEY_GRACE, DEFAULT_GRACE)

    fun setGraceSeconds(context: Context, seconds: Int) {
        prefs(context).edit().putInt(KEY_GRACE, seconds).apply()
    }

    /** Enables the lock with [pin]; false if the PIN or the Keystore refuses. */
    @Synchronized
    fun setPin(context: Context, pin: String): Boolean {
        if (!isValidPin(pin)) return false
        return runCatching {
            val salt = ByteArray(16).also { SecureRandom().nextBytes(it) }
            val verifier = mac(freshKey(), salt, pin)
            prefs(context).edit()
                .putString(KEY_SALT, encode(salt))
                .putString(KEY_VERIFIER, encode(verifier))
                .apply()
            failures = 0
            blockedUntil = 0L
        }.isSuccess
    }

    /** Disables the lock and discards the Keystore key. */
    @Synchronized
    fun clear(context: Context) {
        prefs(context).edit().remove(KEY_SALT).remove(KEY_VERIFIER).apply()
        runCatching { keyStore().deleteEntry(KEY_ALIAS) }
        failures = 0
        blockedUntil = 0L
    }

    @Synchronized
    fun verify(context: Context, pin: String): PinResult {
        val now = SystemClock.elapsedRealtime()
        if (now < blockedUntil) {
            return PinResult.Throttled((blockedUntil - now + 999L) / 1000L)
        }
        if (matches(context, pin)) {
            failures = 0
            return PinResult.Ok
        }
        failures += 1
        if (failures >= FREE_ATTEMPTS) {
            // 30 s, 1 min, 2 min, 4 min, 8 min, then 10 min each.
            val step = minOf(failures - FREE_ATTEMPTS, 5)
            val delay = minOf(FIRST_DELAY_MS shl step, MAX_DELAY_MS)
            blockedUntil = now + delay
            return PinResult.Throttled(delay / 1000L)
        }
        return PinResult.Wrong
    }

    /** Fails closed: a missing or unreadable verifier never unlocks. */
    private fun matches(context: Context, pin: String): Boolean =
        runCatching {
            val stored = prefs(context)
            val salt = decode(stored.getString(KEY_SALT, null))
            val expected = decode(stored.getString(KEY_VERIFIER, null))
            val key = keyStore().getKey(KEY_ALIAS, null) as? SecretKey
            if (salt == null || expected == null || key == null) {
                false
            } else {
                // Constant-time comparison.
                MessageDigest.isEqual(mac(key, salt, pin), expected)
            }
        }.getOrDefault(false)

    private fun keyStore(): KeyStore = KeyStore.getInstance(KEYSTORE).apply { load(null) }

    private fun freshKey(): SecretKey {
        val store = keyStore()
        if (store.containsAlias(KEY_ALIAS)) store.deleteEntry(KEY_ALIAS)
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256, KEYSTORE)
        generator.init(KeyGenParameterSpec.Builder(KEY_ALIAS, KeyProperties.PURPOSE_SIGN).build())
        return generator.generateKey()
    }

    private fun mac(key: SecretKey, salt: ByteArray, pin: String): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(key)
        mac.update(salt)
        return mac.doFinal(pin.toByteArray(Charsets.UTF_8))
    }

    private fun encode(bytes: ByteArray): String = Base64.encodeToString(bytes, Base64.NO_WRAP)

    private fun decode(text: String?): ByteArray? =
        if (text == null) null else Base64.decode(text, Base64.NO_WRAP)
}
