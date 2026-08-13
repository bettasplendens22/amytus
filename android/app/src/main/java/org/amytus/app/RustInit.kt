package org.amytus.app

import android.content.Context

/**
 * One-time Rust-side initialization. MUST run before any messenger call:
 * installs the logcat logger (tag `amytus`) and hands the Android context
 * to the rustls platform verifier — without it, every TLS connection the
 * nym client makes fails and the app hangs on "connecting".
 */
object RustInit {
    init {
        System.loadLibrary("am_mobile")
    }

    @JvmStatic
    external fun init(context: Context)
}
