package io.github.oviron.libconcord

import java.io.File

/**
 * Platform callbacks handed to `concord_set_platform_host`.
 */
interface PlatformHost {
    fun protect(fd: Int): Boolean
    fun resolveUid(protocol: Int, source: String, target: String): Int
    fun resolvePackage(uid: Int): String
}

/**
 * Session delivery callback handed to `concord_open_callback`.
 * Returns `false` to end the session.
 */
interface SessionCallback {
    fun onMessage(bytes: ByteArray): Boolean
}

/**
 * Thin Kotlin facade over `libconcord.so` and `libconcord-jni.so`.
 */
object Concord {
    const val EXPECTED_BRIDGE_ABI: Int = 1

    @Volatile
    private var loaded: Boolean = false

    @Volatile
    private var lastError: Throwable? = null

    @Synchronized
    fun load(dir: String) {
        if (loaded) return
        lastError = null
        try {
            val core = File(dir, "libconcord.so")
            val jni = File(dir, "libconcord-jni.so")
            System.load(core.absolutePath)
            System.load(jni.absolutePath)
            val rc = nativeStart()
            check(rc == 0) { "concord_start returned $rc" }
            loaded = true
        } catch (t: Throwable) {
            lastError = t
            loaded = false
        }
    }

    fun isLoaded(): Boolean = loaded

    fun assertReady() {
        if (!loaded) {
            throw IllegalStateException("Concord core is not loaded", lastError)
        }
    }

    fun setPlatformHost(host: PlatformHost?): Int {
        assertReady()
        return nativeSetPlatformHost(host)
    }

    fun openCallback(callback: SessionCallback): Long {
        assertReady()
        return nativeOpenCallback(callback)
    }

    fun send(session: Long, payload: ByteArray): Int {
        assertReady()
        return nativeSend(session, payload)
    }

    fun close(session: Long) {
        if (!loaded) return
        nativeClose(session)
    }

    fun adoptFd(fd: Int): Long {
        assertReady()
        return nativeAdoptFd(fd)
    }

    @JvmStatic
    private external fun nativeStart(): Int

    @JvmStatic
    private external fun nativeSetPlatformHost(host: PlatformHost?): Int

    @JvmStatic
    private external fun nativeOpenCallback(callback: SessionCallback): Long

    @JvmStatic
    private external fun nativeSend(session: Long, data: ByteArray): Int

    @JvmStatic
    private external fun nativeClose(session: Long)

    @JvmStatic
    private external fun nativeAdoptFd(fd: Int): Long
}
