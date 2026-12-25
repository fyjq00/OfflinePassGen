package com.offline.passgen.security

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.PersistableBundle
import android.os.SystemClock
import androidx.core.content.ContextCompat
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlin.math.ceil

interface ClipboardProtector {
    val remainingSeconds: StateFlow<Int?>
    fun copySensitive(secret: String, autoClearSeconds: Int)
    fun clearNow()
    fun clearIfActive()
    fun verifyPendingExpiration()
}

/**
 * Copies secrets with Android's EXTRA_IS_SENSITIVE flag and delegates background countdown
 * clearing to [ClipboardGuardService] (with an in-process fallback timer).
 */
class SecureClipboardManager(
    context: Context,
    private val scope: CoroutineScope,
) : ClipboardProtector {

    private val appContext = context.applicationContext
    private val clipboardManager =
        appContext.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager

    override val remainingSeconds: StateFlow<Int?> = ClipboardGuardState.remainingSeconds

    private var fallbackJob: Job? = null

    override fun copySensitive(secret: String, autoClearSeconds: Int) {
        val clip = ClipData.newPlainText(CLIP_LABEL, secret).apply {
            description.extras = PersistableBundle().apply {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
                } else {
                    putBoolean(LEGACY_EXTRA_IS_SENSITIVE, true)
                }
            }
        }
        clipboardManager.setPrimaryClip(clip)

        val timeout = autoClearSeconds.coerceAtLeast(5)
        ClipboardGuardState.startCountdown(timeout)
        fallbackJob?.cancel()

        val startedService = runCatching {
            val intent = Intent(appContext, ClipboardGuardService::class.java).apply {
                action = ClipboardGuardService.ACTION_START_COUNTDOWN
                putExtra(ClipboardGuardService.EXTRA_TIMEOUT_SECONDS, timeout)
            }
            ContextCompat.startForegroundService(appContext, intent)
            true
        }.getOrDefault(false)

        if (!startedService) {
            startFallbackTimer()
        }
    }

    override fun clearNow() {
        fallbackJob?.cancel()
        fallbackJob = null
        ClipboardGuardService.wipeSystemClipboard(appContext)
        ClipboardGuardState.updateRemaining(null)
        runCatching {
            appContext.stopService(Intent(appContext, ClipboardGuardService::class.java))
        }
    }

    override fun clearIfActive() {
        if (remainingSeconds.value != null || ClipboardGuardState.deadlineElapsedMs > 0L) {
            clearNow()
        }
    }

    override fun verifyPendingExpiration() {
        val deadline = ClipboardGuardState.deadlineElapsedMs
        if (deadline > 0L && SystemClock.elapsedRealtime() >= deadline) {
            clearNow()
        }
    }

    private fun startFallbackTimer() {
        fallbackJob = scope.launch {
            while (true) {
                val remainingMs = ClipboardGuardState.deadlineElapsedMs - SystemClock.elapsedRealtime()
                if (remainingMs <= 0L) {
                    ClipboardGuardService.wipeSystemClipboard(appContext)
                    ClipboardGuardState.updateRemaining(null)
                    break
                }
                val sec = ceil(remainingMs / 1000.0).toInt().coerceAtLeast(1)
                ClipboardGuardState.updateRemaining(sec)
                delay(1_000L)
            }
        }
    }

    companion object {
        private const val CLIP_LABEL = "sensitive_password"
        private const val LEGACY_EXTRA_IS_SENSITIVE = "android.content.extra.IS_SENSITIVE"
    }
}
