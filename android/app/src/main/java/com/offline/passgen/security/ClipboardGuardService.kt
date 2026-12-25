package com.offline.passgen.security

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.PersistableBundle
import android.os.SystemClock
import androidx.core.app.NotificationCompat
import com.offline.passgen.MainActivity
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlin.math.ceil

object ClipboardGuardState {
    private val _remainingSeconds = MutableStateFlow<Int?>(null)
    val remainingSeconds: StateFlow<Int?> = _remainingSeconds.asStateFlow()

    @Volatile
    var deadlineElapsedMs: Long = 0L
        private set

    fun startCountdown(timeoutSeconds: Int) {
        deadlineElapsedMs = SystemClock.elapsedRealtime() + timeoutSeconds * 1000L
        _remainingSeconds.value = timeoutSeconds
    }

    fun updateRemaining(seconds: Int?) {
        _remainingSeconds.value = seconds
        if (seconds == null) {
            deadlineElapsedMs = 0L
        }
    }
}

/**
 * Foreground service that keeps the clipboard auto-clear timer alive even when the user
 * switches to another app to paste the generated password.
 */
class ClipboardGuardService : Service() {

    private val handler = Handler(Looper.getMainLooper())
    private var deadlineElapsedMs: Long = 0L

    private val tickRunnable = object : Runnable {
        override fun run() {
            val remainingMs = deadlineElapsedMs - SystemClock.elapsedRealtime()
            if (remainingMs <= 0L) {
                performWipeAndStop()
                return
            }
            val secondsLeft = ceil(remainingMs / 1000.0).toInt().coerceAtLeast(1)
            ClipboardGuardState.updateRemaining(secondsLeft)
            updateNotification(secondsLeft)
            handler.postDelayed(this, 1000L)
        }
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        ensureNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_CLEAR_NOW -> {
                performWipeAndStop()
                return START_NOT_STICKY
            }

            ACTION_START_COUNTDOWN -> {
                val timeoutSeconds = intent.getIntExtra(EXTRA_TIMEOUT_SECONDS, 30).coerceAtLeast(5)
                deadlineElapsedMs = SystemClock.elapsedRealtime() + timeoutSeconds * 1000L
                ClipboardGuardState.startCountdown(timeoutSeconds)

                val notification = buildNotification(timeoutSeconds)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                    startForeground(
                        NOTIFICATION_ID,
                        notification,
                        ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
                    )
                } else {
                    startForeground(NOTIFICATION_ID, notification)
                }

                handler.removeCallbacks(tickRunnable)
                handler.postDelayed(tickRunnable, 1000L)
                return START_NOT_STICKY
            }

            else -> {
                stopSelf()
                return START_NOT_STICKY
            }
        }
    }

    private fun performWipeAndStop() {
        handler.removeCallbacks(tickRunnable)
        wipeSystemClipboard(applicationContext)
        ClipboardGuardState.updateRemaining(null)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onDestroy() {
        handler.removeCallbacks(tickRunnable)
        super.onDestroy()
    }

    private fun ensureNotificationChannel() {
        val manager = getSystemService(NotificationManager::class.java) ?: return
        if (manager.getNotificationChannel(CHANNEL_ID) != null) return
        val channel = NotificationChannel(
            CHANNEL_ID,
            "安全剪贴板倒计时",
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = "后台倒计时自动清空已复制密码"
            setShowBadge(false)
            enableVibration(false)
            setSound(null, null)
        }
        manager.createNotificationChannel(channel)
    }

    private fun updateNotification(secondsLeft: Int) {
        val manager = getSystemService(NotificationManager::class.java) ?: return
        runCatching {
            manager.notify(NOTIFICATION_ID, buildNotification(secondsLeft))
        }
    }

    private fun buildNotification(secondsLeft: Int): Notification {
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val openPending = PendingIntent.getActivity(
            this,
            0,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val clearIntent = Intent(this, ClipboardGuardService::class.java).apply {
            action = ACTION_CLEAR_NOW
        }
        val clearPending = PendingIntent.getService(
            this,
            1,
            clearIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentTitle("剪贴板保护 · ${secondsLeft}秒后清空")
            .setContentText("点击「立即清空」可马上清除敏感内容")
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setSilent(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setContentIntent(openPending)
            .addAction(0, "立即清空", clearPending)
            .build()
    }

    companion object {
        const val ACTION_START_COUNTDOWN = "com.offline.passgen.action.START_CLIPBOARD_COUNTDOWN"
        const val ACTION_CLEAR_NOW = "com.offline.passgen.action.CLEAR_CLIPBOARD_NOW"
        const val EXTRA_TIMEOUT_SECONDS = "timeout_seconds"

        private const val CHANNEL_ID = "clipboard_guard_channel"
        private const val NOTIFICATION_ID = 4501
        private const val LEGACY_EXTRA_IS_SENSITIVE = "android.content.extra.IS_SENSITIVE"

        fun wipeSystemClipboard(context: Context) {
            val cm = context.applicationContext.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                ?: return
            runCatching {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                    cm.clearPrimaryClip()
                } else {
                    setEmptySensitiveClip(cm)
                }
            }.onFailure {
                runCatching { setEmptySensitiveClip(cm) }
            }
        }

        private fun setEmptySensitiveClip(cm: ClipboardManager) {
            val emptyClip = ClipData.newPlainText("", "").apply {
                description.extras = PersistableBundle().apply {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                        putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
                    } else {
                        putBoolean(LEGACY_EXTRA_IS_SENSITIVE, true)
                    }
                }
            }
            cm.setPrimaryClip(emptyClip)
        }
    }
}
