package com.offline.passgen.security

import android.app.Activity
import android.os.Build
import android.view.View
import android.view.WindowManager

/**
 * Applies OS-level privacy hardening to the Activity window.
 * Screenshot blocking (FLAG_SECURE) is configurable at runtime.
 */
object PrivacyWindowProtector {

    fun apply(activity: Activity, blockScreenshots: Boolean = true) {
        setScreenshotBlocked(activity, blockScreenshots)

        val decorView = activity.window.decorView
        decorView.importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            decorView.importantForContentCapture =
                View.IMPORTANT_FOR_CONTENT_CAPTURE_NO_EXCLUDE_DESCENDANTS
        }
    }

    fun setScreenshotBlocked(activity: Activity, blocked: Boolean) {
        if (blocked) {
            activity.window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        } else {
            activity.window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
    }
}
