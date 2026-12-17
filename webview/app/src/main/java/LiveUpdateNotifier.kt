package io.github.yawasau.speedbackup.webview

import android.app.NotificationManager
import android.content.Context
import android.content.Intent
import android.os.Build
import android.provider.Settings

/** UI preferences only. The foreground UI owns no notification or progress timer. */
internal object LiveUpdateNotifier {
    private const val PREFS = "native_live_updates_v1"
    private const val KEY_ENABLED = "enabled"
    internal const val NOTIFICATION_ID = 1062
    private val lock = Any()
    @Volatile private var promotedStyleAvailable = true

    fun isSupported(): Boolean = Build.VERSION.SDK_INT >= 36

    private fun prefs(c: Context) =
        c.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun enabled(c: Context): Boolean = synchronized(lock) {
        if (!isSupported()) return false
        prefs(c).getBoolean(KEY_ENABLED, true)
    }

    fun setEnabled(c: Context, on: Boolean) {
        val app = c.applicationContext
        synchronized(lock) {
            prefs(app).edit().putBoolean(KEY_ENABLED, on).commit()
        }

    }

    fun canPostPromoted(c: Context): Boolean {
        if (Build.VERSION.SDK_INT < 36 || !promotedStyleAvailable) return false
        val nm = c.getSystemService(NotificationManager::class.java) ?: return false
        return try {
            nm.canPostPromotedNotifications()
        } catch (_: LinkageError) {
            promotedStyleAvailable = false
            false
        } catch (_: SecurityException) {
            false
        }
    }

    fun openPromotionSettings(c: Context): Boolean {
        if (Build.VERSION.SDK_INT < 36) return false
        return runCatching {
            val intent = Intent(Settings.ACTION_APP_NOTIFICATION_PROMOTION_SETTINGS).apply {
                putExtra(Settings.EXTRA_APP_PACKAGE, c.packageName)
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            c.startActivity(intent)
            true
        }.getOrDefault(false)
    }

}
