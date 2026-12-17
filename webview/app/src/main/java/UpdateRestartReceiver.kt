package io.github.yawasau.speedbackup.webview

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.util.Log
import java.util.concurrent.TimeUnit

class UpdateRestartReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_MY_PACKAGE_REPLACED) return
        val info = context.packageManager.getPackageInfo(context.packageName, 0)
        val prefs = context.getSharedPreferences("self-update", Context.MODE_PRIVATE)
        val expected = prefs.getString("restart-version", null)
        val restart = expected != null && expected == info.versionName
        val deployed = java.io.File(context.filesDir, ".speedbackup").isDirectory
        if (!restart && !deployed) return
        if (restart) prefs.edit().remove("restart-version").commit()
        val completion = goAsync()
        Thread({
            try {
                if (deployed) {
                    val cmd = scheduleUpdateCommand(context.applicationInfo.sourceDir,
                        info.lastUpdateTime.toString(), android.os.Process.myUid() / 100000)
                    runCatching {
                        val worker = ProcessBuilder("su","-c",cmd).redirectErrorStream(true).start()
                        if (!worker.waitFor(5, TimeUnit.SECONDS)) worker.destroyForcibly()
                    }.onFailure { Log.w("SpeedBackupUpdate","後端更新啟動失敗",it) }
                }
                if (!restart) return@Thread
                val component = context.packageName + "/.LauncherActivity"
                val process = ProcessBuilder("su", "-c", "am start --user ${android.os.Process.myUid() / 100000} -a android.intent.action.MAIN -c android.intent.category.LAUNCHER -n $component")
                    .redirectErrorStream(true).start()
                if (!process.waitFor(7, TimeUnit.SECONDS)) process.destroyForcibly()
            } catch (e: Exception) {
                Log.w("SpeedBackupUpdate", "無法重啟桌面入口", e)
            } finally { completion.finish() }
        }, "speedbackup-update-restart").start()
    }
}
