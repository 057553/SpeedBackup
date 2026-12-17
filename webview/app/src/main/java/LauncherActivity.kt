package io.github.yawasau.speedbackup.webview

import androidx.activity.ComponentActivity
import androidx.compose.ui.platform.ComposeView
import android.os.Bundle
import android.view.ViewTreeObserver
import androidx.compose.runtime.getValue
import androidx.compose.runtime.setValue
import androidx.compose.runtime.mutableStateOf
import java.io.File

/** Public desktop entry. Commands and source paths come only from the installed package. */
class LauncherActivity : ComponentActivity() {
    companion object {
        // Only accept a verified root session for this exact launch. Neither the
        // Binder nor either bearer URI passes through shell output or diagnostics.
        private val endpoint = Regex("unix://sb-ui-[0-9a-f]{64}")
        private val address = Regex("unix://sb-ui-[0-9a-f]{64}/#[0-9a-f]{64}")
        @Volatile private var active: java.util.concurrent.CompletableFuture<String>? = null
        internal fun deliver(data: Bundle): Boolean {
            val gate = active ?: return false
            val console = data.getString("consoleUrl") ?: return false
            val page = data.getString("page") ?: return false
            val session = data.getBinder("session") ?: return false
            if (!address.matches(console) || !address.matches(page) ||
                !data.getBoolean("desktopOrigin") || !session.isBinderAlive) return false
            // A provider callback can race stdout. Never block a Binder or UI
            // thread waiting for the other channel. READY remains the Dex ack.
            val main = android.os.Handler(android.os.Looper.getMainLooper())
            val expire = Runnable { gate.complete("") }
            if (!main.postDelayed(expire, 20000)) return false
            gate.thenAccept { host ->
                main.removeCallbacks(expire)
                main.post {
                    val launcher = waiting.get()
                    val started = runCatching {
                        if (launcher == null || active !== gate || !launcher.handingOff ||
                            !launcher.launcherResumed || launcher.isDestroyed || launcher.isFinishing ||
                            !session.isBinderAlive || console.substringBefore("/#") != host ||
                            !launcher.unlocked()) return@runCatching false
                        active = null
                        val view = android.content.Intent(android.content.Intent.ACTION_VIEW, android.net.Uri.parse(page))
                            .setClass(launcher, MainActivity::class.java)
                            .addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK or android.content.Intent.FLAG_ACTIVITY_CLEAR_TASK)
                            .putExtras(Bundle(data).apply { remove("page") })
                        launcher.startActivity(view)
                        android.util.Log.i("SpeedBackupNative", "desktop session dispatched")
                        true
                    }.getOrDefault(false)
                    if (!started) {
                        val failure = android.os.Parcel.obtain()
                        try {
                            failure.writeInterfaceToken("speedbackup.webview.v1")
                            session.transact(8, failure, null, android.os.IBinder.FLAG_ONEWAY)
                        } catch (_: android.os.RemoteException) {
                            // The session already ended.
                        } finally { failure.recycle() }
                    }
                }
            }
            return true
        }
        private var waiting = java.lang.ref.WeakReference<LauncherActivity>(null)
        @JvmStatic fun desktopFocused(host: MainActivity) {
            val launcher = waiting.get() ?: return
            // Foreground admission already checked the keyguard before the move.
            // This callback only removes our starting window once the exact host has focus.
            if (launcher.movingTask && launcher.warmTask?.matches(host) == true) {
                android.util.Log.i("SpeedBackupNative", "desktop live task focused")
                launcher.clearWarm()
                waiting.clear()
                launcher.finish()
            }
        }
        @JvmStatic fun backendVisible() {
            val launcher = waiting.get() ?: return
            if (launcher.handingOff && !launcher.isDestroyed) {
                waiting.clear()
                launcher.finish()
            }
        }
    }
    private var diagnosticFile by mutableStateOf<File?>(null)
    private var pendingDiagnostic by mutableStateOf<LauncherDiagnostics.Attempt?>(null)
    private var launchGeneration = 0
    private var shareWhenReady = false
    private fun shareDiagnostic() {
        if (diagnosticFile == null && pendingDiagnostic != null && !shareWhenReady) {
            shareWhenReady = true
            pendingDiagnostic?.failure("launcher_home_missing", 0)
        }
        val file = diagnosticFile ?: run { android.widget.Toast.makeText(this, NativeLanguage.text(this, "正在準備啟動診斷"), android.widget.Toast.LENGTH_SHORT).show(); return }
        val uri = androidx.core.content.FileProvider.getUriForFile(this, packageName + ".diagnostics", file)
        val intent = android.content.Intent(android.content.Intent.ACTION_SEND).apply {
            type = if (file.extension == "zip") "application/zip" else "text/plain"
            putExtra(android.content.Intent.EXTRA_STREAM, uri)
            addFlags(android.content.Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        startActivity(android.content.Intent.createChooser(intent, NativeLanguage.text(this, "分享啟動診斷")))
    }
    private var lastLaunchError: String? = null
    private var checking by mutableStateOf(false)
    private var handingOff = false
    private var rootFailureVisible = false
    private var showContent = false
    private var startupContentInstalled = false
    private var startupMessage by mutableStateOf("")
    private var recoveryConfirmation by mutableStateOf<String?>(null)
    private var splashIconBounds by mutableStateOf<SplashIconBounds?>(null)
    private var warmTask: MainActivity.WarmTask? = null
    private var warmAuthorized = false
    private var movingTask = false
    private var launcherResumed = false
    private var fallbackPending = false
    private val warmTimeout = Runnable { fallbackFromWarm() }
    private val warmAuthTimeout = Runnable {
        if (warmTask != null && !warmAuthorized && !isFinishing && !isDestroyed) {
            clearWarm()
            showRootFailure(RootAccessFailure("確認 Root 授權逾時，請在 Root 管理器確認後重試。"), null)
        }
    }
    private val startupHint = Runnable {
        if (checking && !showContent && !isFinishing && !isDestroyed) showRetry("正在開啟 SpeedBackup…")
    }

    private fun unlocked(): Boolean =
        getSystemService(android.os.UserManager::class.java)?.isUserUnlocked == true &&
        getSystemService(android.os.PowerManager::class.java)?.isInteractive == true &&
        getSystemService(android.app.KeyguardManager::class.java)?.let { !it.isKeyguardLocked && !it.isDeviceLocked } == true

    private fun desktopIcon(): Boolean = intent.action == android.content.Intent.ACTION_MAIN &&
        intent.categories == setOf(android.content.Intent.CATEGORY_LAUNCHER) && intent.component == componentName &&
        intent.data == null && intent.type == null && intent.clipData == null && intent.selector == null &&
        intent.flags and (android.content.Intent.FLAG_GRANT_READ_URI_PERMISSION or android.content.Intent.FLAG_GRANT_WRITE_URI_PERMISSION) == 0

    private fun clearWarm() {
        window.decorView.removeCallbacks(warmTimeout)
        window.decorView.removeCallbacks(warmAuthTimeout)
        warmTask = null
        warmAuthorized = false
        movingTask = false
        checking = false
    }
    private fun fallbackFromWarm() {
        if (warmTask == null) return
        android.util.Log.i("SpeedBackupNative", "desktop live task unavailable; using normal entry")
        clearWarm()
        fallbackPending = true
        continueDesktopEntry()
    }
    private fun continueDesktopEntry() {
        // During a cold starting window the decor intentionally suppresses its first
        // draw. Android can resume this Activity without ever giving that decor focus.
        if (!launcherResumed || isFinishing || isDestroyed) return
        if (fallbackPending) {
            fallbackPending = false
            launchBackend()
            return
        }
        val target = warmTask ?: return
        if (!warmAuthorized || movingTask) return
        if (!desktopIcon() || !unlocked() || isInMultiWindowMode || isInPictureInPictureMode) {
            fallbackFromWarm()
            return
        }
        movingTask = true
        if (target.move(this)) {
            android.util.Log.i("SpeedBackupNative", "desktop live task moved")
            window.decorView.postDelayed(warmTimeout, 1000)
        }
        else fallbackFromWarm()
    }
    private fun openDesktopEntry() {
        val target = if (desktopIcon() && unlocked()) MainActivity.desktopTask()?.takeIf { it.sameContext(this) } else null
        if (target == null) { launchBackend(); return }
        warmTask = target
        checking = true
        window.decorView.postDelayed(warmAuthTimeout, 30000)
        Thread({
            // Use fresh root credentials: the old console can still be alive
            // after a manager revokes this app's grant.
            val failure = try {
                com.topjohnwu.superuser.Shell.Builder.create().setFlags(com.topjohnwu.superuser.Shell.FLAG_MOUNT_MASTER)
                    .setTimeout(30).build().use { validateRootShell(it) }
                null
            } catch (e: Exception) { if (e is RootAccessFailure) e else rootAccessFailure(cause = e) }
            val manager = if (failure != null) SuManager.detect() else null
            runOnUiThread {
                if (warmTask !== target || isFinishing || isDestroyed) return@runOnUiThread
                if (failure != null) {
                    clearWarm()
                    showRootFailure(failure, manager)
                } else {
                    window.decorView.removeCallbacks(warmAuthTimeout)
                    warmAuthorized = true
                    continueDesktopEntry()
                }
            }
        }, "speedbackup-live-task").start()
    }

    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        val app = applicationContext
        waiting = java.lang.ref.WeakReference(this)
        // On Pie, let root authentication overlap decor inflation. A warm task
        // still uses the existing foreground and fresh-authorization checks.
        val earlyEntry = android.os.Build.VERSION.SDK_INT == 28
        if (earlyEntry) openDesktopEntry()
        PartCleanupQueue.events.execute { PartCleanupQueue.offer(app, null) }
        // Keep the system starting window until there is an actionable screen.
        val decor = window.decorView
        if (android.os.Build.VERSION.SDK_INT >= 30) {
            window.setDecorFitsSystemWindows(false)
            window.statusBarColor = android.graphics.Color.TRANSPARENT
            window.navigationBarColor = android.graphics.Color.TRANSPARENT
            val dark = NativeAppearance(this).run { loadLocal(); dark() }
            decor.post {
                val mask = android.view.WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS or
                    android.view.WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS
                window.insetsController?.setSystemBarsAppearance(if (dark) 0 else mask, mask)
            }
        }
        if (android.os.Build.VERSION.SDK_INT >= 31) {
            splashScreen.setOnExitAnimationListener { splashView ->
                splashView.iconView?.let { iv ->
                    if (iv.width > 0 && iv.height > 0) {
                        val loc = IntArray(2)
                        iv.getLocationInWindow(loc)
                        splashIconBounds = SplashIconBounds(loc[0], loc[1], iv.width, iv.height)
                    }
                }
                val animScale = android.provider.Settings.Global.getFloat(
                    contentResolver, android.provider.Settings.Global.ANIMATOR_DURATION_SCALE, 1f
                )
                if (animScale == 0f || isFinishing || isDestroyed) {
                    runCatching { splashView.remove() }
                    return@setOnExitAnimationListener
                }
                splashView.post {
                    if (isFinishing || isDestroyed) {
                        runCatching { splashView.remove() }
                        return@post
                    }
                    splashView.animate()
                        .alpha(0f)
                        .setDuration(240L)
                        .setInterpolator(android.view.animation.DecelerateInterpolator())
                        .withEndAction { runCatching { splashView.remove() } }
                        .start()
                }
            }
        }
        decor.viewTreeObserver.addOnPreDrawListener(object : ViewTreeObserver.OnPreDrawListener {
            override fun onPreDraw(): Boolean {
                if (!showContent) return false
                decor.viewTreeObserver.removeOnPreDrawListener(this)
                return true
            }
        })
        if (!earlyEntry) openDesktopEntry()
        // Wait for the 780ms SplashScreen AVD animation to finish before showing the seamless transition.
        // On Pie the first Compose render of the optional hint can consume
        // the UI thread just as the verified desktop session is delivered.
        decor.postDelayed(startupHint, if (android.os.Build.VERSION.SDK_INT == 28) 1600L else 900L)
    }

    override fun onResume() { super.onResume(); launcherResumed = true; continueDesktopEntry() }
    override fun onPause() { launcherResumed = false; super.onPause() }
    override fun onWindowFocusChanged(focus: Boolean) { super.onWindowFocusChanged(focus); if (focus) continueDesktopEntry() }
    override fun onDestroy() { window.decorView.removeCallbacks(startupHint); clearWarm(); super.onDestroy() }
    override fun onNewIntent(next: android.content.Intent) {
        super.onNewIntent(next)
        setIntent(next)
        if (warmTask != null && !desktopIcon()) fallbackFromWarm()
    }

    override fun onRestart() {
        super.onRestart()
        if (rootFailureVisible) launchBackend()
    }

    private fun showRetry(message: String) {
        showContent = true
        startupMessage = message
        if (!startupContentInstalled) {
            startupContentInstalled = true
            setContentView(ComposeView(this).apply {
                setContent {
                    StartupPage(startupMessage, checking, diagnosticFile != null || pendingDiagnostic != null,
                        recoveryConfirmation != null, splashIconBounds, ::launchBackend, ::prepareRecovery, ::shareDiagnostic,
                        { recoveryConfirmation = null }, {
                            val token = recoveryConfirmation
                            recoveryConfirmation = null
                            if (token != null) recoverSession(token)
                        })
                }
            })
        }
    }
    private fun recoveryCommand(vararg args: String): String {
        val exe = File(filesDir, ".speedbackup/tools/speednative")
        val hostUser = android.os.Process.myUid() / 100000
        return "SPEEDBACKUP_HOST_USER=$hostUser /system/bin/timeout -k 2 45 " +
            quote(exe.absolutePath) + " speedscan console-recover " + args.joinToString(" ") { quote(it) }
    }
    private fun prepareRecovery() {
        if (checking) return
        checking = true
        showRetry(lastLaunchError ?: "正在確認舊工作")
        Thread({
            val output = ArrayList<String>()
            try {
                val result = checkedRootShell().newJob().add(recoveryCommand("probe")).to(output, output).exec()
                val token = output.singleOrNull { it.matches(Regex("[0-9a-fA-F]{64}")) }
                check(result.isSuccess && token != null) { "無法確認舊工作，請重試。" }
                runOnUiThread {
                    checking = false
                    if (!isFinishing && !isDestroyed) {
                        showRetry(lastLaunchError ?: "舊工作尚未結束")
                        recoveryConfirmation = token
                    }
                }
            } catch (e: Exception) {
                runOnUiThread { checking = false; if (!isFinishing && !isDestroyed) showRetry(e.localizedMessage ?: "無法確認舊工作") }
            }
        }, "SpeedBackup-recovery-probe").start()
    }
    private fun recoverSession(token: String) {
        if (checking) return
        checking = true
        showRetry("正在結束舊工作並等待清理，請稍候。")
        Thread({
            val output = ArrayList<String>()
            try {
                val result = checkedRootShell().newJob().add(recoveryCommand("confirm", token)).to(output, output).exec()
                check(result.isSuccess) { output.takeLast(6).joinToString("\n").take(1024).ifBlank { "舊工作尚未完成清理，請重試。" } }
                runOnUiThread { checking = false; if (!isFinishing && !isDestroyed) launchBackend() }
            } catch (e: Exception) {
                runOnUiThread { checking = false; if (!isFinishing && !isDestroyed) showRetry(e.localizedMessage ?: "舊工作清理失敗") }
            }
        }, "SpeedBackup-recovery").start()
    }
    private fun quote(value: String) = "'" + value.replace("'", "'\\''") + "'"
    private fun showRootFailure(failure: RootAccessFailure, manager: SuManager?) {
        handingOff = false
        showContent = true
        rootFailureVisible = true
        startupContentInstalled = false
        setContentView(ComposeView(this).apply { setContent { AuthorizationPage(failure, manager, ::launchBackend, ::shareDiagnostic) } })
    }
    private fun launchBackend() {
        if (checking || isFinishing || isDestroyed) return
        checking = true
        recoveryConfirmation = null
        lastLaunchError = null
        val generation = ++launchGeneration
        val gate = java.util.concurrent.CompletableFuture<String>()
        active = gate
        pendingDiagnostic = null
        diagnosticFile = null
        shareWhenReady = false
        handingOff = false
        val entryAt = android.os.SystemClock.elapsedRealtime()
        val apk = applicationInfo.sourceDir
        val release = packageManager.getPackageInfo(packageName, 0).lastUpdateTime.toString()
        val hostUser = android.os.Process.myUid() / 100000
        val lines = java.util.Collections.synchronizedList(ArrayList<String>())
        val attempt = LauncherDiagnostics.attempt(this) { file, failure ->
            runOnUiThread {
                if (!isFinishing && !isDestroyed && generation == launchGeneration) {
                    val requested = shareWhenReady
                    shareWhenReady = false
                    pendingDiagnostic = null
                    diagnosticFile = file
                    if (requested && file != null && hasWindowFocus()) shareDiagnostic()
                    if (requested && file == null) lastLaunchError = failure
                    if (!rootFailureVisible) showRetry(
                        lastLaunchError ?: if (checking) {
                            if (file != null) "啟動仍在等待，診斷已備妥。可先分享診斷；本次啟動結束後才能重試。"
                            else "啟動仍在等待，診斷保存失敗。請關閉後重新開啟 App。\n$failure"
                        } else startupMessage.ifBlank { "後端啟動診斷已備妥" }
                    )
                }
            }
        }
        attempt.callerOutput = { synchronized(lines) { lines.takeLast(80).joinToString("\n") } }
        Thread({
            try {
                val shell = checkedRootShell()
                val rootAt = android.os.SystemClock.elapsedRealtime()
                runOnUiThread { handingOff = true; rootFailureVisible = false }
                attempt.rootAvailable = true
                val appearance=NativeAppearance(this)
                val imported=quote(appearance.legacyValues(true).toString())
                val legacy=quote(appearance.legacyValues(false).toString())
                val launchedAt = android.os.SystemClock.elapsedRealtime()
                android.util.Log.i("SpeedBackupNative", "LAUNCH_PREP root_ms=${rootAt-entryAt} appearance_ms=${launchedAt-rootAt}")
                val stamp = quote("release-"+release)
                val stdout = ArrayList<String>()
                val warm = runCatching { nativeHandle(filesDir) }.getOrNull()?.use { handle ->
                    val path = handle.nativePath()
                    val verified = runCatching {
                        if (android.system.Os.fstat(handle.fileDescriptor).st_size != BuildConfig.NATIVE_BYTES) {
                            false
                        } else {
                            val digest = ArrayList<String>()
                            val probe = shell.newJob().add("/system/bin/toybox sha256sum $path")
                                .to(digest, ArrayList<String>()).exec()
                            matchesBundledNative(probe.code, digest, path, BuildConfig.NATIVE_SHA256)
                        }
                    }.getOrDefault(false)
                    if (!verified) {
                        android.util.Log.i("SpeedBackupNative", "launcher preflight=bundled-backend-required")
                        return@use null
                    }
                    val cmd = "SPEEDBACKUP_DESKTOP_HANDOFF=1 SPEEDBACKUP_HOST_USER=$hostUser ${handle.nativePath()} speedscan launch-current $stamp $imported $legacy"
                    shell.newJob().add(cmd).to(stdout,lines).exec()
                }
                // 75 is a preflight miss. Never replay after a console has been contacted.
                val result = if (needsBootstrap(warm?.code, stdout, lines)) {
                    stdout.clear()
                    val cold = "SPEEDBACKUP_DESKTOP_HANDOFF=1 ${bootstrap(apk,hostUser)} launch $stamp $imported $legacy"
                    shell.newJob().add(cold).to(stdout,lines).exec()
                } else checkNotNull(warm)
                val replies = stdout.filter { it.startsWith("DESKTOP_READY ") }
                val host = replies.singleOrNull()?.removePrefix("DESKTOP_READY ").orEmpty()
                val valid = endpoint.matches(host)
                gate.complete(if (result.isSuccess && valid) host else "")
                check(replies.isEmpty() || valid) { "後端啟動回覆格式錯誤" }
                lines.filter { it.matches(Regex("LAUNCH_(CURRENT|STAGES)( [a-z_]+=[0-9]+)+")) }
                    .forEach { android.util.Log.i("SpeedBackupNative",it) }
                val current = lines.any { it.startsWith("LAUNCH_CURRENT console_ms=") }
                android.util.Log.i("SpeedBackupNative", "launcher current=$current backendMs=${android.os.SystemClock.elapsedRealtime()-launchedAt} rc=${result.code}")
                attempt.finished(result.code)
                check(result.isSuccess) { lines.takeLast(6).joinToString("\n").take(1024).ifBlank { "後端啟動失敗 (${result.code})" } }
                appearance.finishImport()
                // A ready service can still be waiting for Android to show its activity.
                // Reopening uses the existing service and keeps its work intact.
                runOnUiThread {
                    window.decorView.postDelayed({
                        if (!isFinishing && !isDestroyed && generation == launchGeneration) {
                            checking = false
                            if (diagnosticFile == null) pendingDiagnostic = attempt
                            showRetry("後端已啟動。如果首頁尚未顯示，請解鎖裝置後按重試。")
                        }
                    }, 4000)
                }
            } catch (e: Exception) {
                gate.complete("")
                attempt.failure(if (e is RootAccessFailure) "launcher_root_unavailable" else "launcher_exit_failed")
                val manager = if (e is RootAccessFailure) SuManager.detect() else null
                runOnUiThread { if (!isFinishing && !isDestroyed) {
                    checking = false
                    handingOff = false
                    showContent = true
                    rootFailureVisible = e is RootAccessFailure
                    if (e is RootAccessFailure) {
                        showRootFailure(e, manager)
                    } else {
                        lastLaunchError = e.localizedMessage ?: "後端啟動失敗"
                        showRetry(lastLaunchError!!)
                    }
                } }
            }
        }, "speedbackup-launch").start()
    }
}

/** Non-exported, main-process Binder bridge. Only the verified root Dex can submit a session. */
class DesktopHandoffProvider : android.content.ContentProvider() {
    override fun onCreate() = true
    override fun call(method: String, arg: String?, extras: Bundle?): Bundle {
        if (android.os.Binder.getCallingUid() != 0 || method != "launch" || extras == null)
            throw SecurityException("desktop caller")
        val accepted = runCatching { LauncherActivity.deliver(extras) }.getOrDefault(false)
        return Bundle().apply { putBoolean("accepted", accepted) }
    }
    override fun query(uri: android.net.Uri, projection: Array<out String>?, selection: String?,
        selectionArgs: Array<out String>?, sortOrder: String?): android.database.Cursor? = null
    override fun insert(uri: android.net.Uri, values: android.content.ContentValues?): android.net.Uri? = null
    override fun delete(uri: android.net.Uri, selection: String?, selectionArgs: Array<out String>?) = 0
    override fun update(uri: android.net.Uri, values: android.content.ContentValues?, selection: String?,
        selectionArgs: Array<out String>?) = 0
    override fun getType(uri: android.net.Uri): String? = null
}
