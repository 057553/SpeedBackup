package io.github.yawasau.speedbackup.webview

import android.content.Intent
import android.widget.Toast
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.clickable
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.ui.window.Dialog
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.BasicText
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.json.JSONObject

/** Uses the same offline appearance snapshot and components as the main menu. */
@Composable internal fun AuthorizationPage(failure: RootAccessFailure, manager: SuManager?, retry: () -> Unit, share: () -> Unit) {
    val context = LocalContext.current
    val configuration = LocalConfiguration.current
    val defaultModel = remember(context, configuration) { NativeAppearance(context).apply(JSONObject()) }
    val model by produceState(initialValue = defaultModel, context, configuration) {
        value = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
            NativeAppearance(context).run { loadLocal(); apply(JSONObject()) }
        }
    }
    val uiScale = model.optDouble("scale", 1.0).toFloat().coerceIn(.7f, 1.5f)
    val language = model.getString("uiLanguage")
    fun tr(text: String) = NativeCatalog.get(context).text(text, language)
    fun color(key: String) = Color(model.getLong(key).toInt())
    val user = android.os.Process.myUid() / 100000
    var unavailable by remember(failure, manager) { mutableStateOf(emptySet<String>()) }
    var picking by remember(failure, manager, unavailable) { mutableStateOf(false) }
    val discovered by key(context, failure, manager) {
        produceState<List<SuManager>?>(null) {
            value = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                SuManager.launchCandidates(context.packageManager, manager)
            }
        }
    }
    val candidates = remember(discovered, unavailable) {
        discovered?.filter { it.pkg != null && it.pkg !in unavailable }
    }
    // null means discovery is still running. Only a completed empty result offers the picker.
    val showManualPicker = candidates?.isEmpty() == true
    val users = remember(user) { Intent("android.settings.USER_SETTINGS").takeIf {
        user != 0 && it.resolveActivity(context.packageManager) != null
    } }
    fun open(intent: Intent): Boolean {
        try { context.startActivity(intent); return true }
        catch (e: RuntimeException) {
            if (e !is android.content.ActivityNotFoundException && e !is SecurityException) throw e
            Toast.makeText(context, tr("此使用者無法開啟此頁面。"), Toast.LENGTH_LONG).show()
            return false
        }
    }
    NativeAppTheme(model) {
        CompositionLocalProvider(LocalNativeUiScale provides uiScale) {
        val ink = color("controlForeground")
        val muted = color("controlMuted")
        val style = model.getString("uiStyle")
        val card = color("cardColor")
        val accent = color("accent")
        val isDark = model.optBoolean("controlDark", true)
        val badgeColor = if (failure.denied) (if (isDark) Color(0xFFFBBF24) else Color(0xFFD97706)) else (if (isDark) Color(0xFFFB7185) else Color(0xFFDC2626))
        if (showManualPicker && picking) {
            val apps by produceState<List<Pair<String, String>>?>(null, context) {
                value = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                    val pm = context.packageManager
                    val query = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
                    try {
                        pm.queryIntentActivities(query, 0).asSequence()
                            .mapNotNull { it.activityInfo?.applicationInfo }
                            .filter { it.packageName != context.packageName }
                            .distinctBy { it.packageName }
                            .map { app ->
                                val label = try { pm.getApplicationLabel(app).toString() }
                                    catch (_: RuntimeException) { app.packageName }
                                app.packageName to label.take(80).filterNot {
                                    it.isISOControl() || it.category == CharCategory.FORMAT
                                }
                            }.sortedBy { it.second.lowercase() }.toList()
                    } catch (_: RuntimeException) { emptyList() }
                }
            }
            var search by remember { mutableStateOf("") }
            val filtered = remember(apps, search) {
                apps.orEmpty().filter { (pkg, label) ->
                    pkg.contains(search, true) || label.contains(search, true)
                }
            }
            Dialog(onDismissRequest = { picking = false }) {
                Column(Modifier.fillMaxWidth().fillMaxHeight(.78f)
                    .background(card, RoundedCornerShape(22.dp)).padding(18.dp)) {
                    BasicText(tr("選擇要開啟的應用"), style = nativeTextStyle(ink, 18.sp, FontWeight.SemiBold))
                    BasicTextField(search, { search = it }, singleLine = true,
                        modifier = Modifier.fillMaxWidth().padding(vertical = 14.dp),
                        textStyle = nativeTextStyle(ink, 16.sp, FontWeight.Normal),
                        cursorBrush = androidx.compose.ui.graphics.SolidColor(accent),
                        decorationBox = { field ->
                            if (search.isEmpty()) BasicText(tr("搜尋名稱或套件名稱"), style = nativeTextStyle(muted, 16.sp, FontWeight.Normal))
                            field()
                        })
                    if (filtered.isEmpty()) BasicText(tr(if (apps == null) "載入中…" else "沒有符合的應用"),
                        style = nativeTextStyle(muted, 14.sp, FontWeight.Normal))
                    LazyColumn(Modifier.weight(1f)) {
                        items(filtered, key = { it.first }) { (pkg, label) ->
                            Column(Modifier.fillMaxWidth().clickable {
                                val intent = try { context.packageManager.getLaunchIntentForPackage(pkg) }
                                    catch (_: RuntimeException) { null }
                                if (intent != null && intent.component?.packageName == pkg) {
                                    picking = false
                                    open(intent)
                                } else Toast.makeText(context, tr("此使用者無法開啟此頁面。"), Toast.LENGTH_SHORT).show()
                            }.padding(vertical = 9.dp)) {
                                BasicText(label, style = nativeTextStyle(ink, 16.sp, FontWeight.Medium), maxLines = 1)
                                BasicText(pkg, style = nativeTextStyle(muted, 13.sp, FontWeight.Normal))
                            }
                        }
                    }
                    NativeDialogButton(tr("取消"),style,ink,card,nativeTextStyle(ink, 16.sp, FontWeight.Medium),
                        modifier=Modifier.fillMaxWidth()) { picking = false }
                }
            }
        }
        val managerName = manager?.name ?: tr("Root 管理器")
        Box(Modifier.fillMaxSize().background(color("background")).safeDrawingPadding(), contentAlignment = Alignment.Center) {
            Column(Modifier.widthIn(max = 480.dp).fillMaxWidth().verticalScroll(rememberScrollState()).padding(24.dp),
                horizontalAlignment = Alignment.CenterHorizontally) {
                Box(Modifier.size(88.dp).background(accent.copy(alpha = .14f), CircleShape), contentAlignment = Alignment.Center) {
                    Canvas(Modifier.size(42.dp)) {
                        val w = size.width
                        val h = size.height
                        drawPath(Path().apply {
                            moveTo(w * .5f, 0f)
                            lineTo(w * .92f, h * .17f)
                            lineTo(w * .92f, h * .45f)
                            cubicTo(w * .92f, h * .72f, w * .75f, h * .91f, w * .5f, h)
                            cubicTo(w * .25f, h * .91f, w * .08f, h * .72f, w * .08f, h * .45f)
                            lineTo(w * .08f, h * .17f)
                            close()
                        }, accent)
                    }
                }
                Spacer(Modifier.height(20.dp))
                BasicText(tr("需要 Root 授權"), style = nativeTextStyle(ink, 28.sp, FontWeight.SemiBold, scale = uiScale))
                Spacer(Modifier.height(8.dp))
                BasicText(tr("SpeedBackup 需要超級使用者授權，才能備份與恢復應用程式的私有資料。"),
                    style = nativeTextStyle(muted, 16.sp, scale = uiScale).copy(textAlign = TextAlign.Center))
                Spacer(Modifier.height(24.dp))
                NativeComponentCard(style, card, ink) {
                    Column(Modifier.fillMaxWidth().padding(18.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                            BasicText(tr("Root 授權狀態"), style = nativeTextStyle(ink, 17.sp, FontWeight.Medium, scale = uiScale))
                            BasicText(tr(if (failure.denied) "未授權" else "無法確認"),
                                Modifier.background(badgeColor.copy(alpha = if (isDark) .20f else .13f), RoundedCornerShape(999.dp)).padding(horizontal = 10.dp, vertical = 4.dp),
                                style = nativeTextStyle(badgeColor, 13.sp, FontWeight.SemiBold, scale = uiScale))
                        }
                        BasicText(tr(if (failure.denied) "請在「${managerName}」允許 SpeedBackup 使用 Root。返回後會自動重新檢查。" else failure.message.orEmpty().substringBefore('\n')),
                            style = nativeTextStyle(muted, 15.sp, scale = uiScale))
                        if (user != 0) BasicText(tr("若管理器只支援機主授權，可從機主的「配置選項」選擇此使用者。"),
                            style = nativeTextStyle(muted, 14.sp, scale = uiScale))
                    }
                }
                Spacer(Modifier.height(20.dp))
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    val button = nativeTextStyle(ink, 16.sp, FontWeight.Medium, scale = uiScale)
                    val choices = candidates.orEmpty()
                    if (choices.isNotEmpty()) {
                        BasicText(tr("已安裝的管理器"), style = nativeTextStyle(muted, 14.sp, FontWeight.Normal))
                    }
                    for (candidate in choices) {
                        val title = if (choices.size == 1) candidate.name else "${candidate.name} (${candidate.pkg})"
                        NativeDialogButton(tr("開啟 $title"),style,ink,card,button,modifier=Modifier.fillMaxWidth(),primary=choices.size == 1) {
                            val intent = SuManager.entry(context.packageManager, candidate)
                            if (intent == null || !open(intent)) candidate.pkg?.let { unavailable = unavailable + it }
                        }
                    }
                    if (showManualPicker) {
                        NativeDialogButton(tr("手動選擇管理器"),style,ink,card,button,modifier=Modifier.fillMaxWidth()) { picking = true }
                    }
                    NativeDialogButton(tr("重新檢查授權"),style,ink,card,button,modifier=Modifier.fillMaxWidth(),primary=choices.isEmpty(),onClick=retry)
                    NativeDialogButton(tr("分享啟動診斷"),style,ink,card,button,modifier=Modifier.fillMaxWidth(),primary=false,onClick=share)
                    if (users != null) NativeDialogButton(tr("開啟系統使用者設定"),style,ink,card,button,modifier=Modifier.fillMaxWidth()) { open(users) }
                }
            }
        }
        }
    }
}
