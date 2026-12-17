package io.github.yawasau.speedbackup.webview

import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicText
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ChevronRight
import androidx.compose.material.icons.filled.Keyboard
import androidx.compose.material.icons.filled.Schedule
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Slider
import androidx.compose.material3.SliderDefaults
import androidx.compose.material3.TimeInput
import androidx.compose.material3.TimePicker
import androidx.compose.material3.TimePickerDefaults
import androidx.compose.material3.rememberTimePickerState
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.luminance
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import com.kyant.backdrop.Backdrop
import org.json.JSONObject
import java.util.Locale
import kotlin.math.roundToInt

private fun parseHourMinute(hhmm: String): Pair<Int, Int> {
    val parts = hhmm.trim().split(":")
    val h = parts.getOrNull(0)?.toIntOrNull()?.coerceIn(0, 23) ?: 3
    val m = parts.getOrNull(1)?.toIntOrNull()?.coerceIn(0, 59) ?: 0
    return h to m
}

private fun formatHourMinute(hour: Int, minute: Int): String =
    String.format(Locale.US, "%02d:%02d", hour.coerceIn(0, 23), minute.coerceIn(0, 59))

private fun formatScheduleExtras(ctx: android.content.Context, extras: String): String {
    if (extras.length != 4) return ""
    val tags = mutableListOf<String>()
    if (extras[0] == '1') tags += NativeLanguage.text(ctx, "通話記錄")
    if (extras[1] == '1') tags += NativeLanguage.text(ctx, "簡訊")
    if (extras[2] == '1') tags += NativeLanguage.text(ctx, "自訂資料夾")
    if (extras[3] == '1') tags += "Wi-Fi"
    return tags.joinToString("、")
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun NativeScheduleView(
    sched: JSONObject,
    data: JSONObject,
    backdrop: Backdrop,
    dispatch: NativeChrome.Action,
) {
    val ctx = LocalContext.current
    val epoch = data.optString("epoch", "")
    val material = LocalNativeMaterial.current
    val uiStyle = data.optString("uiStyle", "miuix")
    val styleSpec = nativeUiStyle()
    val scale = data.optDouble("scale", 1.0).toFloat().coerceIn(0.7f, 1.5f)
    val text = Color(data.optLong("foreground", 0xffeeeeeeL).toInt())
    val accent = Color(data.optLong("accentColor", 0xff3975f6L).toInt())
    val cardColor = Color(data.optLong("cardColor", 0xff242424L).toInt())
    val controlInk = if (material) MaterialTheme.colorScheme.onSurface else Color(data.optLong("controlForeground", data.optLong("foreground", 0xffeeeeeeL)).toInt())
    val mutedInk = if (material) MaterialTheme.colorScheme.onSurfaceVariant else Color(data.optLong("controlMuted", data.optLong("mutedColor", 0xff9aa7b8L)).toInt())
    val isDark = data.optBoolean("controlDark", controlInk.luminance() > 0.5f)
    val fieldColor = if (material) MaterialTheme.colorScheme.surfaceContainerHigh else controlInk.copy(alpha = if (isDark) 0.10f else 0.06f)
    val cardRadius = if (material) 20.dp else 22.dp

    fun t(s: String): String {
        val out = NativeLanguage.text(ctx, s)
        return if (NativeLanguage.get() == "zh-Hans") out.replace("调度", "定时") else out
    }
    @Composable fun ts(size: Int, bold: Boolean = false) = nativeTextStyle(
        color = controlInk,
        fontSize = size.sp,
        fontWeight = if (bold) FontWeight.SemiBold else FontWeight.Normal,
        scale = scale,
    )

    val rev = sched.optLong("rev", 0L)
    val serverEnabled = sched.optBoolean("enabled", false)
    val serverTime = sched.optString("time", "03:00").ifBlank { "03:00" }
    val serverCharge = sched.optBoolean("charge", true)
    val serverMin = sched.optInt("minimum", 30).coerceIn(0, 99)
    val serverDeferActive = sched.optBoolean("deferActive", false)
    val extras = sched.optString("extras", "0000")
    val appCount = sched.optInt("appCount", 0)
    val hasList = sched.optBoolean("hasList", false)
    val hasMainList = sched.optBoolean("hasMainList", false)
    val mainListCount = sched.optInt("mainListCount", 0)
    val lastResult = t(sched.optString("result", "").replace(
        "已略過，條件未達成（75）", "已略過，舊版未記錄具體原因（75）"
    ))
    val daemonRunning = sched.optBoolean("daemonRunning", false)
    val saving = sched.optBoolean("saving", false)
    val errorMsg = sched.optString("error", "")
    val statusMsg = sched.optString("status", "")
    val unsavedList = sched.optBoolean("unsavedList", false)

    var enabled by remember(rev) { mutableStateOf(serverEnabled) }
    var time by remember(rev) { mutableStateOf(serverTime) }
    var chargeOnly by remember(rev) { mutableStateOf(serverCharge) }
    var minBattery by remember(rev) { mutableIntStateOf(serverMin) }
    var deferActive by remember(rev) { mutableStateOf(serverDeferActive) }
    var showClockDialog by remember { mutableStateOf(false) }
    val haptic = androidx.compose.ui.platform.LocalHapticFeedback.current
    fun tickHaptic() { haptic.performHapticFeedback(androidx.compose.ui.hapticfeedback.HapticFeedbackType.VirtualKey) }
    val hasUnsavedChanges = unsavedList ||
        enabled != serverEnabled ||
        time != serverTime ||
        chargeOnly != serverCharge ||
        minBattery != serverMin ||
        deferActive != serverDeferActive

    fun formPayload(): String = JSONObject()
        .put("enabled", enabled)
        .put("time", time)
        .put("charge", chargeOnly)
        .put("minimum", minBattery)
        .put("deferActive", deferActive)
        .toString()

    val formAlpha by animateFloatAsState(targetValue = if (enabled) 1f else 0.45f, label = "schedFormAlpha")
    val greenColor = if (isDark) Color(0xFF34D399) else Color(0xFF059669)
    val amberColor = if (isDark) Color(0xFFFBBF24) else Color(0xFFD97706)
    val errColor = if (isDark) Color(0xFFF87171) else Color(0xFFDC2626)
    val primaryColor = if (material) MaterialTheme.colorScheme.primary else accent
    val sectionLabelStyle = nativeTextStyle(
        color = text.copy(alpha = 0.84f),
        fontSize = 13.sp,
        fontWeight = FontWeight.SemiBold,
        scale = scale,
    ).copy(
        shadow = if (text.luminance() > 0.5f) androidx.compose.ui.graphics.Shadow(Color.Black.copy(alpha = 0.55f), blurRadius = 4f) else null
    )

    Column(
        Modifier
            .fillMaxSize()
            .windowInsetsPadding(WindowInsets.statusBars.only(WindowInsetsSides.Top).union(WindowInsets.displayCutout.only(WindowInsetsSides.Horizontal)))
    ) {
        // Header
        Row(
            Modifier
                .fillMaxWidth()
                .padding(horizontal = nativeListSideMargin, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Row(Modifier.offset(x = (-10).dp), verticalAlignment = Alignment.CenterVertically) {
                NativeBackButton(t("返回"), text) { dispatch.invoke("schedule:back", epoch) }
                BasicText(
                    t("排程備份"),
                    Modifier.semantics { heading() },
                    style = nativeTextStyle(color = text, fontSize = styleSpec.titleSize.sp, fontWeight = styleSpec.titleWeight, scale = scale),
                )
            }
        }

        // Scrollable Settings Body
        LazyColumn(
            modifier = Modifier.weight(1f).fillMaxWidth(),
            contentPadding = PaddingValues(start = nativeListSideMargin, end = nativeListSideMargin, top = 4.dp, bottom = 16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            // 1. Hero Status Banner + Daemon Status + Master Toggle
            item("status-banner") {
                val wash = Brush.linearGradient(
                    listOf(
                        primaryColor.copy(alpha = if (enabled) (if (isDark) 0.20f else 0.12f) else 0.03f),
                        Color.Transparent,
                    )
                )
                NativeComponentCard(uiStyle, cardColor, controlInk, backdrop = backdrop, miuixRadius = cardRadius) {
                    Row(
                        Modifier
                            .fillMaxWidth()
                            .background(wash)
                            .padding(horizontal = 16.dp, vertical = 16.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(5.dp)) {
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                BasicText(
                                    if (enabled) "${t("每天")} $time" else t("排程已停用"),
                                    style = ts(22, true).copy(fontFeatureSettings = "tnum"),
                                )
                                val (pillBg, pillFg, pillText) = when {
                                    daemonRunning -> Triple(greenColor.copy(alpha = 0.16f), greenColor, "● ${t("監聽運行中")}")
                                    serverEnabled && !daemonRunning -> Triple(amberColor.copy(alpha = 0.16f), amberColor, "⚠ ${t("監聽未啟動")}")
                                    else -> Triple(fieldColor, mutedInk, "○ ${t("監聽已停止")}")
                                }
                                Box(
                                    Modifier
                                        .clip(RoundedCornerShape(999.dp))
                                        .background(pillBg)
                                        .padding(horizontal = 8.dp, vertical = 3.dp)
                                ) {
                                    BasicText(pillText, style = ts(11, true).copy(color = pillFg))
                                }
                            }
                            val condSummary = if (enabled) {
                                val chargeText = if (chargeOnly) t("僅充電時") else t("不限充電")
                                val extrasCount = extras.count { it == '1' }
                                val itemText = when {
                                    !hasList -> t("尚未設定清單")
                                    appCount > 0 && extrasCount > 0 -> "${t("已選")} $appCount ${t("個應用")} + $extrasCount ${t("項附加")}"
                                    appCount > 0 -> "${t("已選")} $appCount ${t("個應用")}"
                                    extrasCount > 0 -> "${t("已選")} $extrasCount ${t("項附加資料")}"
                                    else -> t("尚未勾選項目")
                                }
                                val deferText = if (deferActive) " · ${t("使用中延後")}" else ""
                                "$chargeText · ${t("電量")} > $minBattery%$deferText · $itemText"
                            } else {
                                t("儲存後將自動停止並退出排程監聽 daemon")
                            }
                            BasicText(condSummary, style = ts(12).copy(color = mutedInk))
                            if (lastResult.isNotBlank()) {
                                BasicText("${t("上次")}：$lastResult", style = ts(11).copy(color = mutedInk.copy(alpha = 0.8f)))
                            }
                        }
                        if (material) {
                            androidx.compose.material3.Switch(
                                checked = enabled,
                                onCheckedChange = { enabled = it },
                                enabled = !saving,
                            )
                        } else {
                            top.yukonga.miuix.kmp.basic.Switch(
                                checked = enabled,
                                onCheckedChange = { enabled = it },
                                enabled = !saving,
                            )
                        }
                    }
                }
            }

            item("schedule-feedback-banner") {
                val showBanner = errorMsg.isNotBlank() || statusMsg.isNotBlank() || hasUnsavedChanges
                androidx.compose.animation.AnimatedVisibility(
                    visible = showBanner,
                    enter = androidx.compose.animation.fadeIn() + androidx.compose.animation.expandVertically(),
                    exit = androidx.compose.animation.fadeOut() + androidx.compose.animation.shrinkVertically(),
                ) {
                    when {
                        errorMsg.isNotBlank() -> {
                            Box(
                                Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(14.dp))
                                    .background(errColor.copy(alpha = 0.14f))
                                    .padding(horizontal = 14.dp, vertical = 10.dp)
                            ) {
                                BasicText(errorMsg, style = ts(13, true).copy(color = errColor))
                            }
                        }
                        statusMsg.isNotBlank() && !hasUnsavedChanges -> {
                            Box(
                                Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(14.dp))
                                    .background(greenColor.copy(alpha = 0.13f))
                                    .padding(horizontal = 14.dp, vertical = 10.dp)
                            ) {
                                BasicText(statusMsg, style = ts(13, true).copy(color = greenColor))
                            }
                        }
                        hasUnsavedChanges -> {
                            val actionName = if (enabled) t("儲存排程") else t("儲存並停用")
                            val prefix = if (unsavedList) t("備份清單已變更，請點擊下方") else t("排程設定已變更，請點擊下方")
                            Box(
                                Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(14.dp))
                                    .background(amberColor.copy(alpha = 0.15f))
                                    .border(1.dp, amberColor.copy(alpha = 0.32f), RoundedCornerShape(14.dp))
                                    .padding(horizontal = 14.dp, vertical = 10.dp)
                            ) {
                                BasicText(
                                    "$prefix「$actionName」${t("以套用變更")}",
                                    style = ts(13, true).copy(color = amberColor),
                                )
                            }
                        }
                    }
                }
            }

            // 2. Trigger Time Section (Clock Dialog + Quick Presets)
            item("section-time-label") {
                BasicText(t("觸發時間"), Modifier.padding(horizontal = 6.dp, vertical = 2.dp), style = sectionLabelStyle)
            }
            item("section-time-card") {
                NativeComponentCard(uiStyle, cardColor, controlInk, backdrop = backdrop, miuixRadius = cardRadius) {
                    Column(Modifier.fillMaxWidth().graphicsLayer { alpha=formAlpha }.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                        Row(
                            Modifier
                                .fillMaxWidth()
                                .clip(RoundedCornerShape(14.dp))
                                .clickable(enabled = enabled && !saving, role = Role.Button) { showClockDialog = true }
                                .padding(vertical = 2.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                BasicText(t("每日備份時間"), style = ts(16, true))
                                BasicText(t("點擊開啟時鐘錶盤設定 24 小時制觸發時間"), style = ts(12).copy(color = mutedInk))
                            }
                            Row(
                                Modifier
                                    .clip(RoundedCornerShape(14.dp))
                                    .background(primaryColor.copy(alpha = if (isDark) 0.18f else 0.11f))
                                    .border(1.dp, primaryColor.copy(alpha = 0.30f), RoundedCornerShape(14.dp))
                                    .padding(horizontal = 14.dp, vertical = 8.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                Icon(Icons.Filled.Schedule, null, Modifier.size(18.dp), tint = primaryColor)
                                BasicText(time, style = ts(18, true).copy(color = primaryColor, fontFeatureSettings = "tnum"))
                            }
                        }
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            for (preset in listOf("02:00", "03:00", "04:00", "23:00")) {
                                val selected = time == preset
                                Box(
                                    Modifier
                                        .weight(1f)
                                        .clip(RoundedCornerShape(999.dp))
                                        .background(if (selected) primaryColor.copy(alpha = 0.18f) else fieldColor)
                                        .then(
                                            if (selected) Modifier.border(
                                                width = 1.dp,
                                                color = primaryColor.copy(alpha = 0.45f),
                                                shape = RoundedCornerShape(999.dp),
                                            ) else Modifier
                                        )
                                        .clickable(enabled = enabled && !saving, role = Role.Button) {
                                            if (time != preset) {
                                                tickHaptic()
                                                time = preset
                                            }
                                        }
                                        .padding(vertical = 7.dp),
                                    contentAlignment = Alignment.Center,
                                ) {
                                    BasicText(
                                        preset,
                                        style = ts(12, selected).copy(
                                            color = if (selected) primaryColor else mutedInk,
                                            fontFeatureSettings = "tnum",
                                        ),
                                    )
                                }
                            }
                        }
                    }
                }
            }

            // 3. Execution Conditions Section
            item("section-cond-label") {
                BasicText(t("執行條件"), Modifier.padding(horizontal = 6.dp, vertical = 2.dp), style = sectionLabelStyle)
            }
            item("section-cond-card") {
                NativeComponentCard(uiStyle, cardColor, controlInk, backdrop = backdrop, miuixRadius = cardRadius) {
                    Column(Modifier.fillMaxWidth().graphicsLayer { alpha=formAlpha }) {
                        Box(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 4.dp)) {
                            NativeSwitchPreference(
                                title = t("僅充電時執行"),
                                summary = t("未連接充電器時自動略過本次排程，避免離電耗電"),
                                checked = chargeOnly,
                                text = controlInk,
                                accent = primaryColor,
                                style = ts(16),
                                enabled = enabled && !saving,
                            ) { chargeOnly = it }
                        }
                        Box(Modifier.fillMaxWidth().padding(horizontal = 16.dp).height(1.dp).background(controlInk.copy(alpha = 0.08f)))
                        Box(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 4.dp)) {
                            NativeSwitchPreference(
                                title = t("亮屏或通話時延後"),
                                summary = t("觸發時若正在亮屏使用或通話中，每 15 分鐘延後重試（最多 2 小時）"),
                                checked = deferActive,
                                text = controlInk,
                                accent = primaryColor,
                                style = ts(16),
                                enabled = enabled && !saving,
                            ) { deferActive = it }
                        }
                        Box(Modifier.fillMaxWidth().padding(horizontal = 16.dp).height(1.dp).background(controlInk.copy(alpha = 0.08f)))
                        Column(Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween) {
                                Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                    BasicText(t("最低電量門檻"), style = ts(16, true))
                                    BasicText(t("剩餘電量必須高於此百分比才會開始備份"), style = ts(12).copy(color = mutedInk))
                                }
                                BasicText(
                                    "> $minBattery%",
                                    style = ts(15, true).copy(color = primaryColor, fontFeatureSettings = "tnum"),
                                )
                            }
                            Slider(
                                value = minBattery.coerceIn(0, 95).toFloat(),
                                onValueChange = {
                                    val next = (it / 5f).roundToInt().coerceIn(0, 19) * 5
                                    if (next != minBattery) {
                                        tickHaptic()
                                        minBattery = next
                                    }
                                },
                                valueRange = 0f..95f,
                                enabled = enabled && !saving,
                                colors = SliderDefaults.colors(
                                    thumbColor = primaryColor,
                                    activeTrackColor = primaryColor,
                                    inactiveTrackColor = fieldColor,
                                    disabledThumbColor = primaryColor.copy(alpha = 0.55f),
                                    disabledActiveTrackColor = primaryColor.copy(alpha = 0.45f),
                                    disabledInactiveTrackColor = fieldColor,
                                ),
                            )
                        }
                    }
                }
            }

            // 4. Backup Scope Section
            item("section-items-label") {
                BasicText(t("備份內容"), Modifier.padding(horizontal = 6.dp, vertical = 2.dp), style = sectionLabelStyle)
            }
            item("section-items-card") {
                val extrasLabel = remember(extras, ctx) { formatScheduleExtras(ctx, extras) }
                val itemsSub = when {
                    !hasList -> t("尚未設定備份清單，點此開啟應用選擇器")
                    appCount > 0 && extrasLabel.isNotEmpty() -> "${t("已選")} $appCount ${t("個應用")} · ${t("含")} $extrasLabel"
                    appCount > 0 -> "${t("已選")} $appCount ${t("個應用")}"
                    extrasLabel.isNotEmpty() -> "${t("已選")} $extrasLabel"
                    else -> t("清單中尚未勾選任何應用或附加資料")
                }
                val importSub = when {
                    !hasMainList -> t("尚未建立一般備份清單")
                    mainListCount > 0 -> "${t("直接複製一般備份的清單")}（${t("已選")} $mainListCount ${t("個應用")}）${t("與附加資料")}"
                    else -> t("一般備份清單目前尚未勾選應用，點擊仍可複製設定")
                }
                NativeComponentCard(uiStyle, cardColor, controlInk, backdrop = backdrop, miuixRadius = cardRadius) {
                    Column(Modifier.fillMaxWidth()) {
                        Row(
                            Modifier
                                .fillMaxWidth()
                                .clickable(enabled = !saving, role = Role.Button) { dispatch.invoke("schedule:pick:${formPayload()}", epoch) }
                                .padding(horizontal = 16.dp, vertical = 15.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            CompositionLocalProvider(LocalNativeSettingIcon provides "action-app") {
                                NativeSettingIcon(enabled = !saving, badgeSize = 38.dp, iconSize = 20.dp)
                            }
                            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                                    BasicText(t("選擇排程備份清單"), style = ts(16, true))
                                    if (unsavedList) {
                                        Box(
                                            Modifier
                                                .clip(RoundedCornerShape(999.dp))
                                                .background(amberColor.copy(alpha = 0.16f))
                                                .padding(horizontal = 7.dp, vertical = 2.dp)
                                        ) {
                                            BasicText(t("未儲存"), style = ts(11, true).copy(color = amberColor))
                                        }
                                    }
                                }
                                BasicText(itemsSub, style = ts(12).copy(color = if (!hasList && enabled) amberColor else mutedInk))
                            }
                            Icon(Icons.Filled.ChevronRight, null, Modifier.size(20.dp), tint = mutedInk)
                        }
                        Box(Modifier.fillMaxWidth().padding(horizontal = 16.dp).height(1.dp).background(controlInk.copy(alpha = 0.08f)))
                        Row(
                            Modifier
                                .fillMaxWidth()
                                .alpha(if (hasMainList) 1f else 0.45f)
                                .clickable(enabled = hasMainList && !saving, role = Role.Button) {
                                    dispatch.invoke("schedule:import:${formPayload()}", epoch)
                                }
                                .padding(horizontal = 16.dp, vertical = 14.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            CompositionLocalProvider(LocalNativeSettingIcon provides "download-restore") {
                                NativeSettingIcon(enabled = hasMainList && !saving, badgeSize = 38.dp, iconSize = 20.dp)
                            }
                            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                BasicText(t("匯入現有備份清單"), style = ts(15, true))
                                BasicText(importSub, style = ts(12).copy(color = mutedInk))
                            }
                            Icon(Icons.Filled.ChevronRight, null, Modifier.size(20.dp), tint = mutedInk)
                        }
                    }
                }
            }
        }

        // Docked Bottom Footer
        Row(
            Modifier
                .fillMaxWidth()
                .windowInsetsPadding(WindowInsets.navigationBars.only(WindowInsetsSides.Bottom))
                .padding(horizontal = nativeListSideMargin, vertical = 12.dp),
            horizontalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            NativeDialogButton(
                label = t("返回"),
                style = uiStyle,
                foreground = controlInk,
                background = fieldColor,
                textStyle = ts(16, true),
                enabled = !saving,
                modifier = Modifier.weight(1f),
                centered = true,
            ) { dispatch.invoke("schedule:back", epoch) }

            val saveLabel = when {
                saving -> t("正在儲存…")
                enabled -> t("儲存排程")
                else -> t("儲存並停用")
            }
            NativeDialogButton(
                label = saveLabel,
                style = uiStyle,
                foreground = controlInk,
                background = primaryColor.copy(alpha = 0.28f),
                textStyle = ts(16, true),
                enabled = !saving && (!enabled || hasList),
                modifier = Modifier.weight(1.5f),
                centered = true,
                primary = true,
            ) {
                tickHaptic()
                dispatch.invoke("schedule:save:${formPayload()}", epoch)
            }
        }
    }

    // Google Clock-style Material 3 TimePicker Dialog (circular clock dial + keyboard toggle)
    if (showClockDialog) {
        val (initH, initM) = remember(time) { parseHourMinute(time) }
        val use24Hour = remember(ctx) { android.text.format.DateFormat.is24HourFormat(ctx) }
        val pickerState = rememberTimePickerState(
            initialHour = initH,
            initialMinute = initM,
            is24Hour = use24Hour,
        )
        var keyboardMode by remember { mutableStateOf(false) }
        val dialogBg = if (material) MaterialTheme.colorScheme.surfaceContainerHigh else if (isDark) Color(0xFF1F232A) else Color(0xFFFDFEFF)

        Dialog(
            onDismissRequest = { showClockDialog = false },
            properties = DialogProperties(usePlatformDefaultWidth = false),
        ) {
            Column(
                Modifier
                    .padding(horizontal = 24.dp)
                    .widthIn(min = 310.dp, max = 380.dp)
                    .clip(RoundedCornerShape(28.dp))
                    .background(dialogBg)
                    .padding(start = 24.dp, end = 24.dp, top = 22.dp, bottom = 16.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                BasicText(
                    t("選取時間"),
                    Modifier.fillMaxWidth().padding(bottom = 18.dp),
                    style = ts(14, true).copy(color = mutedInk),
                )
                val clockScheme = if (material) {
                    MaterialTheme.colorScheme
                } else if (isDark) {
                    androidx.compose.material3.darkColorScheme(
                        primary = primaryColor,
                        onPrimary = Color.White,
                        primaryContainer = primaryColor.copy(alpha = 0.26f),
                        onPrimaryContainer = Color(0xFFD8E6FF),
                        surface = dialogBg,
                        onSurface = controlInk,
                        surfaceContainerHighest = Color(0xFF2B313B),
                        onSurfaceVariant = mutedInk,
                    )
                } else {
                    androidx.compose.material3.lightColorScheme(
                        primary = primaryColor,
                        onPrimary = Color.White,
                        primaryContainer = primaryColor.copy(alpha = 0.16f),
                        onPrimaryContainer = primaryColor,
                        surface = dialogBg,
                        onSurface = controlInk,
                        surfaceContainerHighest = Color(0xFFEEF2F8),
                        onSurfaceVariant = mutedInk,
                    )
                }
                MaterialTheme(colorScheme = clockScheme) {
                    if (keyboardMode) {
                        TimeInput(state = pickerState)
                    } else {
                        TimePicker(state = pickerState)
                    }
                }
                Spacer(Modifier.height(12.dp))
                Row(
                    Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    IconButton(onClick = { keyboardMode = !keyboardMode }) {
                        Icon(
                            imageVector = if (keyboardMode) Icons.Filled.Schedule else Icons.Filled.Keyboard,
                            contentDescription = t(if (keyboardMode) "切換時鐘錶盤" else "切換鍵盤輸入"),
                            tint = mutedInk,
                        )
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Box(
                            Modifier
                                .clip(CircleShape)
                                .clickable(role = Role.Button) { showClockDialog = false }
                                .padding(horizontal = 16.dp, vertical = 10.dp),
                        ) {
                            BasicText(t("取消"), style = ts(14, true).copy(color = mutedInk))
                        }
                        Box(
                            Modifier
                                .clip(CircleShape)
                                .background(primaryColor.copy(alpha = if (isDark) 0.22f else 0.13f))
                                .clickable(role = Role.Button) {
                                    time = formatHourMinute(pickerState.hour, pickerState.minute)
                                    showClockDialog = false
                                }
                                .padding(horizontal = 18.dp, vertical = 10.dp),
                        ) {
                            BasicText(t("確定"), style = ts(14, true).copy(color = primaryColor))
                        }
                    }
                }
            }
        }
    }
}
