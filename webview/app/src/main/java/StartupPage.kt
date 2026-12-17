package io.github.yawasau.speedbackup.webview

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.snap
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicText
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlin.math.roundToInt
import org.json.JSONObject

internal data class SplashIconBounds(val x: Int, val y: Int, val width: Int, val height: Int)

/** Offline startup UI uses the same selected theme as the working app. */
@Composable internal fun StartupPage(
    details: String, busy: Boolean, canShare: Boolean, confirmRecovery: Boolean,
    splashBounds: SplashIconBounds?,
    retry: () -> Unit, prepareRecovery: () -> Unit, share: () -> Unit,
    dismissRecovery: () -> Unit, recover: () -> Unit
) {
    val context = LocalContext.current
    val configuration = LocalConfiguration.current
    val model = remember(context, configuration) { NativeAppearance(context).run { loadLocal(); apply(JSONObject()) } }
    val language = model.getString("uiLanguage")
    fun tr(text: String) = NativeCatalog.get(context).text(text, language)
    fun color(key: String) = Color(model.getLong(key).toInt())
    val density = LocalDensity.current
    val scale = model.optDouble("scale", 1.0).toFloat().coerceIn(.7f, 1.5f)
    val reducedMotion = model.optBoolean("reducedMotion")
    val dark = model.optBoolean("controlDark", true)
    var expanded by remember { mutableStateOf(false) }
    var entered by remember { mutableStateOf(reducedMotion) }
    var boundsTimedOut by remember { mutableStateOf(android.os.Build.VERSION.SDK_INT < 31) }
    LaunchedEffect(splashBounds) {
        if (splashBounds != null) {
            boundsTimedOut = true
            entered = true
        } else if (!boundsTimedOut) {
            kotlinx.coroutines.delay(180)
            boundsTimedOut = true
            entered = true
        }
    }
    val ready = splashBounds != null || boundsTimedOut
    val conflict = details.contains("目前工作使用其他後端版本")
    val opening = details.contains("後端已啟動")
    val ending = busy && details.contains("正在結束")
    LaunchedEffect(busy) { if (busy) expanded = false }

    NativeAppTheme(model) {
        CompositionLocalProvider(LocalDensity provides Density(density.density, density.fontScale * scale)) {
            val bg = color("background")
            val ink = color("controlForeground")
            val muted = color("controlMuted")
            val card = color("cardColor")
            val accent = color("accent")
            val style = model.getString("uiStyle")
            val button = nativeTextStyle(ink, 16.sp, FontWeight.Medium)

            val statusAccent = when {
                busy -> Color(0xFF38BDF8)
                conflict -> Color(0xFFF59E0B)
                opening -> accent
                else -> Color(0xFFEF4444)
            }
            val dotColor = if (dark) Color(0xFFC6F432) else Color(0xFF16A34A)
            val headline = when {
                ending -> tr("正在結束舊工作")
                busy -> "SpeedBackup"
                conflict -> tr("偵測到舊版背景工作")
                opening -> tr("正在開啟")
                else -> tr("暫時無法啟動")
            }
            val statusPillText = when {
                ending -> tr("等待背景清理完成…")
                details.contains("正在開啟") -> tr("正在連接背景服務…")
                else -> tr("正在確認工作狀態…")
            }
            val summary = when {
                conflict -> tr("舊版本的工作仍在背景執行，結束後即可安全開啟新版。")
                opening -> tr("若首頁尚未顯示，請解鎖裝置後重試。")
                else -> tr("請重試；若仍無法開啟，可分享診斷協助排查。")
            }

            val infinite = rememberInfiniteTransition(label = "startup")
            val ringAngle by if (busy && !reducedMotion) {
                infinite.animateFloat(
                    initialValue = 0f, targetValue = 360f,
                    animationSpec = infiniteRepeatable(tween(1300, easing = LinearEasing), RepeatMode.Restart),
                    label = "ring"
                )
            } else remember { mutableFloatStateOf(0f) }
            val dotAlpha by if (busy && !reducedMotion) {
                infinite.animateFloat(
                    initialValue = 0.35f, targetValue = 1f,
                    animationSpec = infiniteRepeatable(tween(850, easing = FastOutSlowInEasing), RepeatMode.Reverse),
                    label = "dot"
                )
            } else remember { mutableFloatStateOf(1f) }

            val haloBrush = remember(dark) {
                Brush.sweepGradient(
                    0.0f to Color.Transparent,
                    0.62f to Color.Transparent,
                    0.82f to Color(0xFF38BDF8).copy(alpha = if (dark) 0.28f else 0.20f),
                    0.96f to Color(0xFFC6F432).copy(alpha = if (dark) 0.44f else 0.34f),
                    1.0f to Color.Transparent
                )
            }
            val ringBrush = remember(dark) {
                Brush.sweepGradient(
                    0.0f to Color.Transparent,
                    0.56f to Color.Transparent,
                    0.78f to Color(0xFF38BDF8).copy(alpha = if (dark) 0.65f else 0.55f),
                    0.95f to if (dark) Color(0xFFC6F432) else Color(0xFF65A30D),
                    1.0f to Color.Transparent
                )
            }

            // Full-screen root with NO safeDrawingPadding so (0, 0) matches SplashScreen window coordinates 1:1.
            BoxWithConstraints(Modifier.fillMaxSize().background(bg)) {
                if (!ready) return@BoxWithConstraints
                val fullW = constraints.maxWidth.toFloat()
                val fullH = constraints.maxHeight.toFloat()
                val defaultIconPx = with(density) { 160.dp.toPx() }
                val iconW = splashBounds?.width?.toFloat() ?: defaultIconPx
                val iconH = splashBounds?.height?.toFloat() ?: defaultIconPx
                val iconX = splashBounds?.x?.toFloat() ?: ((fullW - iconW) / 2f)
                val iconY = splashBounds?.y?.toFloat() ?: ((fullH - iconH) / 2f)

                // Zero displacement during busy loading; lift smoothly only if conflict/error actions appear.
                val targetLift = if (busy) 0f else minOf(fullH * 0.16f, with(density) { 128.dp.toPx() })
                val liftPx by animateFloatAsState(
                    targetValue = targetLift,
                    animationSpec = if (reducedMotion) snap() else tween(320, easing = FastOutSlowInEasing),
                    label = "lift"
                )

                val centerX = iconX + iconW / 2f
                val restingY = iconY + iconH / 2f
                val ringDiameterPx = minOf(iconW, iconH) * 1.14f
                val ringRadiusPx = ringDiameterPx / 2f
                val haloStrokePx = with(density) { 9.dp.toPx() }
                val ringStagePx = ringDiameterPx + haloStrokePx
                val ringStageDp = with(density) { ringStagePx.toDp() }

                // 1. Soft ambient radial glow centered on the SplashScreen icon center.
                Canvas(Modifier.fillMaxSize()) {
                    val glowRadius = size.minDimension * 0.54f
                    val center = Offset(centerX, restingY - liftPx)
                    drawCircle(
                        brush = Brush.radialGradient(
                            colors = listOf(statusAccent.copy(alpha = if (dark) 0.22f else 0.14f), Color.Transparent),
                            center = center,
                            radius = glowRadius
                        ),
                        radius = glowRadius,
                        center = center
                    )
                }

                // 2. Orbital halo strictly centered on (centerX, centerY) so sweepGradient uses exact ring center.
                Canvas(
                    Modifier
                        .offset {
                            IntOffset(
                                (centerX - ringStagePx / 2f).roundToInt(),
                                (restingY - liftPx - ringStagePx / 2f).roundToInt()
                            )
                        }
                        .size(ringStageDp)
                ) {
                    val ringStroke = 3.2.dp.toPx()
                    val trackStroke = 1.5.dp.toPx()
                    drawCircle(
                        color = if (dark) Color(0xFF94A3B8).copy(alpha = 0.16f) else Color(0xFF0F172A).copy(alpha = 0.10f),
                        radius = ringRadiusPx,
                        style = Stroke(trackStroke)
                    )
                    if (busy && !reducedMotion) {
                        rotate(ringAngle) {
                            drawCircle(brush = haloBrush, radius = ringRadiusPx, style = Stroke(haloStrokePx))
                            drawCircle(brush = ringBrush, radius = ringRadiusPx, style = Stroke(ringStroke))
                        }
                    } else {
                        drawCircle(
                            color = statusAccent.copy(alpha = 0.48f),
                            radius = ringRadiusPx,
                            style = Stroke(ringStroke)
                        )
                    }
                }

                // 2. Sub-pixel-locked NAS icon matching splashView.iconView exact bounds & 108dp viewport.
                val iconWDp = with(density) { iconW.toDp() }
                val iconHDp = with(density) { iconH.toDp() }
                Box(
                    Modifier
                        .offset { IntOffset(iconX.roundToInt(), (iconY - liftPx).roundToInt()) }
                        .size(iconWDp, iconHDp),
                    contentAlignment = Alignment.Center
                ) {
                    Image(
                        painter = painterResource(R.drawable.ic_startup_nas),
                        contentDescription = "SpeedBackup",
                        contentScale = ContentScale.Fit,
                        modifier = Modifier.fillMaxSize()
                    )
                    if (!busy && !opening) {
                        val badgeOffset = with(density) { (ringRadiusPx * 0.66f).toDp() }
                        Box(
                            Modifier
                                .offset(x = badgeOffset, y = badgeOffset)
                                .size(30.dp)
                                .clip(CircleShape)
                                .background(statusAccent)
                                .border(2.5.dp, bg, CircleShape),
                            contentAlignment = Alignment.Center
                        ) {
                            BasicText(
                                if (conflict) "!" else "×",
                                style = nativeTextStyle(Color.White, 15.sp, FontWeight.Bold)
                            )
                        }
                    }
                }

                // 3. Single title + single status pill strictly BELOW the locked orbital ring.
                val textOffset = ringRadiusPx + with(density) { 22.dp.toPx() }
                Box(
                    Modifier
                        .fillMaxWidth()
                        .offset { IntOffset(0, (restingY - liftPx + textOffset).roundToInt()) }
                        .padding(horizontal = 24.dp),
                    contentAlignment = Alignment.TopCenter
                ) {
                    AnimatedVisibility(
                        visible = entered,
                        enter = fadeIn(tween(260)) + slideInVertically(tween(260)) { it / 4 },
                        exit = fadeOut(tween(150))
                    ) {
                        Column(
                            Modifier.widthIn(max = 320.dp),
                            horizontalAlignment = Alignment.CenterHorizontally
                        ) {
                            BasicText(
                                headline,
                                style = nativeTextStyle(ink, 23.sp, FontWeight.SemiBold).copy(textAlign = TextAlign.Center)
                            )
                            Spacer(Modifier.height(14.dp))
                            if (busy) {
                                val pillBg = if (dark) Color.White.copy(alpha = 0.06f) else Color.Black.copy(alpha = 0.045f)
                                val pillBorder = if (dark) Color.White.copy(alpha = 0.09f) else Color.Black.copy(alpha = 0.07f)
                                Row(
                                    Modifier.clip(CircleShape).background(pillBg).border(1.dp, pillBorder, CircleShape)
                                        .padding(horizontal = 14.dp, vertical = 7.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                                ) {
                                    Box(Modifier.size(7.dp).clip(CircleShape).background(dotColor.copy(alpha = dotAlpha)))
                                    BasicText(statusPillText, style = nativeTextStyle(muted, 13.sp, FontWeight.Medium))
                                }
                            } else {
                                BasicText(
                                    summary,
                                    style = nativeTextStyle(muted, 14.5.sp).copy(textAlign = TextAlign.Center)
                                )
                            }
                        }
                    }
                }

                // 4. Bottom action area: completely absent during normal loading (busy == true).
                Box(
                    Modifier
                        .align(Alignment.BottomCenter)
                        .fillMaxWidth()
                        .safeDrawingPadding()
                        .padding(horizontal = 24.dp, vertical = 20.dp),
                    contentAlignment = Alignment.BottomCenter
                ) {
                    AnimatedVisibility(
                        visible = !busy,
                        enter = fadeIn(tween(240)) + slideInVertically(tween(240)) { it / 3 },
                        exit = fadeOut(tween(150))
                    ) {
                        Column(
                            Modifier.widthIn(max = 460.dp).fillMaxWidth(),
                            horizontalAlignment = Alignment.CenterHorizontally
                        ) {
                            if (conflict) {
                                NativeDialogButton(
                                    tr("結束舊工作並開啟新版"), style, ink, card, button,
                                    enabled = true, modifier = Modifier.fillMaxWidth(), primary = true, onClick = prepareRecovery
                                )
                                Spacer(Modifier.height(10.dp))
                            }
                            NativeDialogButton(
                                tr("重試啟動"), style, ink, card, button,
                                enabled = true, modifier = Modifier.fillMaxWidth(), primary = !conflict, onClick = retry
                            )
                            if (canShare) {
                                Spacer(Modifier.height(10.dp))
                                NativeDialogButton(
                                    tr("分享啟動診斷"), style, ink, card, button,
                                    modifier = Modifier.fillMaxWidth(), onClick = share
                                )
                            }
                            Spacer(Modifier.height(12.dp))
                            Box(
                                Modifier.clip(RoundedCornerShape(10.dp))
                                    .clickable(role = Role.Button) { expanded = !expanded }
                                    .padding(horizontal = 14.dp, vertical = 8.dp)
                            ) {
                                BasicText(
                                    tr(if (expanded) "收起詳細資訊 ▴" else "查看詳細資訊 ▾"),
                                    style = nativeTextStyle(muted.copy(alpha = 0.78f), 13.sp, FontWeight.Medium)
                                )
                            }
                            if (expanded) {
                                Spacer(Modifier.height(8.dp))
                                NativeComponentCard(style, card, ink) {
                                    SelectionContainer {
                                        BasicText(
                                            details,
                                            Modifier.fillMaxWidth().heightIn(max = 160.dp)
                                                .verticalScroll(rememberScrollState()).padding(14.dp),
                                            style = nativeTextStyle(muted, 12.sp).copy(fontFamily = FontFamily.Monospace)
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }

            NativeComponentDialog(confirmRecovery, style, card, ink, dismissRecovery, {}, dismissible = !busy) {
                CompositionLocalProvider(LocalDensity provides Density(density.density, density.fontScale * scale)) {
                    Column(
                        Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(24.dp),
                        verticalArrangement = Arrangement.spacedBy(16.dp)
                    ) {
                        BasicText(tr("結束舊工作？"), style = nativeTextStyle(ink, 24.sp, FontWeight.SemiBold))
                        BasicText(tr("尚未提交的選擇將取消，進行中的備份或還原也會中止。"), style = nativeTextStyle(ink, 16.sp))
                        BasicText(tr("先等待正常清理；20 秒後仍未結束才強制停止，完成後開啟新版。"), style = nativeTextStyle(muted, 14.sp))
                        NativeDialogButton(
                            tr("結束並開啟新版"), style, ink, card, button,
                            enabled = !busy, modifier = Modifier.fillMaxWidth(), primary = true, onClick = recover
                        )
                        NativeDialogButton(
                            tr("取消"), style, ink, card, button,
                            enabled = !busy, modifier = Modifier.fillMaxWidth(), onClick = dismissRecovery
                        )
                    }
                }
            }
        }
    }
}
