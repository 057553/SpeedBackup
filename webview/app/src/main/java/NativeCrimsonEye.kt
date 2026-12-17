package io.github.yawasau.speedbackup.webview

import android.graphics.Paint
import android.graphics.Typeface
import androidx.compose.foundation.Canvas
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.nativeCanvas
import androidx.compose.ui.input.pointer.PointerEventPass
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import kotlinx.coroutines.isActive
import kotlin.math.*

// Keep Classic centered in landscape. In portrait, anchor above the middle
// and map touch to that same optical center, including in split-screen.
internal fun eyeCenterY(width: Float, height: Float): Float =
    .5f - .12f * ((height - width) / width.coerceAtLeast(1f)).coerceIn(0f, 1f)

/** The observer never consumes or delays the UI's input. */
internal class CrimsonGaze {
    var touch: Offset? = null
    var tap: Offset? = null
}

internal fun Modifier.crimsonTracking(gaze: CrimsonGaze?) =
    if (gaze == null) this else pointerInput(gaze) {
        try {
            awaitPointerEventScope {
                while (true) {
                    val event = awaitPointerEvent(PointerEventPass.Initial)
                    val p = event.changes.firstOrNull { it.pressed }
                    if (p == null || size.width <= 0 || size.height <= 0) {
                        gaze.touch = null
                        continue
                    }
                    val cy = eyeCenterY(size.width.toFloat(), size.height.toFloat())
                    val dy = p.position.y / size.height - cy
                    val point = Offset(p.position.x / size.width * 2f - 1f,
                        dy / (if (dy < 0f) cy else 1f - cy))
                    gaze.touch = point
                    if (!p.previousPressed) gaze.tap = point
                }
            }
        } finally { gaze.touch = null }
    }

@Composable
internal fun CrimsonFallback(modifier: Modifier, gaze: CrimsonGaze?, active: Boolean) {
    val resources = LocalContext.current.resources
    val eye = remember(resources) {
        val texture = resources.openRawResource(R.raw.crimson_iris).bufferedReader().use { it.readLines() }
        CrimsonField(texture)
    }
    val tick = remember { mutableIntStateOf(0) }
    LaunchedEffect(eye, active, gaze) {
        if (!active || gaze == null) return@LaunchedEffect
        var last = withFrameNanos { it }
        while (isActive) withFrameNanos { now ->
            val delta = now - last
            if (delta >= 32_000_000L || gaze.tap != null) {
                eye.advance(min(delta * 1e-9f, .08f), gaze.touch, gaze.tap)
                gaze.tap = null
                tick.intValue++
                last = now
            }
        }
    }
    Canvas(modifier) {
        tick.intValue
        drawRect(Color(0xff040304))
        val scale = min(size.width * .5f, size.height * .72f)
        if (scale <= 0f) return@Canvas
        val canvas = drawContext.canvas.nativeCanvas
        val save = canvas.save()
        try {
            canvas.translate(size.width * .5f, size.height * eyeCenterY(size.width, size.height))
            canvas.scale(scale, scale)
            eye.draw(canvas, active)
        } finally { canvas.restoreToCount(save) }
    }
}

private class CrimsonField(texture: List<String>) {
    private val atlas = Array(129) { y -> IntArray(129) { x -> texture[y][x].digitToInt(16) } }
    private val palette = intArrayOf(0xff390913.toInt(), 0xff880b22.toInt(), 0xffeb173a.toInt(),
        0xff423e44.toInt(), 0xff827a80.toInt(), 0xffc6bec1.toInt(), 0xfffff7f5.toInt())
    private val paint = Paint(Paint.ANTI_ALIAS_FLAG or Paint.SUBPIXEL_TEXT_FLAG).apply {
        typeface = Typeface.create(Typeface.MONOSPACE, Typeface.BOLD)
        textSize = 32f
    }
    private val pitch = paint.measureText("M")
    private val glyphs = " .,:;!i/|()txvcz0QLCOZmwq#%MW@"
    private val rows = Array(palette.size) { CharArray(181) }
    private val grain = FloatArray(181*75) { index ->
        val h = index * 0x45d9f3b
        (((h xor (h ushr 16)) * 0x45d9f3b) ushr 16) / 65535f
    }
    private var time = 0f
    private var age = 2f
    private var focus = Offset.Zero
    private var gazeX = 0f
    private var gazeY = 0f

    fun advance(dt: Float, pointer: Offset?, tap: Offset?) {
        time = (time + dt) % 120f
        age += dt
        if (tap != null) {
            focus = tap
            age = 0f
        }
        val target = pointer ?: focus.takeIf { age < 1.15f }
        val x = target?.x ?: (.55f * sin(time * .83f) + .26f * sin(time * 1.91f))
        val y = target?.y ?: .62f * sin(time * 1.24f)
        val follow = 1f - exp(-dt * 13f)
        gazeX += (x.coerceIn(-1f, 1f) * .24f - gazeX) * follow
        gazeY += (y.coerceIn(-1f, 1f) * .125f - gazeY) * follow
    }

    fun draw(canvas: android.graphics.Canvas, animated: Boolean) {
        val t = if (animated) time else 0f
        val dx = if (animated) gazeX else 0f
        val dy = if (animated) gazeY else 0f
        val phase = if (!animated) 1f else if (age < 1.15f) age else (t + 1.4f) % 5.8f
        val open = crimsonOpening(phase)
        val pupil = .194f + .016f * sin(2.1f * t) + .009f * sin(3.6f * t)
        val step = 1f / 90f
        val factor = step / pitch
        canvas.scale(factor, factor)
        for (j in -37..37) {
            for (row in rows) row.fill(' ')
            val y = j * step * 1.63f
            var used = 0
            for (i in -90..90) {
                val x = i * step
                val arch = max(0f, 1f - x*x*1.57f)
                val line = .06f*x + .075f*(1f-open)*arch
                val edge = .32f * arch * open - abs(y-line)
                val n = grain[(j+37)*181+i+90]
                val u = (x-dx)*(1f+abs(dx)*.24f)
                val v = y-dy
                val r2 = u*u+v*v
                val level: Int
                val intensity: Float
                if (edge <= 0f || open < .025f) {
                    // Patchy engraved highlights on the lower lid and brow.
                    val ridge = max(0f, 1f-abs(-edge-.097f-.024f*sin(14f*x))*11f)
                    val cheek = max(0f, 1f-15f*(x+.78f)*(x+.78f)-48f*(y-.43f)*(y-.43f))
                    val brow = max(0f, 1f-24f*(x-.64f)*(x-.64f)-38f*(y+.22f)*(y+.22f))
                    val light = (.4f*ridge+.86f*cheek+.55f*brow)*min(1f,(.68f-abs(y))*7f)
                    if (-edge<.037f || n+light < .98f || abs(x)<.3f && open<.1f) continue
                    level = if (light>.56f) 5 else if (light>.32f) 3 else 0
                    intensity = light*.85f+n*.18f
                } else {
                    val shade = min(1f,edge*16f)*min(1f,arch*2.6f)
                    val a = u+.092f+dx*.36f
                    val b = v+.072f+dy*.44f
                    val spark = a*a+b*b
                    when {
                        spark<.00155f || (u-.067f)*(u-.067f)+(v-.095f)*(v-.095f)<.00032f -> {
                            level=6
                            intensity=shade*(1f-min(.001f,spark)*490f)
                        }
                        r2 < pupil*pupil -> continue
                        r2 < .432f*.432f -> {
                            val fiber = atlas[(64+v*148).roundToInt()][(64+u*148).roundToInt()]
                            val radius = (sqrt(r2)-pupil)/(.432f-pupil)
                            val red = fiber/15f-radius*.62f
                            level = when {
                                red>.50f -> 2
                                red>.215f -> 1
                                fiber<4 -> 4
                                else -> 5
                            }
                            intensity=shade*(.53f+.023f*fiber+.19f*n)
                        }
                        r2<.45f*.45f -> continue
                        else -> {
                            intensity = (.68f-abs(x)*.5f+n*.32f)*shade
                            level = if (n>.86f) 1 else if (intensity>.54f) 4 else 3
                        }
                    }
                }
                if (intensity < .08f) continue
                rows[level][i+90] = glyphs[(intensity*glyphs.lastIndex).toInt().coerceIn(1,glyphs.lastIndex)]
                used = used or (1 shl level)
            }
            for (k in rows.indices) if (used and (1 shl k) != 0) {
                paint.color = palette[k]
                canvas.drawText(rows[k], 0, 181, -90.5f*pitch, y/factor+11f, paint)
            }
        }
    }
}

// Fast close, a short fully closed phase, then a softer reopening.
internal fun crimsonOpening(seconds: Float): Float {
    val x = if (seconds < .09f) 1f-seconds/.09f else ((seconds-.125f)/.185f).coerceIn(0f,1f)
    return x*x*(3f-2f*x)
}
