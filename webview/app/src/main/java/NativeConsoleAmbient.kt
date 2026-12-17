package io.github.yawasau.speedbackup.webview

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.BlendMode
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathOperation
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.graphics.drawscope.withTransform
import java.util.Calendar
import kotlin.math.PI
import kotlin.math.abs
import kotlin.math.atan2
import kotlin.math.cos
import kotlin.math.hypot
import kotlin.math.pow
import kotlin.math.roundToInt
import kotlin.math.sin

internal enum class ConsoleHoliday(val label: String, val greeting: String) {
    NEW_YEAR("新年快樂", "Happy New Year! 新的一年資料安全無憂 🎆"),
    CNY("新春如意", "新春愉快！資料滿載、萬事順心 🏮"),
    VALENTINE("情人節快樂", "情人節快樂，重要回憶好好備份珍藏 💝"),
    SAKURA_WEEK("春櫻吹雪", "春暖花開，賞櫻季備份愉快 🌸"),
    DRAGON_BOAT("端午安康", "端午安康！系統穩健如龍舟破浪 🎋"),
    MID_AUTUMN("中秋快樂", "月圓人團圓，祝你中秋快樂 🌕"),
    HALLOWEEN("萬聖夜", "Trick or Treat! 不給備份就搗蛋 🎃"),
    CHRISTMAS("聖誕快樂", "Merry Christmas! 祝你備份平安順利 🎄");

    companion object {
        // 2025-2035 Lunar New Year Day 1 (YYYY, MM 1-based, DD)
        private val CNY_DATES = arrayOf(
            intArrayOf(2025, 1, 29), intArrayOf(2026, 2, 17), intArrayOf(2027, 2, 6),
            intArrayOf(2028, 1, 26), intArrayOf(2029, 2, 13), intArrayOf(2030, 2, 3),
            intArrayOf(2031, 1, 23), intArrayOf(2032, 2, 11), intArrayOf(2033, 1, 31),
            intArrayOf(2034, 2, 19), intArrayOf(2035, 2, 8)
        )
        // 2025-2035 Dragon Boat Festival (Lunar 5/5)
        private val DRAGON_DATES = arrayOf(
            intArrayOf(2025, 5, 31), intArrayOf(2026, 6, 19), intArrayOf(2027, 6, 9),
            intArrayOf(2028, 5, 28), intArrayOf(2029, 6, 16), intArrayOf(2030, 6, 5),
            intArrayOf(2031, 6, 24), intArrayOf(2032, 6, 12), intArrayOf(2033, 6, 1),
            intArrayOf(2034, 6, 20), intArrayOf(2035, 6, 10)
        )
        // 2025-2035 Mid-Autumn Festival (Lunar 8/15)
        private val MID_AUTUMN_DATES = arrayOf(
            intArrayOf(2025, 10, 6), intArrayOf(2026, 9, 25), intArrayOf(2027, 9, 15),
            intArrayOf(2028, 10, 3), intArrayOf(2029, 9, 22), intArrayOf(2030, 9, 12),
            intArrayOf(2031, 10, 1), intArrayOf(2032, 9, 19), intArrayOf(2033, 9, 8),
            intArrayOf(2034, 9, 27), intArrayOf(2035, 9, 16)
        )

        private fun dayOfYear(y: Int, m: Int, d: Int): Int {
            val c = Calendar.getInstance()
            c.set(y, m - 1, d, 12, 0, 0)
            return c.get(Calendar.DAY_OF_YEAR)
        }

        private fun withinLunar(table: Array<IntArray>, y: Int, doy: Int, before: Int, after: Int): Boolean {
            val row = table.firstOrNull { it[0] == y } ?: return false
            val target = dayOfYear(row[0], row[1], row[2])
            return doy in (target - before)..(target + after)
        }

        fun detectToday(cal: Calendar = Calendar.getInstance()): ConsoleHoliday? {
            val y = cal.get(Calendar.YEAR)
            val m = cal.get(Calendar.MONTH) + 1
            val d = cal.get(Calendar.DAY_OF_MONTH)
            val doy = cal.get(Calendar.DAY_OF_YEAR)
            return when {
                (m == 12 && d == 31) || (m == 1 && d in 1..2) -> NEW_YEAR
                m == 12 && d in 24..26 -> CHRISTMAS
                m == 2 && d == 14 -> VALENTINE
                m == 4 && d in 1..7 -> SAKURA_WEEK
                (m == 10 && d in 30..31) || (m == 11 && d == 1) -> HALLOWEEN
                withinLunar(CNY_DATES, y, doy, before = 1, after = 5) -> CNY
                withinLunar(DRAGON_DATES, y, doy, before = 1, after = 1) -> DRAGON_BOAT
                withinLunar(MID_AUTUMN_DATES, y, doy, before = 1, after = 1) -> MID_AUTUMN
                else -> null
            }
        }

        fun celebrationYearString(): String {
            val cal = Calendar.getInstance()
            val y = cal.get(Calendar.YEAR)
            val m = cal.get(Calendar.MONTH) + 1
            val d = cal.get(Calendar.DAY_OF_MONTH)
            return (if (m == 12 && d == 31) y + 1 else y).toString()
        }
    }
}

internal val LocalConsoleHoliday = androidx.compose.runtime.compositionLocalOf<ConsoleHoliday?> { null }

internal const val HOLIDAY_AUTO = "auto"
internal const val HOLIDAY_OFF = "off"
internal val LocalHolidayChoice = androidx.compose.runtime.compositionLocalOf { HOLIDAY_AUTO }
internal val LocalChooseHoliday = androidx.compose.runtime.staticCompositionLocalOf<(String) -> Unit> { {} }

internal fun activeHoliday(choice: String, today: ConsoleHoliday?): ConsoleHoliday? =
    if (choice == HOLIDAY_OFF) null else today ?: ConsoleHoliday.entries.firstOrNull { it.name == choice }

internal sealed class ConsoleAmbientMode {
    data object ProgressWeather : ConsoleAmbientMode()
    data class Holiday(val holiday: ConsoleHoliday) : ConsoleAmbientMode()
}

private fun clamp01(v: Float) = v.coerceIn(0f, 1f)
private fun smoothstep(e0: Float, e1: Float, x: Float): Float {
    val t = clamp01((x - e0) / (e1 - e0))
    return t * t * (3f - 2f * t)
}

private data class WeatherParams(
    val sun: Float,
    val sakura: Float,
    val gloom: Float,
    val rain: Float,
    val activeDrops: Int,
    val thunder: Float,
    val sunset: Float,
    val fireflies: Float,
    val night: Float,
    val aurora: Float,
    val snow: Float
)

private fun computeWeather(p: Float): WeatherParams {
    val sun = 1f - smoothstep(10f, 24f, p)
    val sakura = smoothstep(8f, 15f, p) * (1f - smoothstep(21f, 30f, p))
    val gloom = smoothstep(20f, 42f, p) * (1f - smoothstep(47f, 58f, p))
    var rain = 0f
    if (p > 21f && p < 58f) {
        val up1 = smoothstep(21f, 29f, p) * 0.14f // 2..12 sparse drops
        val up2 = smoothstep(29f, 38f, p) * 0.36f // steady drizzle
        val up3 = smoothstep(38f, 45f, p) * 0.50f // full heavy storm
        val down = 1f - smoothstep(47f, 57f, p)   // tapers back down to 0
        rain = (up1 + up2 + up3) * down
    }
    val activeDrops = if (rain < 0.005f) 0 else (rain * 94f).roundToInt().coerceAtLeast(2)
    val thunder = smoothstep(35f, 41f, p) * (1f - smoothstep(47f, 52f, p))
    val sunset = smoothstep(48f, 55f, p) * (1f - smoothstep(61f, 69f, p))
    val fireflies = smoothstep(58f, 64f, p) * (1f - smoothstep(72f, 79f, p))
    val night = smoothstep(68f, 75f, p)
    val aurora = smoothstep(79f, 86f, p) * (1f - smoothstep(93f, 100f, p) * 0.45f)
    val snow = smoothstep(89f, 96f, p)
    return WeatherParams(sun, sakura, gloom, rain, activeDrops, thunder, sunset, fireflies, night, aurora, snow)
}

// ---------------------------------------------------------------------------
// Particle & Physics State
// ---------------------------------------------------------------------------

private class AmbParticle(
    var x: Float, var y: Float, var vx: Float, var vy: Float,
    var size: Float, var alpha: Float, var phase: Float,
    var rot: Float = 0f, var vRot: Float = 0f, var aux: Float = 1f
)

private class BoltState {
    var active = false
    var timer = 1.4f
    var life = 0f
    var maxLife = 0.35f
    var flash = 0f
    val main = mutableListOf<Offset>()
    val branches = mutableListOf<List<Offset>>()
}

// Packed coordinates avoid boxing Offset and shifting the trail on every tick.
private class Trail(capacity: Int) {
    private val points = LongArray(capacity)
    private var start = 0
    var size = 0
        private set
    fun add(point: Offset, limit: Int = points.size) {
        if (size == limit) {
            start = (start + 1) % points.size
            size--
        }
        points[(start + size) % points.size] = point.packedValue
        size++
    }
    operator fun get(index: Int) = Offset(points[(start + index) % points.size])
    fun trace(path: Path, w: Float, h: Float) {
        path.rewind()
        path.moveTo(this[0].x * w, this[0].y * h)
        for (i in 1 until size) path.lineTo(this[i].x * w, this[i].y * h)
    }
}

private class FwRocket(
    var x: Float, var y: Float, var vx: Float, var vy: Float,
    val targetY: Float, val c1: Color, val c2: Color, val kind: String, val mega: Boolean,
    val trail: Trail = Trail(14)
)

private class FwSpark(
    var x: Float, var y: Float, var vx: Float, var vy: Float,
    val color: Color, val size: Float, val willow: Boolean, val sparkle: Boolean,
    val textNode: Boolean = false, val tx: Float = 0f, val ty: Float = 0f,
    val hist: Trail = Trail(13)
)

private class FwBurst(
    val cx: Float, val cy: Float, val haloColor: Color,
    val sparks: MutableList<FwSpark>, var life: Float = 0f, val maxLife: Float, val mega: Boolean
)

private class FwFountain(
    var x: Float, var y: Float, var vx: Float, var vy: Float,
    val color: Color, var life: Float = 0f, val maxLife: Float,
    val hist: Trail = Trail(9)
)

private class SnowPuff(var x: Float, var y: Float, var vx: Float, var vy: Float, var r: Float, var life: Float = 1f)
private class SleighSpark(var x: Float, var y: Float, var s: Float, var life: Float = 1f)

private class SantaStoryState {
    var phase = "idle" // idle, fly, fall, stuck, climb_out, dust_off, walk, place, depart, parachute, meteor, gust
    var lastStory = -1
    var timer = 1.2f
    var x = 0.28f
    var y = 0.22f
    var vx = 0f
    var vy = 0f
    var rot = 0f
    var dropX = 0.28f
    var stepAccum = 0f
    var extraGifts = 0 // Gifts actually delivered under the tree this session (max 3)
    // Parachute gift drop
    var paraActive = false
    var paraX = 0.60f
    var paraY = 0.24f
    // Shooting star (shared for Christmas & Mid-Autumn)
    var meteorActive = false
    var meteorX = 0.2f
    var meteorY = 0.1f
    var meteorVx = 0.7f
    var meteorVy = 0.28f
    var meteorLife = 0f
    // Wind gust strength (0..1)
    var gustStrength = 0f
}

private class JumpingFishState {
    var active = false
    var cooldown = 3.5f
    var x = 0.4f
    var y = 0.88f
    var vx = 0.14f
    var vy = -0.45f
}

private class HalloweenGhostState {
    var active = false
    var cooldown = 4.0f
    var x = -0.1f
    var y = 0.35f
    var vx = 0.09f
}

private val DIGIT_FONT = mapOf(
    '0' to arrayOf("01110", "10001", "10011", "10101", "11001", "10001", "01110"),
    '1' to arrayOf("00100", "01100", "00100", "00100", "00100", "00100", "01110"),
    '2' to arrayOf("01110", "10001", "00001", "00110", "01000", "10000", "11111"),
    '3' to arrayOf("11110", "00001", "00001", "01110", "00001", "00001", "11110"),
    '4' to arrayOf("00010", "00110", "01010", "10010", "11111", "00010", "00010"),
    '5' to arrayOf("11111", "10000", "11110", "00001", "00001", "10001", "01110"),
    '6' to arrayOf("01110", "10000", "11110", "10001", "10001", "10001", "01110"),
    '7' to arrayOf("11111", "00001", "00010", "00100", "01000", "01000", "01000"),
    '8' to arrayOf("01110", "10001", "10001", "01110", "10001", "10001", "01110"),
    '9' to arrayOf("01110", "10001", "10001", "01111", "00001", "00001", "01110")
)

private val FW_PALETTES = arrayOf(
    Color(0xFFFDE047) to Color(0xFFFB923C),
    Color(0xFF38BDF8) to Color(0xFFA78BFA),
    Color(0xFFFB7185) to Color(0xFFFEF08A),
    Color(0xFF34D399) to Color(0xFF38BDF8),
    Color(0xFFE879F9) to Color(0xFFF472B6)
)

private val CNY_PALETTES = arrayOf(
    Color(0xFFEF4444) to Color(0xFFFDE047),
    Color(0xFFFBBF24) to Color(0xFFF87171)
)

private const val SNOW_COLS = 56

private class ConsoleAmbientEngine {
    private val rng = java.util.Random(System.nanoTime())
    private fun rf(a: Float, b: Float) = a + rng.nextFloat() * (b - a)

    var time = 0f
    val rainPool = List(96) { AmbParticle(rf(-0.12f, 1.18f), rf(0f, 1f), 0f, rf(0.85f, 1.35f), rf(0.8f, 1.3f), rf(0.35f, 0.78f), rf(0f, 6.28f), aux = rf(0.85f, 1.45f)) }
    val sakuraPool = List(38) { AmbParticle(rf(0f, 1f), rf(0f, 1f), rf(-0.045f, -0.015f), rf(0.065f, 0.145f), rf(4.8f, 9.5f), rf(0.45f, 0.88f), rf(0f, 6.28f), rf(0f, 360f), rf(-65f, 65f)) }
    val starPool = List(50) { AmbParticle(rf(0.03f, 0.97f), rf(0.03f, 0.64f), 0f, 0f, rf(1.1f, 2.4f), rf(0.35f, 0.90f), rf(0f, 6.28f), aux = rf(1.3f, 3.3f)) }
    val fireflyPool = List(26) { AmbParticle(rf(0.05f, 0.95f), rf(0.18f, 0.92f), rf(-0.022f, 0.022f), rf(-0.02f, 0.014f), rf(2.2f, 3.8f), rf(0.45f, 0.95f), rf(0f, 6.28f), aux = rf(1.2f, 2.5f)) }
    val snowPool = List(60) { AmbParticle(rf(0f, 1f), rf(0f, 1f), rf(-0.018f, 0.018f), rf(0.05f, 0.135f), rf(1.6f, 4.4f), rf(0.35f, 0.88f), rf(0f, 6.28f), aux = rf(0.8f, 1.8f)) }
    val heartPool = List(24) { AmbParticle(rf(0.05f, 0.95f), rf(0.05f, 1.05f), 0f, rf(-0.08f, -0.035f), rf(5f, 11f), rf(0.4f, 0.85f), rf(0f, 6.28f), aux = if (rng.nextBoolean()) 1f else 0f) }
    val lanternPool = List(16) { AmbParticle(rf(0.06f, 0.94f), rf(0.1f, 1.12f), 0f, rf(-0.055f, -0.022f), rf(6f, 14f), rf(0.55f, 0.95f), rf(0f, 6.28f)) }
    val goldDustPool = List(44) { AmbParticle(rf(0f, 1f), rf(0f, 1f), 0f, rf(0.04f, 0.11f), rf(1.5f, 3.6f), rf(0.45f, 0.95f), rf(0f, 6.28f), aux = rf(1.8f, 3.6f)) }
    val redPacketPool = List(10) { AmbParticle(rf(0.06f, 0.94f), rf(0f, 1f), 0f, rf(0.045f, 0.095f), rf(8f, 12f), 0.85f, rf(0f, 6.28f), rf(-20f, 20f), rf(-25f, 25f)) }
    val batPool = List(9) { AmbParticle(rf(0f, 1f), rf(0.1f, 0.56f), rf(0.055f, 0.115f) * (if (rng.nextBoolean()) 1f else -1f), 0f, rf(6f, 11f), 0.8f, rf(0f, 6.28f)) }
    val magicSparkPool = List(30) { AmbParticle(rf(0.05f, 0.95f), rf(0.1f, 1.05f), 0f, rf(-0.085f, -0.03f), rf(1.5f, 3.4f), 0.8f, rf(0f, 6.28f), aux = if (rng.nextBoolean()) 1f else 0f) }

    val bolt = BoltState()

    // Christmas snowbank & organic random story director
    val snowDimple = FloatArray(SNOW_COLS)
    val snowPuffs = mutableListOf<SnowPuff>()
    val sleighTrail = mutableListOf<SleighSpark>()
    var santaX = -0.32f
    val santaCrash = SantaStoryState()

    // Dragon boat & jumping fish random events
    var boatX = -0.24f
    var boatRaceSecond = false
    var boatCooldown = 0f
    val fish = JumpingFishState()

    // Mid-Autumn random meteor timer
    var midAutumnMeteorCd = 4.5f

    // Halloween random ghost
    val ghost = HalloweenGhostState()

    // CNY, Valentine, Sakura random event timers
    var cnyEventCd = 4.5f
    var cnyPacketRain = 0f
    var valEventCd = 4.0f
    var sakuraGustCd = 4.5f
    var sakuraGustTimer = 0f
    var sakuraGustStrength = 0f

    // Non-repeating shuffled firework deck
    val rockets = mutableListOf<FwRocket>()
    val bursts = mutableListOf<FwBurst>()
    val fountains = mutableListOf<FwFountain>()
    var fwTimer = 0.05f
    private val showDeck = mutableListOf<String>()
    private val usedHues = mutableSetOf<Int>()

    init { refillDeck() }

    fun resetHolidayAnimations() {
        rockets.clear(); bursts.clear(); fountains.clear()
        fwTimer = 0.05f
        usedHues.clear()
        refillDeck()
        santaX = -0.32f
        santaCrash.phase = "idle"; santaCrash.timer = 1.0f; santaCrash.lastStory = -1
        santaCrash.extraGifts = 0; santaCrash.paraActive = false; santaCrash.meteorActive = false; santaCrash.gustStrength = 0f
        sleighTrail.clear(); snowPuffs.clear()
        snowDimple.fill(0f)
        boatX = -0.24f; boatRaceSecond = false; boatCooldown = 0f
        fish.active = false; fish.cooldown = 3.0f
        midAutumnMeteorCd = 3.8f
        ghost.active = false; ghost.cooldown = 3.5f
        cnyEventCd = 4.0f; cnyPacketRain = 0f
        valEventCd = 3.5f
        sakuraGustCd = 4.0f; sakuraGustTimer = 0f; sakuraGustStrength = 0f
    }

    private fun refillDeck() {
        showDeck.clear()
        val base = mutableListOf(
            "fan_finale", "giant_willow", "twin_cross", "neon_heart", "triple_cascade",
            "kaleidoscope", "golden_star", "rainbow_ring", "fountain_crown", "supernova",
            "emerald_sapphire", "silver_crackle"
        )
        base.shuffle(rng)
        showDeck.addAll(base)
        // Always include the system-year numeral firework once per session (randomized early!)
        val insertIdx = (showDeck.size - rng.nextInt(3)).coerceIn(0, showDeck.size)
        showDeck.add(insertIdx, "year_text")
    }

    private fun nextUniqueColor(): Color {
        for (i in 0 until 36) {
            val h = rng.nextInt(36) * 10
            if (usedHues.add(h)) {
                return Color.hsv(h.toFloat(), 0.72f, 1f)
            }
        }
        return FW_PALETTES[rng.nextInt(FW_PALETTES.size)].first
    }

    private fun launchRocket(
        festiveRed: Boolean = false,
        x: Float = rf(0.16f, 0.84f),
        vx: Float = rf(-0.035f, 0.035f),
        vy: Float = -rf(1.02f, 1.28f),
        targetY: Float = rf(0.15f, 0.42f),
        pal: Pair<Color, Color>? = null,
        kind: String = "mega",
        mega: Boolean = true
    ) {
        val colors = pal ?: if (festiveRed) CNY_PALETTES[rng.nextInt(CNY_PALETTES.size)] else (nextUniqueColor() to nextUniqueColor())
        rockets.add(FwRocket(x, 1.02f, vx, vy, targetY, colors.first, colors.second, kind, mega))
    }

    private fun spawnFountains(count: Int, c1: Color, c2: Color) {
        for (i in 0 until count) {
            val ang = -PI.toFloat() * (0.14f + (i.toFloat() / (count - 1).coerceAtLeast(1)) * 0.72f)
            val spd = rf(0.28f, 0.56f)
            fountains.add(
                FwFountain(
                    0.50f + rf(-0.24f, 0.24f), 1.0f,
                    cos(ang) * spd * 0.55f, sin(ang) * spd,
                    if (rng.nextFloat() < 0.65f) c1 else c2,
                    0f, rf(0.75f, 1.15f)
                )
            )
        }
    }

    private fun triggerNextShow(): Float {
        // The opening choreography (including the year) plays once per session.
        // Then sustain the three-rocket finale every 850 ms until the scene changes.
        if (showDeck.isEmpty()) {
            for (i in 0 until 3) {
                launchRocket(x = 0.22f + i * 0.28f, vx = rf(-0.08f, 0.08f), vy = -rf(1.12f, 1.32f), targetY = rf(0.16f, 0.34f), kind = if (i == 1) "mega" else "willow_big", mega = true)
            }
            return 0.85f
        }
        return when (showDeck.removeAt(showDeck.lastIndex)) {
            "year_text" -> {
                launchRocket(x = 0.20f, vx = -0.04f, vy = -1.16f, targetY = 0.22f, pal = Color(0xFF34D399) to Color(0xFF38BDF8), kind = "mega")
                launchRocket(x = 0.80f, vx = 0.04f, vy = -1.16f, targetY = 0.22f, pal = Color(0xFFE879F9) to Color(0xFFFDE047), kind = "mega")
                launchRocket(x = 0.50f, vx = 0f, vy = -1.18f, targetY = 0.28f, pal = Color(0xFFFDE047) to Color.White, kind = "year_text")
                spawnFountains(38, Color(0xFFFDE047), Color(0xFFF472B6))
                1.35f
            }
            "fan_finale" -> {
                for (i in 0 until 7) {
                    val frac = (i / 6f) - 0.5f
                    launchRocket(
                        x = 0.50f + frac * 0.32f, vx = frac * 0.42f,
                        vy = -(1.12f + (1f - abs(frac)) * 0.26f),
                        targetY = 0.14f + abs(frac) * 0.20f,
                        pal = FW_PALETTES[i % FW_PALETTES.size],
                        kind = if (i % 2 == 0) "mega" else "willow_big"
                    )
                }
                spawnFountains(56, Color(0xFFF472B6), Color(0xFFFDE047))
                1.45f
            }
            "giant_willow" -> {
                floatArrayOf(0.24f, 0.50f, 0.76f).forEachIndexed { i, x ->
                    launchRocket(x = x, vx = (i - 1) * 0.05f, vy = -(1.16f + if (i == 1) 0.12f else 0f), targetY = if (i == 1) 0.16f else 0.26f, pal = Color(0xFFFDE047) to Color(0xFFFB923C), kind = "willow_big")
                }
                1.20f
            }
            "twin_cross" -> {
                for (i in 0 until 3) {
                    launchRocket(x = 0.18f + i * 0.08f, vx = 0.28f, vy = -(1.08f + i * 0.08f), targetY = 0.18f + i * 0.09f, pal = Color(0xFF38BDF8) to Color(0xFFA78BFA), kind = "mega")
                    launchRocket(x = 0.82f - i * 0.08f, vx = -0.28f, vy = -(1.08f + i * 0.08f), targetY = 0.18f + i * 0.09f, pal = Color(0xFFFB7185) to Color(0xFFFEF08A), kind = "mega")
                }
                1.10f
            }
            "neon_heart" -> {
                launchRocket(x = 0.50f, vx = 0f, vy = -1.16f, targetY = 0.26f, pal = Color(0xFFF472B6) to Color(0xFFFDE047), kind = "heart")
                launchRocket(x = 0.18f, vx = 0.03f, vy = -1.08f, targetY = 0.34f, pal = Color(0xFFFDE047) to Color.White, kind = "star", mega = false)
                launchRocket(x = 0.82f, vx = -0.03f, vy = -1.08f, targetY = 0.34f, pal = Color(0xFFFDE047) to Color.White, kind = "star", mega = false)
                1.00f
            }
            "triple_cascade" -> {
                for (i in 0 until 6) {
                    launchRocket(x = 0.12f + i * 0.15f, vx = 0.02f, vy = -(1.02f + i * 0.06f), targetY = 0.38f - i * 0.04f, pal = FW_PALETTES[i % FW_PALETTES.size], kind = if (i % 2 == 0) "mega" else "chrysanthemum", mega = i >= 3)
                }
                1.10f
            }
            "kaleidoscope" -> {
                for (i in 0 until 4) {
                    launchRocket(x = 0.22f + i * 0.19f, vx = rf(-0.05f, 0.05f), vy = -1.18f, targetY = 0.18f + (i % 2) * 0.14f, pal = FW_PALETTES[(i + 2) % FW_PALETTES.size], kind = "mega")
                }
                1.15f
            }
            "golden_star" -> {
                for (i in 0 until 4) {
                    launchRocket(x = 0.18f + i * 0.21f, vx = 0f, vy = -1.14f, targetY = 0.20f + (i % 2) * 0.12f, pal = Color(0xFFFDE047) to Color.White, kind = "star")
                }
                1.00f
            }
            "rainbow_ring" -> {
                for (i in 0 until 6) {
                    launchRocket(x = 0.12f + i * 0.15f, vx = rf(-0.05f, 0.05f), vy = -1.12f, targetY = 0.20f + (i % 2) * 0.14f, pal = FW_PALETTES[i % FW_PALETTES.size], kind = if (i % 2 == 0) "ring" else "mega")
                }
                1.10f
            }
            "fountain_crown" -> {
                spawnFountains(52, Color(0xFF38BDF8), Color(0xFFFEF08A))
                for (i in 0 until 5) {
                    val f = (i / 4f) - 0.5f
                    launchRocket(x = 0.50f + f * 0.35f, vx = f * 0.22f, vy = -1.24f, targetY = 0.16f + abs(f) * 0.14f, pal = Color(0xFF34D399) to Color(0xFFFDE047), kind = "mega")
                }
                1.25f
            }
            "supernova" -> {
                launchRocket(x = 0.50f, vx = 0f, vy = -1.20f, targetY = 0.22f, pal = Color.White to Color(0xFF38BDF8), kind = "supernova")
                launchRocket(x = 0.20f, vx = 0f, vy = -1.12f, targetY = 0.32f, pal = Color(0xFFE879F9) to Color(0xFF38BDF8), kind = "supernova")
                launchRocket(x = 0.80f, vx = 0f, vy = -1.12f, targetY = 0.32f, pal = Color(0xFFE879F9) to Color(0xFF38BDF8), kind = "supernova")
                1.15f
            }
            "emerald_sapphire" -> {
                for (i in 0 until 4) {
                    launchRocket(x = 0.18f + i * 0.21f, vx = (i - 1.5f) * 0.06f, vy = -1.16f, targetY = 0.18f + (i % 2) * 0.12f, pal = if (i % 2 == 0) Color(0xFF34D399) to Color(0xFF38BDF8) else Color(0xFF38BDF8) to Color(0xFFA78BFA), kind = "mega")
                }
                1.20f
            }
            else -> {
                for (i in 0 until 4) {
                    launchRocket(x = 0.18f + i * 0.21f, vx = 0f, vy = -1.18f, targetY = 0.18f + (i % 2) * 0.12f, pal = Color(0xFFF1F5F9) to Color(0xFFFDE047), kind = "willow_big")
                }
                1.15f
            }
        }
    }

    private fun explodeRocket(r: FwRocket) {
        val sparks = mutableListOf<FwSpark>()
        fun addSp(ang: Float, spd: Float, col: Color, sz: Float, willow: Boolean) {
            sparks.add(FwSpark(r.x, r.y, cos(ang) * spd, sin(ang) * spd, col, sz, willow, rng.nextFloat() < 0.55f, hist = Trail(13).apply { add(Offset(r.x, r.y)) }))
        }
        when (r.kind) {
            "year_text" -> {
                val yr = ConsoleHoliday.celebrationYearString()
                val totalCols = yr.length * 6 - 1
                val stepX = 0.025f; val stepY = 0.021f
                val startX = r.x - (totalCols * stepX) / 2f
                val startY = r.y - (7f * stepY) / 2f
                for (d in yr.indices) {
                    val grid = DIGIT_FONT[yr[d]] ?: DIGIT_FONT['0']!!
                    val col = if (d % 2 == 0) Color(0xFFFDE047) else Color(0xFF38BDF8)
                    for (row in 0 until 7) for (c in 0 until 5) {
                        if (grid[row][c] == '1') {
                            val tx = startX + (d * 6 + c) * stepX
                            val ty = startY + row * stepY
                            sparks.add(FwSpark(r.x, r.y, 0f, 0f, col, 2.8f, false, true, textNode = true, tx = tx, ty = ty))
                        }
                    }
                }
                bursts.add(FwBurst(r.x, r.y, Color(0xFFFDE047), sparks, maxLife = 2.7f, mega = true))
            }
            "heart" -> {
                for (i in 0 until 44) {
                    val a = (PI * 2.0 * i / 44.0).toFloat()
                    val hx = 16f * sin(a).pow(3)
                    val hy = -(13f * cos(a) - 5f * cos(2f * a) - 2f * cos(3f * a) - cos(4f * a))
                    addSp(atan2(hy, hx), hypot(hx, hy) * 0.016f, r.c1, rf(1.8f, 2.7f), false)
                }
                bursts.add(FwBurst(r.x, r.y, r.c1, sparks, maxLife = 1.85f, mega = true))
            }
            "supernova" -> {
                for (i in 0 until 48) {
                    val ang = (PI * 2.0 * i / 48.0).toFloat()
                    val ray = if (i % 6 == 0) 0.46f else rf(0.14f, 0.24f)
                    addSp(ang, ray, if (i % 6 == 0) r.c1 else r.c2, if (i % 6 == 0) 3.1f else 1.8f, i % 6 == 0)
                }
                bursts.add(FwBurst(r.x, r.y, r.c2, sparks, maxLife = 2.05f, mega = true))
            }
            "star" -> {
                for (i in 0 until 40) {
                    val ang = (PI * 2.0 * i / 40.0).toFloat()
                    addSp(ang, 0.30f * (0.58f + 0.45f * cos(ang * 5f)), r.c1, rf(1.7f, 2.6f), false)
                }
                bursts.add(FwBurst(r.x, r.y, r.c1, sparks, maxLife = 1.7f, mega = true))
            }
            "ring" -> {
                for (i in 0 until 34) {
                    addSp((PI * 2.0 * i / 34.0).toFloat(), 0.25f, r.c1, 2.2f, false)
                }
                bursts.add(FwBurst(r.x, r.y, r.c1, sparks, maxLife = 1.5f, mega = false))
            }
            "mega", "willow_big" -> {
                val c3 = FW_PALETTES[rng.nextInt(FW_PALETTES.size)].first
                for (i in 0 until 72) {
                    addSp((PI * 2.0 * i / 72.0).toFloat() + rf(-0.02f, 0.02f), rf(0.32f, 0.56f), r.c1, rf(1.9f, 3.1f), true)
                }
                for (i in 0 until 36) {
                    addSp((PI * 2.0 * i / 36.0).toFloat() + rf(-0.03f, 0.03f), rf(0.16f, 0.30f), r.c2, rf(1.5f, 2.5f), r.kind == "willow_big")
                }
                for (i in 0 until 18) {
                    addSp((PI * 2.0 * i / 18.0).toFloat(), rf(0.06f, 0.14f), c3, rf(1.3f, 2.1f), false)
                }
                bursts.add(FwBurst(r.x, r.y, r.c1, sparks, maxLife = rf(2.15f, 2.65f), mega = true))
            }
            else -> {
                for (i in 0 until 40) addSp((PI * 2.0 * i / 40.0).toFloat() + rf(-0.04f, 0.04f), rf(0.18f, 0.32f), r.c1, rf(1.6f, 2.5f), false)
                for (i in 0 until 20) addSp((PI * 2.0 * i / 20.0).toFloat(), rf(0.08f, 0.15f), r.c2, rf(1.3f, 2.0f), false)
                bursts.add(FwBurst(r.x, r.y, r.c1, sparks, maxLife = 1.55f, mega = false))
            }
        }
    }

    private fun spawnBolt() {
        bolt.main.clear(); bolt.branches.clear()
        var cx = rf(0.18f, 0.82f); var cy = 0f
        bolt.main.add(Offset(cx, cy))
        val segs = 10
        for (i in 1..segs) {
            cy = i.toFloat() / segs * rf(0.55f, 0.78f)
            cx = (cx + rf(-0.085f, 0.085f)).coerceIn(0.06f, 0.94f)
            val pt = Offset(cx, cy)
            bolt.main.add(pt)
            if (i in 2..(segs - 2) && rng.nextFloat() < 0.44f && bolt.branches.size < 3) {
                val b = mutableListOf(pt)
                var bx = cx; var by = cy
                val dir = if (rng.nextBoolean()) 1f else -1f
                for (j in 0 until 3) {
                    bx = (bx + dir * rf(0.025f, 0.075f)).coerceIn(0.02f, 0.98f)
                    by = (by + rf(0.04f, 0.085f)).coerceAtMost(0.88f)
                    b.add(Offset(bx, by))
                }
                bolt.branches.add(b)
            }
        }
        bolt.active = true; bolt.life = 0f; bolt.maxLife = rf(0.26f, 0.42f); bolt.flash = 1f; bolt.timer = rf(1.6f, 3.8f)
    }

    fun dentSnow(normX: Float, depth: Float, radiusCols: Int) {
        val center = (normX * (SNOW_COLS - 1)).roundToInt()
        for (i in (center - radiusCols * 2).coerceAtLeast(0)..(center + radiusCols * 2).coerceAtMost(SNOW_COLS - 1)) {
            val d = abs(i - center).toFloat() / radiusCols
            if (d < 1f) {
                snowDimple[i] = (snowDimple[i] + depth * cos(d * PI.toFloat() * 0.5f)).coerceAtMost(16f)
            } else if (d < 1.8f) {
                val rim = sin(((d - 1f) / 0.8f) * PI.toFloat())
                snowDimple[i] = (snowDimple[i] - depth * 0.35f * rim).coerceAtLeast(-6f)
            }
        }
    }

    fun spawnSnowPuff(px: Float, py: Float, count: Int, speed: Float) {
        for (i in 0 until count) {
            val ang = rf(-PI.toFloat() * 0.92f, -PI.toFloat() * 0.08f)
            val spd = rf(speed * 0.4f, speed)
            snowPuffs.add(SnowPuff(px, py, cos(ang) * spd, sin(ang) * spd, rf(1.8f, 4.4f)))
        }
        if (snowPuffs.size > 60) snowPuffs.subList(0, snowPuffs.size - 60).clear()
    }

    val trailPath by lazy(LazyThreadSafetyMode.NONE) { Path() }

    private fun pickNextChristmasStory() {
        // Pick a random organic story different from the previous one
        var choice = rng.nextInt(4)
        if (choice == santaCrash.lastStory) choice = (choice + 1 + rng.nextInt(3)) % 4
        santaCrash.lastStory = choice
        when (choice) {
            0 -> { // Crash, climb out, dust off, walk with footprints & place gift!
                santaX = -0.28f; sleighTrail.clear()
                santaCrash.phase = "fly"
                santaCrash.dropX = rf(0.18f, 0.42f)
                santaCrash.timer = 0f
            }
            1 -> { // Clean sleigh flyby + parachute gift drop!
                santaX = -0.28f; sleighTrail.clear()
                santaCrash.phase = "parachute"
                santaCrash.dropX = rf(0.50f, 0.66f)
                santaCrash.paraActive = false
                santaCrash.timer = 0f
            }
            2 -> { // Winter shooting star across the starry sky!
                santaCrash.phase = "meteor"
                santaCrash.meteorActive = true
                santaCrash.meteorX = rf(0.08f, 0.45f)
                santaCrash.meteorY = rf(0.06f, 0.22f)
                santaCrash.meteorVx = rf(0.55f, 0.85f)
                santaCrash.meteorVy = rf(0.18f, 0.34f)
                santaCrash.meteorLife = 1f
                santaCrash.timer = 2.6f
            }
            else -> { // Brisk winter snow gust!
                santaCrash.phase = "gust"
                santaCrash.timer = rf(4.0f, 5.5f)
            }
        }
    }

    private fun stepChristmas(dt: Float, w: Float, h: Float, density: Float) {
        val snowBaseY = h * 0.93f
        val sc = santaCrash
        val targetGust = if (sc.phase == "gust") 1f else 0f
        sc.gustStrength += (targetGust - sc.gustStrength) * (dt * 2.2f).coerceAtMost(1f)

        for (p in snowPool) {
            val windBoost = sc.gustStrength * 0.26f
            p.x += (p.vx - windBoost + sin(time * p.aux + p.phase) * 0.022f) * dt
            p.y += (p.vy + sc.gustStrength * 0.06f) * dt
            if (p.x < -0.06f) p.x += 1.12f
            val col = (p.x * SNOW_COLS).toInt().coerceIn(0, SNOW_COLS - 1)
            val gy = snowBaseY + (sin(col * 0.22f) * 4f + snowDimple[col]) * density
            if (p.y * h >= gy) {
                if (p.size > 3.2f) {
                    dentSnow(p.x, 1.3f, 2)
                    spawnSnowPuff(p.x * w, gy, 2, 22f * density)
                }
                p.y = -0.05f
                p.x = (p.x + 1.37f) % 1f
            }
        }

        // Advance sleigh when flying overhead
        if (santaX in -0.30f..1.36f && (sc.phase == "fly" || sc.phase == "parachute" || sc.phase == "fall" || sc.phase == "stuck")) {
            santaX += dt * 0.14f
            if (santaX in -0.25f..1.25f && sleighTrail.size < 28) {
                val sy = h * 0.22f + sin(santaX * 6.5f) * 12f * density
                sleighTrail.add(SleighSpark(santaX * w - 14f * density, sy, 2.6f * density))
            }
        }

        when (sc.phase) {
            "idle" -> {
                sc.timer -= dt
                if (sc.timer <= 0f) pickNextChristmasStory()
            }
            "fly" -> {
                if (santaX >= sc.dropX) {
                    sc.phase = "fall"
                    sc.x = santaX
                    sc.y = 0.22f + sin(santaX * 6.5f) * 0.02f
                    sc.vx = 0.03f; sc.vy = 0.14f; sc.rot = 0f
                }
            }
            "fall" -> {
                sc.vy += 1.45f * dt; sc.x += sc.vx * dt; sc.y += sc.vy * dt
                sc.rot += 420f * dt
                if (sc.y * h >= snowBaseY + 2f * density) {
                    sc.phase = "stuck"; sc.timer = 2.4f
                    dentSnow(sc.x, 14f, 5)
                    spawnSnowPuff(sc.x * w, snowBaseY, 18, 90f * density)
                }
            }
            "stuck" -> {
                sc.timer -= dt
                if (rng.nextFloat() < 0.10f) spawnSnowPuff(sc.x * w + rf(-8f, 8f) * density, snowBaseY - 2f * density, 1, 32f * density)
                if (sc.timer <= 0f) {
                    sc.phase = "climb_out"; sc.timer = 0.85f
                    spawnSnowPuff(sc.x * w, snowBaseY - 4f * density, 12, 65f * density)
                }
            }
            "climb_out" -> {
                sc.timer -= dt
                if (sc.timer <= 0f) {
                    sc.phase = "dust_off"; sc.timer = 1.15f
                }
            }
            "dust_off" -> {
                sc.timer -= dt
                if (rng.nextFloat() < 0.18f) spawnSnowPuff(sc.x * w + rf(-6f, 6f) * density, snowBaseY - 12f * density, 1, 24f * density)
                if (sc.timer <= 0f) {
                    sc.phase = "walk"; sc.stepAccum = 0f
                }
            }
            "walk" -> {
                val targetX = 0.60f
                val step = dt * 0.085f
                sc.x = (sc.x + step).coerceAtMost(targetX)
                sc.stepAccum += step
                if (sc.stepAccum >= 0.035f) {
                    sc.stepAccum = 0f
                    dentSnow(sc.x, 2.8f, 2) // Real footprint dimples in snow!
                    spawnSnowPuff(sc.x * w, snowBaseY, 2, 18f * density)
                }
                if (sc.x >= targetX - 0.002f) {
                    sc.phase = "place"; sc.timer = 1.25f
                    if (sc.extraGifts < 3) sc.extraGifts++
                    spawnSnowPuff((sc.x + 0.04f) * w, snowBaseY - 6f * density, 8, 38f * density)
                }
            }
            "place" -> {
                sc.timer -= dt
                if (sc.timer <= 0f) {
                    sc.phase = "depart"; sc.timer = 1.1f; sc.y = snowBaseY / h
                }
            }
            "depart" -> {
                sc.timer -= dt
                sc.y -= dt * 0.34f
                if (sleighTrail.size < 28) sleighTrail.add(SleighSpark(sc.x * w + rf(-6f, 6f) * density, sc.y * h, 2.8f * density))
                if (sc.timer <= 0f) {
                    sc.phase = "idle"; sc.timer = rf(4.0f, 8.5f); santaX = -0.32f
                }
            }
            "parachute" -> {
                if (!sc.paraActive && santaX >= sc.dropX) {
                    sc.paraActive = true; sc.paraX = santaX; sc.paraY = 0.24f
                }
                if (sc.paraActive) {
                    sc.paraY += dt * 0.13f
                    sc.paraX += sin(time * 2.6f) * 0.025f * dt
                    if (sc.paraY * h >= snowBaseY - 6f * density) {
                        sc.paraActive = false
                        dentSnow(sc.paraX, 4.5f, 3)
                        spawnSnowPuff(sc.paraX * w, snowBaseY, 8, 36f * density)
                        if (sc.extraGifts < 3) sc.extraGifts++
                    }
                }
                if (santaX > 1.34f && !sc.paraActive) {
                    sc.phase = "idle"; sc.timer = rf(4.0f, 8.5f); santaX = -0.32f
                }
            }
            "meteor" -> {
                if (sc.meteorActive) {
                    sc.meteorX += sc.meteorVx * dt; sc.meteorY += sc.meteorVy * dt
                    sc.meteorLife -= dt * 0.95f
                    if (sc.meteorLife <= 0f) sc.meteorActive = false
                }
                sc.timer -= dt
                if (sc.timer <= 0f) { sc.phase = "idle"; sc.timer = rf(3.5f, 7.5f) }
            }
            "gust" -> {
                sc.timer -= dt
                if (sc.timer <= 0f) { sc.phase = "idle"; sc.timer = rf(4.0f, 8.0f) }
            }
        }
    }

    fun step(dt: Float, mode: ConsoleAmbientMode, progressPct: Float, w: Float, h: Float, density: Float) {
        time += dt
        when (mode) {
            is ConsoleAmbientMode.ProgressWeather -> {
                val wx = computeWeather(progressPct)
                val rainSpeedScale = 0.75f + wx.rain * 1.45f
                val windVx = -(0.03f + wx.rain * 0.24f)
                for (i in 0 until wx.activeDrops) {
                    val p = rainPool[i]
                    p.x += windVx * dt; p.y += p.vy * rainSpeedScale * dt
                    if (p.y > 1.08f) { p.y = -0.06f; p.x = rf(-0.08f, 1.18f) }
                    if (p.x < -0.15f) p.x += 1.28f
                }
                if (wx.sakura > 0.01f) stepPetals(dt)
                if (wx.fireflies > 0.01f) stepFireflies(dt)
                if (wx.snow > 0.01f) stepSnowSimple(dt)
                if (bolt.active) {
                    bolt.life += dt
                    val f = bolt.life / bolt.maxLife
                    bolt.flash = when {
                        f < 0.18f -> 1f - f * 2f
                        f < 0.34f -> 0.45f + (f - 0.18f) * 3.2f
                        else -> ((1f - f) / 0.66f).coerceAtLeast(0f)
                    }
                    if (bolt.life >= bolt.maxLife) { bolt.active = false; bolt.flash = 0f }
                } else if (wx.thunder > 0.15f) {
                    bolt.timer -= dt * (0.6f + wx.thunder * 0.8f)
                    if (bolt.timer <= 0f) spawnBolt()
                }
            }
            is ConsoleAmbientMode.Holiday -> when (mode.holiday) {
                ConsoleHoliday.NEW_YEAR -> stepFireworks(dt, festiveRed = false)
                ConsoleHoliday.CNY -> {
                    stepFireworks(dt, festiveRed = true)
                    if (cnyPacketRain > 0f) cnyPacketRain = (cnyPacketRain - dt).coerceAtLeast(0f)
                    cnyEventCd -= dt
                    if (cnyEventCd <= 0f) {
                        if (rng.nextBoolean()) {
                            // Festive 3-shell red-gold salvo + golden ground fountains!
                            for (i in 0 until 3) {
                                launchRocket(festiveRed = true, x = 0.24f + i * 0.26f, vx = (i - 1) * 0.08f, vy = -1.16f, targetY = 0.20f + (if (i == 1) -0.04f else 0.06f), kind = "mega")
                            }
                            spawnFountains(32, Color(0xFFFDE047), Color(0xFFEF4444))
                        } else {
                            // Auspicious red packet shower!
                            cnyPacketRain = 3.8f
                        }
                        cnyEventCd = rf(5.5f, 10.5f)
                    }
                    val rpSpeed = if (cnyPacketRain > 0f) 2.2f else 1.0f
                    for (p in goldDustPool) { p.y += p.vy * rpSpeed * dt; if (p.y > 1.05f) { p.y = -0.04f; p.x = rf(0f, 1f) } }
                    for (rp in redPacketPool) { rp.y += rp.vy * rpSpeed * dt; rp.rot += rp.vRot * dt; if (rp.y > 1.08f) { rp.y = -0.06f; rp.x = rf(0.06f, 0.94f) } }
                }
                ConsoleHoliday.CHRISTMAS -> {
                    for (i in 0 until SNOW_COLS) snowDimple[i] *= (1f - dt * 0.14f).coerceAtLeast(0f)
                    val it = sleighTrail.iterator()
                    while (it.hasNext()) {
                        val s = it.next(); s.life -= dt * 1.1f; s.y += dt * 8f
                        if (s.life <= 0f) it.remove()
                    }
                    val pit = snowPuffs.iterator()
                    while (pit.hasNext()) {
                        val pf = pit.next(); pf.x += pf.vx * dt; pf.y += pf.vy * dt; pf.vy += 120f * dt; pf.life -= dt * 1.4f
                        if (pf.life <= 0f) pit.remove()
                    }
                    stepChristmas(dt, w, h, density)
                }
                ConsoleHoliday.VALENTINE -> {
                    for (p in heartPool) { p.y += p.vy * dt; if (p.y < -0.06f) { p.y = 1.06f; p.x = rf(0.05f, 0.95f) } }
                    // Step heart-shaped firework bursts & rose wishing meteor
                    stepFireworks(dt, festiveRed = false, autoLaunch = false)
                    if (santaCrash.meteorActive) {
                        santaCrash.meteorX += santaCrash.meteorVx * dt; santaCrash.meteorY += santaCrash.meteorVy * dt
                        santaCrash.meteorLife -= dt * 0.95f
                        if (santaCrash.meteorLife <= 0f) santaCrash.meteorActive = false
                    }
                    valEventCd -= dt
                    if (valEventCd <= 0f) {
                        if (rng.nextBoolean()) {
                            // Mid-air glowing neon heart sparkle burst!
                            val dummy = FwRocket(rf(0.26f, 0.74f), rf(0.22f, 0.44f), 0f, 0f, 0.3f, Color(0xFFF472B6), Color(0xFFFDE047), "heart", true)
                            explodeRocket(dummy)
                        } else {
                            santaCrash.meteorActive = true
                            santaCrash.meteorX = rf(0.10f, 0.45f); santaCrash.meteorY = rf(0.08f, 0.24f)
                            santaCrash.meteorVx = rf(0.55f, 0.80f); santaCrash.meteorVy = rf(0.16f, 0.28f)
                            santaCrash.meteorLife = 1f
                        }
                        valEventCd = rf(4.8f, 9.5f)
                    }
                }
                ConsoleHoliday.SAKURA_WEEK -> {
                    if (sakuraGustTimer > 0f) {
                        sakuraGustTimer = (sakuraGustTimer - dt).coerceAtLeast(0f)
                    } else {
                        sakuraGustCd -= dt
                        if (sakuraGustCd <= 0f) {
                            sakuraGustTimer = rf(3.5f, 5.2f)
                            sakuraGustCd = rf(5.5f, 10.5f)
                        }
                    }
                    val target = if (sakuraGustTimer > 0f) 1f else 0f
                    sakuraGustStrength += (target - sakuraGustStrength) * (dt * 2.2f).coerceAtMost(1f)
                    stepPetals(dt, gust = sakuraGustStrength)
                }
                ConsoleHoliday.DRAGON_BOAT -> {
                    stepPetals(dt)
                    if (boatCooldown > 0f) {
                        boatCooldown -= dt
                    } else {
                        boatX += dt * (if (boatRaceSecond) 0.125f else 0.095f)
                        if (boatX > 1.32f) {
                            boatX = -0.30f
                            boatRaceSecond = rng.nextFloat() < 0.45f
                            boatCooldown = rf(1.2f, 4.2f)
                        }
                    }
                    if (fish.active) {
                        fish.x += fish.vx * dt; fish.y += fish.vy * dt; fish.vy += 0.95f * dt
                        if (fish.y > 0.91f) { fish.active = false; fish.cooldown = rf(3.5f, 8.5f) }
                    } else {
                        fish.cooldown -= dt
                        if (fish.cooldown <= 0f) {
                            fish.active = true; fish.x = rf(0.18f, 0.72f); fish.y = 0.89f
                            fish.vx = rf(0.08f, 0.15f) * (if (rng.nextBoolean()) 1f else -1f)
                            fish.vy = -rf(0.36f, 0.48f)
                        }
                    }
                }
                ConsoleHoliday.MID_AUTUMN -> {
                    for (p in lanternPool) { p.y += p.vy * dt; if (p.y < -0.08f) { p.y = 1.08f; p.x = rf(0.06f, 0.94f) } }
                    if (santaCrash.meteorActive) {
                        santaCrash.meteorX += santaCrash.meteorVx * dt; santaCrash.meteorY += santaCrash.meteorVy * dt
                        santaCrash.meteorLife -= dt * 0.9f
                        if (santaCrash.meteorLife <= 0f) santaCrash.meteorActive = false
                    } else {
                        midAutumnMeteorCd -= dt
                        if (midAutumnMeteorCd <= 0f) {
                            santaCrash.meteorActive = true
                            santaCrash.meteorX = rf(0.10f, 0.48f); santaCrash.meteorY = rf(0.06f, 0.22f)
                            santaCrash.meteorVx = rf(0.55f, 0.80f); santaCrash.meteorVy = rf(0.16f, 0.30f)
                            santaCrash.meteorLife = 1f
                            midAutumnMeteorCd = rf(5.5f, 11.5f)
                        }
                    }
                }
                ConsoleHoliday.HALLOWEEN -> {
                    for (sp in magicSparkPool) { sp.y += sp.vy * dt; if (sp.y < -0.05f) { sp.y = 1.05f; sp.x = rf(0.05f, 0.95f) } }
                    for (b in batPool) { b.x += b.vx * dt; if (b.x > 1.08f) b.x = -0.08f; if (b.x < -0.08f) b.x = 1.08f }
                    if (ghost.active) {
                        ghost.x += ghost.vx * dt
                        if (ghost.x > 1.15f || ghost.x < -0.15f) { ghost.active = false; ghost.cooldown = rf(5.0f, 11.0f) }
                    } else {
                        ghost.cooldown -= dt
                        if (ghost.cooldown <= 0f) {
                            val fromLeft = rng.nextBoolean()
                            ghost.active = true
                            ghost.x = if (fromLeft) -0.10f else 1.10f
                            ghost.y = rf(0.24f, 0.56f)
                            ghost.vx = (if (fromLeft) 1f else -1f) * rf(0.07f, 0.11f)
                        }
                    }
                }
            }
        }
    }

    private fun stepPetals(dt: Float, gust: Float = 0f) {
        for (p in sakuraPool) {
            p.x += (p.vx - gust * 0.28f + sin(time + p.phase) * (0.028f + gust * 0.04f)) * dt
            p.y += (p.vy + gust * 0.08f) * dt
            p.rot = (p.rot + p.vRot * (1f + gust * 2.2f) * dt) % 360f
            if (p.y > 1.06f) { p.y = -0.06f; p.x = rf(0.05f, 1.12f) }
            if (p.x < -0.08f) p.x += 1.16f
        }
    }

    private fun stepFireflies(dt: Float) {
        for (p in fireflyPool) {
            p.x += (p.vx + sin(time * 0.7f + p.phase) * 0.018f) * dt
            p.y += (p.vy + cos(time * 0.6f + p.phase) * 0.014f) * dt
            if (p.x < 0.03f || p.x > 0.97f) p.vx = -p.vx
            if (p.y < 0.16f || p.y > 0.94f) p.vy = -p.vy
        }
    }

    private fun stepSnowSimple(dt: Float) {
        for (p in snowPool) {
            p.x += (p.vx + sin(time * p.aux + p.phase) * 0.022f) * dt; p.y += p.vy * dt
            if (p.y > 1.05f) { p.y = -0.05f; p.x = rf(0f, 1f) }
        }
    }

    private fun stepFireworks(dt: Float, festiveRed: Boolean, autoLaunch: Boolean = true) {
        if (autoLaunch) {
            fwTimer -= dt
            if (fwTimer <= 0f) {
                fwTimer = if (!festiveRed) triggerNextShow() else {
                    launchRocket(festiveRed = true, mega = rng.nextFloat() < 0.45f)
                    rf(0.95f, 1.65f)
                }
            }
        }
        val fit = fountains.iterator()
        while (fit.hasNext()) {
            val f = fit.next(); f.life += dt
            if (f.life >= f.maxLife) { fit.remove(); continue }
            f.hist.add(Offset(f.x, f.y))
            f.x += f.vx * dt; f.y += f.vy * dt; f.vy += 0.52f * dt
        }
        val rit = rockets.iterator()
        while (rit.hasNext()) {
            val r = rit.next()
            r.trail.add(Offset(r.x, r.y))
            r.x += r.vx * dt; r.y += r.vy * dt; r.vy += 0.24f * dt
            if (r.y <= r.targetY || r.vy >= -0.05f) {
                explodeRocket(r); rit.remove()
            }
        }
        val bit = bursts.iterator()
        while (bit.hasNext()) {
            val b = bit.next(); b.life += dt
            val p = b.life / b.maxLife
            if (p >= 1f) { bit.remove(); continue }
            val maxHist = if (b.mega) 13 else 9
            for (s in b.sparks) {
                if (s.textNode) {
                    if (p < 0.28f) {
                        val ease = 1f - (1f - p / 0.28f).pow(3)
                        s.x = b.cx + (s.tx - b.cx) * ease
                        s.y = b.cy + (s.ty - b.cy) * ease
                    } else if (p < 0.72f) {
                        s.x = s.tx + sin(time * 14f + s.tx * 80f) * 0.0015f
                        s.y = s.ty + cos(time * 12f + s.ty * 80f) * 0.0015f
                    } else {
                        s.y += 0.075f * dt
                        s.x += sin(time * 6f + s.tx * 50f) * 0.006f * dt
                    }
                    continue
                }
                s.x += s.vx * dt; s.y += s.vy * dt
                s.vy += (if (s.willow) 0.24f else 0.15f) * dt
                s.vx *= if (s.willow) 0.962f else 0.972f
                s.vy *= if (s.willow) 0.974f else 0.982f
                s.hist.add(Offset(s.x, s.y), maxHist)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Composable Entry Point
// ---------------------------------------------------------------------------

// Advance at the original 60 Hz physics rate even when presenting fewer frames.
// Discard long stalls instead of running an unbounded catch-up on the UI thread.
private class AmbientClock {
    private var previous = Long.MIN_VALUE
    private var units = 0L

    fun ticks(now: Long, fast: Boolean): Int {
        val last = previous
        previous = now
        if (last == Long.MIN_VALUE) return 0
        units += (now - last).coerceIn(0L, 66_666_667L) * 60
        val interval = if (fast) 1 else 2
        // Allow small vsync timestamp jitter without losing fractional time.
        val count = ((units + 15_000_000L) / 1_000_000_000L).toInt() / interval * interval
        units -= count * 1_000_000_000L
        return count
    }
}

@Composable
internal fun NativeConsoleAmbientCanvas(
    mode: ConsoleAmbientMode,
    progressPct: Float,
    isDark: Boolean,
    hasWallpaper: Boolean,
    animate: Boolean,
    modifier: Modifier = Modifier
) {
    val engine = remember { ConsoleAmbientEngine() }
    var frameTick by remember { mutableIntStateOf(0) }
    var viewport by remember { mutableStateOf(IntSize.Zero) }
    val density = LocalDensity.current.density
    val currentPct by rememberUpdatedState(progressPct)

    LaunchedEffect(mode) {
        if (mode is ConsoleAmbientMode.Holiday) {
            engine.resetHolidayAnimations()
            frameTick++
        }
    }

    LaunchedEffect(animate, mode, viewport, density) {
        val w = viewport.width.toFloat()
        val h = viewport.height.toFloat()
        if (!animate || w <= 1f || h <= 1f) return@LaunchedEffect
        val clock = AmbientClock()
        while (true) {
            withFrameNanos { nanos ->
                val pct = currentPct
                val fast = mode is ConsoleAmbientMode.Holiday || pct in 22f..57f
                val steps = clock.ticks(nanos, fast)
                if (steps > 0) {
                    repeat(steps) { engine.step(1f / 60f, mode, pct, w, h, density) }
                    frameTick++
                }
            }
            // Avoid requesting every vsync on high refresh panels. The clock
            // advances simulation by elapsed time, independent of draw rate.
            kotlinx.coroutines.delay(32L)
        }
    }

    Canvas(modifier = modifier.fillMaxSize().onSizeChanged { viewport = it }) {
        @Suppress("UNUSED_VARIABLE")
        val tick = frameTick
        val w = size.width; val h = size.height
        if (w <= 1f || h <= 1f) return@Canvas
        when (val m = mode) {
            is ConsoleAmbientMode.ProgressWeather -> drawProgressWeather(engine, currentPct, w, h, isDark, hasWallpaper)
            is ConsoleAmbientMode.Holiday -> when (m.holiday) {
                ConsoleHoliday.NEW_YEAR -> drawNewYear(engine, w, h, isDark, hasWallpaper)
                ConsoleHoliday.CHRISTMAS -> drawChristmas(engine, w, h, isDark, hasWallpaper)
                ConsoleHoliday.CNY -> drawCny(engine, w, h, isDark, hasWallpaper)
                ConsoleHoliday.VALENTINE -> drawValentine(engine, w, h, isDark, hasWallpaper)
                ConsoleHoliday.SAKURA_WEEK -> drawSakuraWeek(engine, w, h, isDark, hasWallpaper)
                ConsoleHoliday.DRAGON_BOAT -> drawDragonBoat(engine, w, h, isDark, hasWallpaper)
                ConsoleHoliday.MID_AUTUMN -> drawMidAutumn(engine, w, h, isDark, hasWallpaper)
                ConsoleHoliday.HALLOWEEN -> drawHalloween(engine, w, h, isDark, hasWallpaper)
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Continuous 9-Stage Physical Weather Renderer
// ---------------------------------------------------------------------------

private fun DrawScope.drawProgressWeather(
    e: ConsoleAmbientEngine, pct: Float, w: Float, h: Float, isDark: Boolean, hasWallpaper: Boolean
) {
    val wx = computeWeather(pct)
    val t = e.time

    if (!hasWallpaper) {
        if (wx.sun > 0.01f) drawRect(Brush.verticalGradient(listOf(Color(0xFFFDE68A).copy(alpha = wx.sun * if (isDark) 0.20f else 0.15f), Color.Transparent)))
        if (wx.gloom > 0.01f) drawRect(Brush.verticalGradient(listOf((if (isDark) Color(0xFF0F172A) else Color(0xFF334155)).copy(alpha = wx.gloom * if (isDark) 0.58f else 0.16f), Color.Transparent)))
        if (wx.sunset > 0.01f) drawRect(Brush.verticalGradient(listOf(Color.Transparent, Color(0xFFF43F5E).copy(alpha = wx.sunset * 0.14f), Color(0xFFFDBA74).copy(alpha = wx.sunset * 0.22f))))
        if (wx.night > 0.01f) drawRect(Brush.verticalGradient(listOf((if (isDark) Color(0xFF141840) else Color(0xFF4F46E5)).copy(alpha = wx.night * if (isDark) 0.44f else 0.09f), Color.Transparent)))
    }
    if (wx.sun > 0.01f) {
        val c = Offset(w * 0.78f, h * 0.22f)
        val r = (minOf(w, h) * 0.56f * (1f + sin(t * 0.9f) * 0.04f)).coerceAtLeast(12f)
        drawCircle(Brush.radialGradient(listOf(Color(0xFFFDE68A).copy(alpha = wx.sun * 0.36f), Color(0xFFFB923C).copy(alpha = wx.sun * 0.12f), Color.Transparent), c, r), r, c)
        drawCircle(Color(0xFFFEF08A).copy(alpha = wx.sun * 0.50f), 20f * density, c)
    }
    if (wx.sakura > 0.01f) drawPetals(e, w, h, isDark, wx.sakura)
    if (e.bolt.active && e.bolt.flash > 0.01f && wx.thunder > 0.05f) {
        val fa = e.bolt.flash * wx.thunder
        drawRect((if (isDark) Color(0xFFDBEAFE) else Color(0xFF6366F1)).copy(alpha = fa * if (hasWallpaper) 0.13f else 0.18f))
    }
    if (wx.activeDrops > 0) {
        val slant = -(0.05f + wx.rain * 0.24f)
        val lenScale = (12f + wx.rain * 22f) * density * 0.48f
        val baseCol = if (isDark) Color(0xFFBAE6FD) else Color(0xFF0F172A)
        for (i in 0 until wx.activeDrops) {
            val p = e.rainPool[i]
            val x0 = p.x * w; val y0 = p.y * h; val len = p.size * lenScale
            val a = (p.alpha * (0.42f + wx.rain * 0.36f) * if (isDark) 1f else 0.72f).coerceIn(0.08f, 0.75f)
            drawLine(baseCol.copy(alpha = a), Offset(x0, y0), Offset(x0 + len * slant, y0 + len), p.aux * (0.75f + wx.rain * 0.55f) * density * 0.45f, StrokeCap.Round)
        }
    }
    if (e.bolt.active && e.bolt.flash > 0.02f && wx.thunder > 0.05f && e.bolt.main.size >= 2) {
        val a = e.bolt.flash * wx.thunder
        val glow = if (isDark) Color(0xFF60A5FA) else Color(0xFF4F46E5)
        val core = if (isDark) Color.White else Color(0xFFEEF2FF)
        fun segs(pts: List<Offset>, ws: Float) {
            val path = Path().apply { moveTo(pts[0].x * w, pts[0].y * h); for (k in 1 until pts.size) lineTo(pts[k].x * w, pts[k].y * h) }
            drawPath(path, glow.copy(alpha = a * 0.38f), style = Stroke(6.5f * ws * density, cap = StrokeCap.Round))
            drawPath(path, core.copy(alpha = a * 0.94f), style = Stroke(1.9f * ws * density, cap = StrokeCap.Round))
        }
        segs(e.bolt.main, 1f); for (b in e.bolt.branches) segs(b, 0.58f)
    }
    if (wx.sunset > 0.01f) {
        val c = Offset(w * 0.74f, h * 0.78f); val r = (minOf(w, h) * 0.62f).coerceAtLeast(12f)
        drawCircle(Brush.radialGradient(listOf(Color(0xFFFDBA74).copy(alpha = wx.sunset * 0.36f), Color(0xFFF43F5E).copy(alpha = wx.sunset * 0.14f), Color.Transparent), c, r), r, c)
        drawCircle(Color(0xFFFDBA74).copy(alpha = wx.sunset * 0.46f), 22f * density, c)
    }
    if (wx.night > 0.01f) {
        drawStars(e, w, h, isDark, wx.night)
        val moonA = wx.night * (1f - wx.aurora * 0.55f)
        if (moonA > 0.02f) {
            val mc = Offset(w * 0.80f, h * 0.18f); val mr = 22f * density
            drawCircle(Brush.radialGradient(listOf((if (isDark) Color(0xFFFEF3C7) else Color(0xFFF59E0B)).copy(alpha = moonA * 0.28f), Color.Transparent), mc, mr * 3.2f), mr * 3.2f, mc)
            val outer = Path().apply { addOval(androidx.compose.ui.geometry.Rect(mc.x - mr, mc.y - mr, mc.x + mr, mc.y + mr)) }
            val cutCx = mc.x + mr * 0.42f; val cutCy = mc.y - mr * 0.16f; val cutR = mr * 0.86f
            val inner = Path().apply { addOval(androidx.compose.ui.geometry.Rect(cutCx - cutR, cutCy - cutR, cutCx + cutR, cutCy + cutR)) }
            val crescent = Path.combine(PathOperation.Difference, outer, inner)
            drawPath(crescent, (if (isDark) Color(0xFFFEF9C3) else Color(0xFFF59E0B)).copy(alpha = moonA * 0.84f))
        }
    }
    if (wx.fireflies > 0.01f) {
        val glow = if (isDark) Color(0xFFA3E635) else Color(0xFF65A30D)
        val core = if (isDark) Color(0xFFFEF08A) else Color(0xFFCA8A04)
        for (p in e.fireflyPool) {
            val pulse = 0.25f + 0.75f * ((sin(t * p.aux + p.phase) + 1f) * 0.5f)
            val c = Offset(p.x * w, p.y * h); val r = p.size * density * 0.52f
            val a = p.alpha * pulse * wx.fireflies * (if (isDark) 0.86f else 0.65f)
            drawCircle(Brush.radialGradient(listOf(glow.copy(alpha = a * 0.7f), Color.Transparent), c, r * 4.2f), r * 4.2f, c)
            drawCircle(core.copy(alpha = a), r * 0.65f, c)
        }
    }
    if (wx.aurora > 0.01f) {
        val ribbons = listOf(Triple(0.18f, Color(0xFF10B981), 0.7f), Triple(0.28f, Color(0xFF06B6D4), 0.52f), Triple(0.36f, Color(0xFF8B5CF6), 0.42f))
        val ba = wx.aurora * (if (isDark) 0.24f else 0.15f)
        for ((idx, spec) in ribbons.withIndex()) {
            val (yf, color, sp) = spec
            val path = Path(); val bandH = h * (0.14f + idx * 0.03f)
            for (i in 0..26) {
                val u = i / 26f; val x = u * w
                val y = h * yf + sin(u * 4.5f + t * sp + idx * 1.7f) * h * 0.045f + cos(u * 2.3f - t * sp * 0.6f) * h * 0.025f
                if (i == 0) path.moveTo(x, y) else path.lineTo(x, y)
            }
            for (i in 26 downTo 0) {
                val u = i / 26f; val x = u * w
                val y = h * yf + sin(u * 4.5f + t * sp + idx * 1.7f) * h * 0.045f + bandH
                path.lineTo(x, y)
            }
            path.close()
            drawPath(path, Brush.verticalGradient(listOf(Color.Transparent, color.copy(alpha = ba), Color.Transparent), h * (yf - 0.08f), h * (yf + 0.26f)))
        }
    }
    if (wx.snow > 0.01f) {
        val col = if (isDark) Color(0xFFF1F5F9) else Color(0xFF64748B)
        val count = (wx.snow * e.snowPool.size).roundToInt()
        for (i in 0 until count) {
            val p = e.snowPool[i]
            drawCircle(col.copy(alpha = p.alpha * wx.snow * if (isDark) 0.78f else 0.54f), p.size * density * 0.42f, Offset(p.x * w, p.y * h))
        }
    }
}

// ---------------------------------------------------------------------------
// Holiday Easter Egg Renderers
// ---------------------------------------------------------------------------

private fun DrawScope.drawNewYear(e: ConsoleAmbientEngine, w: Float, h: Float, isDark: Boolean, hasWallpaper: Boolean) {
    if (!hasWallpaper) drawRect(Brush.verticalGradient(listOf((if (isDark) Color(0xFF0F173C) else Color(0xFF3B82F6)).copy(alpha = if (isDark) 0.56f else 0.09f), Color.Transparent)))
    drawStars(e, w, h, isDark, 0.75f)
    drawFireworksLayer(e, w, h, isDark)
}

private fun DrawScope.drawFireworksLayer(e: ConsoleAmbientEngine, w: Float, h: Float, isDark: Boolean) {
    val path = e.trailPath
    val bm = if (isDark) BlendMode.Plus else BlendMode.SrcOver
    for (f in e.fountains) {
        if (f.hist.size < 2) continue
        val a = (1f - f.life / f.maxLife).coerceIn(0f, 1f) * 0.88f
        f.hist.trace(path, w, h)
        drawPath(path, f.color.copy(alpha = a), style = Stroke(2.0f * density, cap = StrokeCap.Round), blendMode = bm)
    }
    for (r in e.rockets) {
        for (k in 1 until r.trail.size) {
            val frac = k.toFloat() / r.trail.size
            drawLine(r.c1.copy(alpha = frac * 0.85f), Offset(r.trail[k - 1].x * w, r.trail[k - 1].y * h), Offset(r.trail[k].x * w, r.trail[k].y * h), ((if (r.mega) 1.7f else 1.1f) + frac * 1.4f) * density, StrokeCap.Round, blendMode = bm)
        }
        drawCircle(Color.White.copy(alpha = 0.96f), (if (r.mega) 2.6f else 2.0f) * density, Offset(r.x * w, r.y * h), blendMode = bm)
    }
    for (b in e.bursts) {
        val p = (b.life / b.maxLife).coerceIn(0f, 1f)
        if (p < 0.48f) {
            val ha = (1f - p / 0.48f) * if (b.mega) (if (isDark) 0.36f else 0.22f) else (if (isDark) 0.24f else 0.14f)
            val rad = ((if (b.mega) 45f + p * 220f else 20f + p * 130f) * density).coerceAtLeast(8f)
            val center = Offset(b.cx * w, b.cy * h)
            drawCircle(Brush.radialGradient(listOf(b.haloColor.copy(alpha = ha), Color.Transparent), center, rad), rad, center, blendMode = bm)
        }
        val fade = (1f - p).pow(1.1f)
        for (s in b.sparks) {
            if (s.textNode) {
                val tw = 0.65f + 0.35f * sin(e.time * 22f + s.tx * 90f + s.ty * 90f)
                val ta = (fade * tw).coerceIn(0f, 1f)
                val pos = Offset(s.x * w, s.y * h); val gr = s.size * 3.0f * density
                drawCircle(Brush.radialGradient(listOf(s.color.copy(alpha = ta * 0.92f), Color.Transparent), pos, gr), gr, pos, blendMode = bm)
                drawCircle(Color.White.copy(alpha = ta), s.size * 0.62f * density, pos, blendMode = bm)
                continue
            }
            if (s.hist.size >= 2) {
                s.hist.trace(path, w, h)
                drawPath(path, s.color.copy(alpha = fade * if (isDark) 0.86f else 0.70f), style = Stroke((s.size * (1f - p * 0.45f) * density * 0.72f).coerceAtLeast(0.8f), cap = StrokeCap.Round), blendMode = bm)
            }
            if (p < 0.40f || (s.sparkle && sin(e.time * 30f + s.x * 60f) > 0.3f)) {
                drawCircle(Color.White.copy(alpha = fade * 0.94f), s.size * 0.45f * density, Offset(s.x * w, s.y * h), blendMode = bm)
            }
        }
    }
}

private fun DrawScope.drawChristmas(e: ConsoleAmbientEngine, w: Float, h: Float, isDark: Boolean, hasWallpaper: Boolean) {
    val t = e.time
    val snowBaseY = h * 0.93f
    if (!hasWallpaper) drawRect(Brush.verticalGradient(listOf((if (isDark) Color(0xFF0F1732) else Color(0xFF94A3B8)).copy(alpha = if (isDark) 0.56f else 0.14f), Color(0xFF064E3B).copy(alpha = if (isDark) 0.30f else 0.08f))))

    // Snowflakes + physical dimple impact on snowbank
    val flakeCol = if (isDark) Color.White else Color(0xFF64748B)
    for (p in e.snowPool) {
        val c = Offset(p.x * w, p.y * h); val r = p.size * density * 0.48f
        drawCircle(Brush.radialGradient(listOf(flakeCol.copy(alpha = p.alpha * if (isDark) 0.88f else 0.58f), Color.Transparent), c, r * 2.1f), r * 2.1f, c)
    }

    // Physical snowbank with craters
    val groundPath = Path().apply {
        moveTo(0f, h)
        for (i in 0 until SNOW_COLS) {
            val gx = i.toFloat() / (SNOW_COLS - 1) * w
            val gy = snowBaseY + sin(i * 0.22f) * 4f * density + e.snowDimple[i] * density
            lineTo(gx, gy)
        }
        lineTo(w, h); close()
    }
    drawPath(groundPath, Brush.verticalGradient(listOf((if (isDark) Color(0xFFE2E8F0) else Color(0xFFCBD5E1)).copy(alpha = if (isDark) 0.42f else 0.65f), Color(0xFF94A3B8).copy(alpha = 0.22f)), snowBaseY - 8f * density, h))
    for (pf in e.snowPuffs) {
        drawCircle((if (isDark) Color(0xFFF8FAFC) else Color(0xFF94A3B8)).copy(alpha = pf.life * 0.85f), pf.r * pf.life * density * 0.55f, Offset(pf.x, pf.y))
    }

    // 4-tier Christmas tree + golden garland + top star + 12 twinkling bulbs + 3 gift boxes
    val tx = w * 0.78f; val by = h * 0.95f; val u = density
    drawRect(Color(0xFF78350F).copy(alpha = 0.62f), Offset(tx - 7f * u, by - 18f * u), Size(14f * u, 18f * u))
    val tiers = arrayOf(Triple(by - 15f * u, 50f * u, 50f * u), Triple(by - 46f * u, 41f * u, 44f * u), Triple(by - 74f * u, 32f * u, 38f * u), Triple(by - 98f * u, 22f * u, 32f * u))
    for ((baseY, hw, th) in tiers) {
        val tri = Path().apply { moveTo(tx, baseY - th); lineTo(tx - hw, baseY); lineTo(tx + hw, baseY); close() }
        drawPath(tri, Brush.verticalGradient(listOf(Color(0xFF34D399).copy(alpha = 0.46f), Color(0xFF065F46).copy(alpha = 0.42f)), baseY - th, baseY))
    }
    // Star on top
    val starY = by - 132f * u; val sp = 0.78f + 0.22f * sin(t * 3.6f)
    drawCircle(Brush.radialGradient(listOf(Color(0xFFFEF08A).copy(alpha = 0.78f * sp), Color.Transparent), Offset(tx, starY), 28f * u), 28f * u, Offset(tx, starY))
    drawStarPath(tx, starY, 9f * u, Color(0xFFFEF9C3).copy(alpha = 0.96f * sp))
    // 3 base gift boxes + extra gifts delivered by Santa this session!
    val gifts = mutableListOf(
        Triple(Offset(tx - 50f * u, by - 16f * u), Size(20f * u, 16f * u), Color(0xFFEF4444) to Color(0xFFFDE047)),
        Triple(Offset(tx - 28f * u, by - 13f * u), Size(15f * u, 13f * u), Color(0xFF3B82F6) to Color(0xFFF1F5F9)),
        Triple(Offset(tx + 24f * u, by - 15f * u), Size(18f * u, 15f * u), Color(0xFFA855F7) to Color(0xFFFDE047))
    )
    if (e.santaCrash.extraGifts >= 1) gifts.add(Triple(Offset(tx - 66f * u, by - 12f * u), Size(14f * u, 12f * u), Color(0xFFFACC15) to Color(0xFFEF4444)))
    if (e.santaCrash.extraGifts >= 2) gifts.add(Triple(Offset(tx + 44f * u, by - 13f * u), Size(14f * u, 13f * u), Color(0xFF10B981) to Color(0xFFFDE047)))
    if (e.santaCrash.extraGifts >= 3) gifts.add(Triple(Offset(tx - 40f * u, by - 25f * u), Size(12f * u, 11f * u), Color(0xFFF472B6) to Color.White))
    for ((pos, sz, cols) in gifts) {
        drawRoundRect(cols.first.copy(alpha = 0.86f), pos, sz, CornerRadius(2.5f * u))
        drawRect(cols.second.copy(alpha = 0.95f), Offset(pos.x + sz.width * 0.5f - 1.4f * u, pos.y), Size(2.8f * u, sz.height))
        drawRect(cols.second.copy(alpha = 0.95f), Offset(pos.x, pos.y + sz.height * 0.45f - 1.1f * u), Size(sz.width, 2.2f * u))
    }
    // Shooting star during meteor story
    if (e.santaCrash.meteorActive && e.santaCrash.meteorLife > 0f) {
        val mx = e.santaCrash.meteorX * w; val my = e.santaCrash.meteorY * h; val a = e.santaCrash.meteorLife.coerceIn(0f, 1f)
        drawLine(
            Brush.linearGradient(listOf(Color.White.copy(alpha = a), Color(0xFFBAE6FD).copy(alpha = a * 0.5f), Color.Transparent), Offset(mx, my), Offset(mx - e.santaCrash.meteorVx * w * 0.16f, my - e.santaCrash.meteorVy * h * 0.16f)),
            Offset(mx, my), Offset(mx - e.santaCrash.meteorVx * w * 0.16f, my - e.santaCrash.meteorVy * h * 0.16f), 2.4f * u, StrokeCap.Round
        )
        drawSparkle4(mx, my, 6f * u * a, Color.White.copy(alpha = a))
    }
    // Twinkling fairy lights
    val bulbs = arrayOf(
        Triple(-28f, -24f, Color(0xFFF87171)), Triple(-6f, -26f, Color(0xFFFACC15)), Triple(18f, -22f, Color(0xFF38BDF8)),
        Triple(-20f, -54f, Color(0xFF34D399)), Triple(4f, -56f, Color(0xFFF87171)), Triple(22f, -52f, Color(0xFFFACC15)),
        Triple(-14f, -82f, Color(0xFF38BDF8)), Triple(10f, -80f, Color(0xFFFB923C)), Triple(0f, -108f, Color(0xFFFACC15))
    )
    bulbs.forEachIndexed { idx, (dx, dy, col) ->
        val tw = 0.35f + 0.65f * ((sin(t * 3.8f + idx * 0.9f) + 1f) * 0.5f)
        val c = Offset(tx + dx * u, by + dy * u)
        drawCircle(Brush.radialGradient(listOf(col.copy(alpha = tw * 0.85f), Color.Transparent), c, 12f * u), 12f * u, c)
        drawCircle(Color.White.copy(alpha = 0.55f + tw * 0.45f), 2.3f * u, c)
    }

    // Santa & Rudolph sleigh + hilarious head-first crash into snowbank!
    val sx = e.santaX * w; val sy = h * 0.22f + sin(e.santaX * 6.5f) * 12f * u
    if (e.santaX in -0.25f..1.25f) {
        for (st in e.sleighTrail) drawSparkle4(st.x, st.y, st.s * st.life * 1.4f, Color(0xFFFDE047).copy(alpha = st.life * 0.82f))
        withTransform({ translate(sx, sy) }) {
            drawLine(Color(0xFFFDE047).copy(alpha = 0.6f), Offset(4f * u, 1f * u), Offset(24f * u, -2f * u), 1.1f * u)
            drawRoundRect(Color(0xFFDC2626).copy(alpha = 0.92f), Offset(-16f * u, -2f * u), Size(20f * u, 7f * u), CornerRadius(3f * u))
            if (e.santaCrash.phase == "fly" || e.santaCrash.phase == "parachute") {
                drawCircle(Color(0xFFFED7AA), 3f * u, Offset(-5f * u, -5f * u))
                drawCircle(Color(0xFFDC2626), 2.6f * u, Offset(-5f * u, -9f * u))
            }
            drawOval(Color(0xFFB45309).copy(alpha = 0.92f), Offset(18f * u, -3f * u), Size(12f * u, 6f * u))
            drawCircle(Color(0xFFB45309), 2.8f * u, Offset(30f * u, -4f * u))
            drawCircle(Brush.radialGradient(listOf(Color(0xFFEF4444).copy(alpha = 0.95f), Color.Transparent), Offset(33.5f * u, -4f * u), 8f * u), 8f * u, Offset(33.5f * u, -4f * u))
            drawCircle(Color(0xFFFECACA), 1.6f * u, Offset(33.5f * u, -4f * u))
        }
    }
    // Parachute gift drifting down smoothly!
    if (e.santaCrash.paraActive) {
        val px = e.santaCrash.paraX * w; val py = e.santaCrash.paraY * h
        val sway = sin(t * 2.6f) * 8f
        withTransform({ translate(px, py); rotate(sway, Offset.Zero) }) {
            drawArc(Color(0xFFEF4444).copy(alpha = 0.88f), 180f, 180f, true, Offset(-12f * u, -24f * u), Size(24f * u, 18f * u))
            drawArc(Color.White.copy(alpha = 0.90f), 215f, 110f, true, Offset(-12f * u, -24f * u), Size(24f * u, 18f * u))
            drawLine(Color.White.copy(alpha = 0.65f), Offset(-10f * u, -15f * u), Offset(-3f * u, -2f * u), 0.9f * u)
            drawLine(Color.White.copy(alpha = 0.65f), Offset(10f * u, -15f * u), Offset(3f * u, -2f * u), 0.9f * u)
            drawRoundRect(Color(0xFFFACC15), Offset(-6f * u, -2f * u), Size(12f * u, 10f * u), CornerRadius(2f * u))
            drawRect(Color(0xFFEF4444), Offset(-1.2f * u, -2f * u), Size(2.4f * u, 10f * u))
        }
    }

    // Helper to draw upright Santa (dusting off, walking with gift, placing, or departing)
    fun drawStandingSanta(cx: Float, groundY: Float, holdingGift: Boolean, bobY: Float, tiltDeg: Float, alpha: Float = 1f) {
        withTransform({ translate(cx, groundY + bobY); rotate(tiltDeg, Offset(0f, -10f * u)) }) {
            // Boots
            drawRoundRect(Color(0xFF0F172A).copy(alpha = alpha), Offset(-6f * u, -4f * u), Size(5.5f * u, 4f * u), CornerRadius(1.5f * u))
            drawRoundRect(Color(0xFF0F172A).copy(alpha = alpha), Offset(1f * u, -4f * u), Size(5.5f * u, 4f * u), CornerRadius(1.5f * u))
            // Red coat + white trim + black belt
            drawRoundRect(Color(0xFFDC2626).copy(alpha = alpha), Offset(-7f * u, -16f * u), Size(14f * u, 13f * u), CornerRadius(3.5f * u))
            drawRect(Color.White.copy(alpha = alpha), Offset(-7.5f * u, -5.5f * u), Size(15f * u, 2.2f * u))
            drawRect(Color(0xFF0F172A).copy(alpha = alpha), Offset(-7f * u, -10f * u), Size(14f * u, 2f * u))
            // Head + white beard + Santa hat
            drawCircle(Color(0xFFFED7AA).copy(alpha = alpha), 4.2f * u, Offset(0f, -19.5f * u))
            drawArc(Color.White.copy(alpha = alpha), 0f, 180f, true, Offset(-4.2f * u, -20.5f * u), Size(8.4f * u, 6.5f * u))
            val hat = Path().apply { moveTo(-5f * u, -22f * u); lineTo(0f, -29f * u); lineTo(5f * u, -22f * u); close() }
            drawPath(hat, Color(0xFFDC2626).copy(alpha = alpha))
            drawCircle(Color.White.copy(alpha = alpha), 1.8f * u, Offset(0f, -29.5f * u))
            if (holdingGift) {
                drawRoundRect(Color(0xFFFACC15).copy(alpha = alpha), Offset(5f * u, -15f * u), Size(9.5f * u, 8.5f * u), CornerRadius(2f * u))
                drawRect(Color(0xFFEF4444).copy(alpha = alpha), Offset(8.8f * u, -15f * u), Size(2f * u, 8.5f * u))
            }
        }
    }

    val scx = e.santaCrash.x * w
    val colIdx = (e.santaCrash.x * SNOW_COLS).toInt().coerceIn(0, SNOW_COLS - 1)
    val groundAtSanta = snowBaseY + sin(colIdx * 0.22f) * 4f * u + e.snowDimple[colIdx] * u
    when (e.santaCrash.phase) {
        "fall" -> {
            val scy = e.santaCrash.y * h
            rotate(e.santaCrash.rot, Offset(scx, scy)) {
                drawRoundRect(Color(0xFFDC2626), Offset(scx - 6f * u, scy - 7f * u), Size(12f * u, 13f * u), CornerRadius(3f * u))
                drawCircle(Color(0xFFFED7AA), 4f * u, Offset(scx, scy - 10f * u))
            }
            drawRect(Color(0xFFFACC15), Offset(scx + 11f * u, scy - 5f * u), Size(8f * u, 8f * u))
        }
        "stuck" -> {
            drawRoundRect(Color(0xFFFACC15).copy(alpha = 0.92f), Offset(scx + 16f * u, groundAtSanta - 9f * u), Size(10f * u, 9f * u), CornerRadius(2f * u))
            drawRect(Color(0xFFEF4444), Offset(scx + 20f * u, groundAtSanta - 9f * u), Size(2f * u, 9f * u))
            val kickL = sin(t * 14f) * 26f; val kickR = sin(t * 14f + PI.toFloat()) * 26f
            drawArc(Color(0xFFDC2626), 180f, 180f, true, Offset(scx - 8f * u, groundAtSanta - 8f * u), Size(16f * u, 14f * u))
            drawRect(Color.White, Offset(scx - 9f * u, groundAtSanta - 3f * u), Size(18f * u, 3f * u))
            rotate(-14f + kickL, Offset(scx - 4f * u, groundAtSanta - 7f * u)) {
                drawRect(Color(0xFFDC2626), Offset(scx - 6f * u, groundAtSanta - 19f * u), Size(4.5f * u, 12f * u))
                drawRoundRect(Color(0xFF0F172A), Offset(scx - 8f * u, groundAtSanta - 25f * u), Size(7.5f * u, 6f * u), CornerRadius(2f * u))
            }
            rotate(14f + kickR, Offset(scx + 4f * u, groundAtSanta - 7f * u)) {
                drawRect(Color(0xFFDC2626), Offset(scx + 2f * u, groundAtSanta - 19f * u), Size(4.5f * u, 12f * u))
                drawRoundRect(Color(0xFF0F172A), Offset(scx + 1f * u, groundAtSanta - 25f * u), Size(7.5f * u, 6f * u), CornerRadius(2f * u))
            }
        }
        "climb_out" -> {
            drawRoundRect(Color(0xFFFACC15).copy(alpha = 0.92f), Offset(scx + 16f * u, groundAtSanta - 9f * u), Size(10f * u, 9f * u), CornerRadius(2f * u))
            drawRect(Color(0xFFEF4444), Offset(scx + 20f * u, groundAtSanta - 9f * u), Size(2f * u, 9f * u))
            val hop = -sin((1f - (e.santaCrash.timer / 0.85f).coerceIn(0f, 1f)) * PI.toFloat()) * 14f * u
            drawStandingSanta(scx, groundAtSanta, holdingGift = false, bobY = hop, tiltDeg = sin(t * 18f) * 8f)
        }
        "dust_off" -> {
            // Dusting snow off his coat & butt before picking up the gift!
            val picked = e.santaCrash.timer < 0.40f
            if (!picked) {
                drawRoundRect(Color(0xFFFACC15).copy(alpha = 0.92f), Offset(scx + 16f * u, groundAtSanta - 9f * u), Size(10f * u, 9f * u), CornerRadius(2f * u))
                drawRect(Color(0xFFEF4444), Offset(scx + 20f * u, groundAtSanta - 9f * u), Size(2f * u, 9f * u))
            }
            drawStandingSanta(scx, groundAtSanta, holdingGift = picked, bobY = 0f, tiltDeg = sin(t * 16f) * 10f)
        }
        "walk" -> {
            val waddle = sin(t * 11f)
            drawStandingSanta(scx, groundAtSanta, holdingGift = true, bobY = -abs(waddle) * 2.5f * u, tiltDeg = waddle * 7f)
        }
        "place" -> {
            // Placed the gift! Happy little bounce & golden sparkle
            drawStandingSanta(scx, groundAtSanta, holdingGift = false, bobY = -abs(sin(t * 8f)) * 3f * u, tiltDeg = 0f)
            drawSparkle4(scx + 18f * u, groundAtSanta - 12f * u, (6f + sin(t * 12f) * 2f) * u, Color(0xFFFDE047).copy(alpha = 0.9f))
        }
        "depart" -> {
            val a = (e.santaCrash.timer / 1.1f).coerceIn(0f, 1f)
            drawStandingSanta(scx, e.santaCrash.y * h, holdingGift = false, bobY = 0f, tiltDeg = -8f, alpha = a)
        }
    }
}

private fun DrawScope.drawCny(e: ConsoleAmbientEngine, w: Float, h: Float, isDark: Boolean, hasWallpaper: Boolean) {
    val t = e.time; val u = density
    if (!hasWallpaper) drawRect(Brush.verticalGradient(listOf(Color(0xFF7F1D1D).copy(alpha = if (isDark) 0.42f else 0.11f), Color.Transparent)))
    drawFireworksLayer(e, w, h, isDark)
    for (rp in e.redPacketPool) {
        val rx = (rp.x + sin(t * 1.1f + rp.phase) * 0.02f) * w; val ry = rp.y * h; val s = rp.size * u * 0.65f
        rotate(rp.rot, Offset(rx, ry)) {
            drawRoundRect(Color(0xFFDC2626).copy(alpha = 0.84f), Offset(rx - s * 0.45f, ry - s * 0.65f), Size(s * 0.9f, s * 1.3f), CornerRadius(2f * u))
            drawCircle(Color(0xFFFDE047), 1.6f * u, Offset(rx, ry - s * 0.1f))
        }
    }
    for (p in e.goldDustPool) {
        val tw = 0.4f + 0.6f * ((sin(t * p.aux + p.phase) + 1f) * 0.5f)
        drawSparkle4(p.x * w, p.y * h, p.size * u * 0.85f, Color(0xFFFDE047).copy(alpha = p.alpha * tw * 0.82f))
    }
    // Hanging swaying lanterns (top-right)
    for ((lx, topY, ph) in listOf(Triple(w * 0.74f, 12f * u, 0f), Triple(w * 0.88f, 20f * u, 1.3f))) {
        val sway = sin(t * 1.6f + ph) * 6.5f
        withTransform({ translate(lx, topY); rotate(sway, Offset.Zero) }) {
            drawLine(Color(0xFFFDE047).copy(alpha = 0.78f), Offset.Zero, Offset(0f, 16f * u), 1.4f * u)
            drawCircle(Brush.radialGradient(listOf(Color(0xFFFB923C).copy(alpha = 0.48f), Color.Transparent), Offset(0f, 32f * u), 40f * u), 40f * u, Offset(0f, 32f * u))
            drawOval(Color(0xFFDC2626).copy(alpha = 0.88f), Offset(-14f * u, 20f * u), Size(28f * u, 24f * u))
            drawRect(Color(0xFFFDE047), Offset(-6f * u, 18f * u), Size(12f * u, 3f * u))
            drawRect(Color(0xFFFDE047), Offset(-5f * u, 43f * u), Size(10f * u, 3f * u))
            drawLine(Color(0xFFF87171), Offset(0f, 46f * u), Offset(sin(t * 2.4f + ph) * 3.5f * u, 60f * u), 1.8f * u)
        }
    }
}

private fun DrawScope.drawValentine(e: ConsoleAmbientEngine, w: Float, h: Float, isDark: Boolean, hasWallpaper: Boolean) {
    val t = e.time; val u = density
    if (!hasWallpaper) drawRect(Brush.linearGradient(listOf(Color(0xFF9D174D).copy(alpha = if (isDark) 0.32f else 0.14f), Color(0xFF581C87).copy(alpha = if (isDark) 0.24f else 0.08f))))
    for (p in e.heartPool) {
        val x = (p.x + sin(t * 1.1f + p.phase) * 0.025f) * w; val y = p.y * h; val s = p.size * u * 0.65f
        val col = if (p.aux > 0.5f) Color(0xFFF472B6) else Color(0xFFFB7185)
        drawCircle(Brush.radialGradient(listOf(col.copy(alpha = p.alpha * 0.40f), Color.Transparent), Offset(x, y), s * 2.2f), s * 2.2f, Offset(x, y))
        val hp = Path().apply {
            moveTo(x, y + s * 0.32f)
            cubicTo(x - s, y - s * 0.4f, x - s * 0.62f, y - s * 1.15f, x, y - s * 0.45f)
            cubicTo(x + s * 0.62f, y - s * 1.15f, x + s, y - s * 0.4f, x, y + s * 0.32f)
        }
        drawPath(hp, col.copy(alpha = p.alpha * if (isDark) 0.82f else 0.62f))
    }
    for (s in e.starPool.take(20)) {
        val tw = 0.2f + 0.8f * ((sin(t * s.aux + s.phase) + 1f) * 0.5f)
        drawSparkle4(s.x * w, s.y * h, s.size * u * 1.4f * tw, Color(0xFFFCE7F3).copy(alpha = tw * 0.72f))
    }
    drawFireworksLayer(e, w, h, isDark)
    if (e.santaCrash.meteorActive && e.santaCrash.meteorLife > 0f) {
        val mx = e.santaCrash.meteorX * w; val my = e.santaCrash.meteorY * h; val a = e.santaCrash.meteorLife.coerceIn(0f, 1f)
        drawLine(
            Brush.linearGradient(listOf(Color(0xFFFCE7F3).copy(alpha = a), Color(0xFFF472B6).copy(alpha = a * 0.5f), Color.Transparent), Offset(mx, my), Offset(mx - e.santaCrash.meteorVx * w * 0.15f, my - e.santaCrash.meteorVy * h * 0.15f)),
            Offset(mx, my), Offset(mx - e.santaCrash.meteorVx * w * 0.15f, my - e.santaCrash.meteorVy * h * 0.15f), 2.2f * u, StrokeCap.Round
        )
        drawSparkle4(mx, my, 5.5f * u * a, Color.White.copy(alpha = a))
    }
}

private fun DrawScope.drawSakuraWeek(e: ConsoleAmbientEngine, w: Float, h: Float, isDark: Boolean, hasWallpaper: Boolean) {
    if (!hasWallpaper) drawRect(Brush.verticalGradient(listOf((if (isDark) Color(0xFF9D174D) else Color(0xFFFBCFE8)).copy(alpha = if (isDark) 0.24f else 0.30f), Color.Transparent)))
    if (e.sakuraGustStrength > 0.05f) {
        val a = e.sakuraGustStrength * (if (isDark) 0.12f else 0.10f)
        drawRect(Brush.linearGradient(listOf(Color(0xFFFDE68A).copy(alpha = a), Color.Transparent), Offset(w, 0f), Offset(0f, h)))
    }
    drawPetals(e, w, h, isDark, 1f)
}

private fun DrawScope.drawDragonBoat(e: ConsoleAmbientEngine, w: Float, h: Float, isDark: Boolean, hasWallpaper: Boolean) {
    val t = e.time; val u = density
    if (!hasWallpaper) drawRect(Brush.verticalGradient(listOf(Color.Transparent, Color(0xFF064E3B).copy(alpha = if (isDark) 0.36f else 0.12f))))
    // Bamboo leaves
    for (p in e.sakuraPool.take(22)) {
        val cx = p.x * w; val cy = p.y * h; val pw = p.size * u * 0.85f; val ph = pw * 0.24f
        rotate(p.rot, Offset(cx, cy)) {
            drawOval((if (isDark) Color(0xFF34D399) else Color(0xFF059669)).copy(alpha = p.alpha * 0.72f), Offset(cx - pw * 0.5f, cy - ph * 0.5f), Size(pw, ph))
        }
    }
    // River waves
    for (k in 0 until 4) {
        val path = Path(); val baseY = h * (0.83f + k * 0.042f)
        for (i in 0..28) {
            val x = i / 28f * w; val y = baseY + sin(i * 0.45f + t * (1.5f + k * 0.3f) + k) * 4.5f * u
            if (i == 0) path.moveTo(x, y) else path.lineTo(x, y)
        }
        drawPath(path, (if (isDark) Color(0xFF2DD4BF) else Color(0xFF0D9488)).copy(alpha = 0.38f - k * 0.06f), style = Stroke(1.8f * u))
    }
    // Dragon boat(s) gliding across the river (single or random twin-boat race!)
    fun drawBoatAt(bx: Float, by: Float, hullColor: Color, phaseOff: Float) {
        withTransform({ translate(bx, by); rotate(sin(t * 2.8f + phaseOff) * 1.8f, Offset.Zero) }) {
            val hull = Path().apply {
                moveTo(-34f * u, 2f * u); quadraticTo(0f, 11f * u, 36f * u, 2f * u)
                lineTo(31f * u, -3.5f * u); quadraticTo(0f, 3f * u, -31f * u, -3.5f * u); close()
            }
            drawPath(hull, hullColor)
            drawLine(Color(0xFFFBBF24), Offset(-32f * u, -2f * u), Offset(-38f * u, -14f * u), 2.2f * u, StrokeCap.Round)
            val head = Path().apply { moveTo(32f * u, -2f * u); quadraticTo(42f * u, -13f * u, 47f * u, -10f * u); lineTo(42f * u, -4f * u); close() }
            drawPath(head, Color(0xFFF59E0B))
            val swing = sin(t * 6.5f + phaseOff)
            for (p in 0 until 4) {
                val px = (-18f + p * 12f) * u
                drawCircle(Color(0xFFFEF08A), 2.2f * u, Offset(px, -6f * u))
                drawLine(Color(0xFFFDE047), Offset(px, -3.5f * u), Offset(px + (-3f + swing * 6.5f) * u, (9f + abs(swing) * 2f) * u), 1.5f * u, StrokeCap.Round)
            }
        }
    }
    if (e.boatCooldown <= 0f) {
        drawBoatAt(e.boatX * w, h * 0.88f + sin(t * 2.8f) * 3f * u, Color(0xFFDC2626).copy(alpha = 0.90f), 0f)
        if (e.boatRaceSecond) {
            drawBoatAt((e.boatX - 0.16f) * w, h * 0.84f + sin(t * 3.1f + 1.2f) * 2.5f * u, Color(0xFF0284C7).copy(alpha = 0.86f), 1.2f)
        }
    }
    // Random leaping golden carp out of the river waves!
    if (e.fish.active) {
        val fx = e.fish.x * w; val fy = e.fish.y * h
        val angle = (atan2(e.fish.vy, e.fish.vx) * 180.0 / PI).toFloat()
        rotate(angle, Offset(fx, fy)) {
            drawOval(Color(0xFFFBBF24).copy(alpha = 0.88f), Offset(fx - 7f * u, fy - 3f * u), Size(14f * u, 6f * u))
            val tail = Path().apply { moveTo(fx - 7f * u, fy); lineTo(fx - 12f * u, fy - 3.5f * u); lineTo(fx - 12f * u, fy + 3.5f * u); close() }
            drawPath(tail, Color(0xFFF59E0B).copy(alpha = 0.88f))
        }
    }
}

private fun DrawScope.drawMidAutumn(e: ConsoleAmbientEngine, w: Float, h: Float, isDark: Boolean, hasWallpaper: Boolean) {
    val t = e.time; val u = density
    if (!hasWallpaper) drawRect(Brush.verticalGradient(listOf((if (isDark) Color(0xFF1E1B4B) else Color(0xFF6366F1)).copy(alpha = if (isDark) 0.52f else 0.11f), Color.Transparent)))
    drawStars(e, w, h, isDark, 0.85f)
    val mc = Offset(w * 0.78f, h * 0.20f); val mr = 27f * u
    drawCircle(Brush.radialGradient(listOf(Color(0xFFFDE047).copy(alpha = 0.46f), Color(0xFFFBBF24).copy(alpha = 0.14f), Color.Transparent), mc, mr * 3.8f), mr * 3.8f, mc)
    drawCircle(Color(0xFFFEF9C3).copy(alpha = 0.90f), mr, mc)
    if (e.santaCrash.meteorActive && e.santaCrash.meteorLife > 0f) {
        val mx = e.santaCrash.meteorX * w; val my = e.santaCrash.meteorY * h; val a = e.santaCrash.meteorLife.coerceIn(0f, 1f)
        drawLine(
            Brush.linearGradient(listOf(Color(0xFFFEF9C3).copy(alpha = a), Color.Transparent), Offset(mx, my), Offset(mx - e.santaCrash.meteorVx * w * 0.15f, my - e.santaCrash.meteorVy * h * 0.15f)),
            Offset(mx, my), Offset(mx - e.santaCrash.meteorVx * w * 0.15f, my - e.santaCrash.meteorVy * h * 0.15f), 2.2f * u, StrokeCap.Round
        )
        drawSparkle4(mx, my, 5.5f * u * a, Color.White.copy(alpha = a))
    }
    for (p in e.lanternPool) {
        val lx = (p.x + sin(t * 0.8f + p.phase) * 0.025f) * w; val ly = p.y * h; val s = p.size * u * 0.65f
        val fl = 0.85f + 0.15f * sin(t * 7f + p.phase)
        drawCircle(Brush.radialGradient(listOf(Color(0xFFFB923C).copy(alpha = p.alpha * 0.52f * fl), Color.Transparent), Offset(lx, ly), s * 2.8f), s * 2.8f, Offset(lx, ly))
        drawRoundRect(Color(0xFFF97316).copy(alpha = p.alpha * 0.82f), Offset(lx - s * 0.5f, ly - s * 0.65f), Size(s, s * 1.25f), CornerRadius(2.5f * u))
        drawCircle(Color(0xFFFEF9C3).copy(alpha = p.alpha * fl), s * 0.26f, Offset(lx, ly + s * 0.25f))
    }
}

private fun DrawScope.drawHalloween(e: ConsoleAmbientEngine, w: Float, h: Float, isDark: Boolean, hasWallpaper: Boolean) {
    val t = e.time; val u = density
    if (!hasWallpaper) drawRect(Brush.verticalGradient(listOf(Color(0xFF4C1D95).copy(alpha = if (isDark) 0.48f else 0.11f), Color(0xFF7C2D12).copy(alpha = if (isDark) 0.22f else 0.05f))))
    for (sp in e.magicSparkPool) {
        val tw = 0.4f + 0.6f * sin(t * 4f + sp.phase)
        val col = if (sp.aux > 0.5f) Color(0xFFFB923C) else Color(0xFFC084FC)
        drawCircle(col.copy(alpha = tw * 0.78f), sp.size * u * 0.52f, Offset(sp.x * w, sp.y * h))
    }
    for (b in e.batPool) {
        val bx = b.x * w; val by = (b.y + sin(t * 3f + b.phase) * 0.025f) * h; val bs = b.size * u * 0.65f
        val flap = sin(t * 11f + b.phase) * 4f * u
        val bp = Path().apply {
            moveTo(bx - bs, by - flap); quadraticTo(bx - bs * 0.4f, by - 3.5f * u, bx, by)
            quadraticTo(bx + bs * 0.4f, by - 3.5f * u, bx + bs, by - flap)
        }
        drawPath(bp, (if (isDark) Color(0xFFD8B4FE) else Color(0xFF581C87)).copy(alpha = 0.72f), style = Stroke(2f * u, cap = StrokeCap.Round))
    }
    val px = w * 0.79f; val py = h * 0.87f; val pulse = 0.78f + 0.22f * sin(t * 5f)
    drawCircle(Brush.radialGradient(listOf(Color(0xFFFB923C).copy(alpha = 0.52f * pulse), Color.Transparent), Offset(px, py), 56f * u), 56f * u, Offset(px, py))
    drawOval(Color(0xFFEA580C).copy(alpha = 0.88f), Offset(px - 24f * u, py - 18f * u), Size(48f * u, 36f * u))
    drawRect(Color(0xFF16A34A), Offset(px - 3f * u, py - 24f * u), Size(6f * u, 7f * u))
    val glowCol = Color(0xFFFEF9C3).copy(alpha = 0.96f * pulse)
    val eL = Path().apply { moveTo(px - 10f * u, py - 2f * u); lineTo(px - 6f * u, py - 9f * u); lineTo(px - 2f * u, py - 2f * u); close() }
    val eR = Path().apply { moveTo(px + 2f * u, py - 2f * u); lineTo(px + 6f * u, py - 9f * u); lineTo(px + 10f * u, py - 2f * u); close() }
    drawPath(eL, glowCol); drawPath(eR, glowCol)
    drawArc(glowCol, 20f, 140f, false, Offset(px - 9f * u, py - 2f * u), Size(18f * u, 14f * u), style = Stroke(2f * u, cap = StrokeCap.Round))
    // Cute translucent floating Halloween ghost drifting across!
    if (e.ghost.active) {
        val gx = e.ghost.x * w; val gy = (e.ghost.y + sin(t * 2.8f) * 0.025f) * h
        val gp = Path().apply {
            moveTo(gx - 10f * u, gy + 12f * u)
            lineTo(gx - 10f * u, gy - 2f * u)
            quadraticTo(gx - 10f * u, gy - 14f * u, gx, gy - 14f * u)
            quadraticTo(gx + 10f * u, gy - 14f * u, gx + 10f * u, gy - 2f * u)
            lineTo(gx + 10f * u, gy + 12f * u)
            quadraticTo(gx + 5f * u, gy + 7f * u, gx, gy + 12f * u)
            quadraticTo(gx - 5f * u, gy + 7f * u, gx - 10f * u, gy + 12f * u)
            close()
        }
        drawPath(gp, Color(0xFFF3E8FF).copy(alpha = if (isDark) 0.42f else 0.52f))
        drawCircle(Color(0xFF1E1B4B).copy(alpha = 0.78f), 1.6f * u, Offset(gx - 3.5f * u, gy - 4f * u))
        drawCircle(Color(0xFF1E1B4B).copy(alpha = 0.78f), 1.6f * u, Offset(gx + 3.5f * u, gy - 4f * u))
    }
}

// ---------------------------------------------------------------------------
// Shared Vector Helpers
// ---------------------------------------------------------------------------

private fun DrawScope.drawStars(e: ConsoleAmbientEngine, w: Float, h: Float, isDark: Boolean, alphaMul: Float) {
    val col = if (isDark) Color(0xFFE0E7FF) else Color(0xFF4F46E5)
    for (s in e.starPool) {
        val tw = 0.35f + 0.65f * ((sin(e.time * s.aux + s.phase) + 1f) * 0.5f)
        drawCircle(col.copy(alpha = s.alpha * tw * alphaMul * if (isDark) 0.75f else 0.38f), s.size * density * 0.42f, Offset(s.x * w, s.y * h))
    }
}

private fun DrawScope.drawPetals(e: ConsoleAmbientEngine, w: Float, h: Float, isDark: Boolean, alphaMul: Float) {
    val col = if (isDark) Color(0xFFF9A8D4) else Color(0xFFEC4899)
    for (p in e.sakuraPool) {
        val cx = p.x * w; val cy = p.y * h; val pw = p.size * density * 0.62f; val ph = pw * 0.56f
        rotate(p.rot, Offset(cx, cy)) {
            drawOval(col.copy(alpha = p.alpha * alphaMul * if (isDark) 0.78f else 0.54f), Offset(cx - pw * 0.5f, cy - ph * 0.5f), Size(pw, ph))
        }
    }
}

private fun DrawScope.drawStarPath(cx: Float, cy: Float, r: Float, color: Color) {
    val path = Path().apply {
        for (i in 0 until 10) {
            val rad = if (i % 2 == 0) r else r * 0.42f
            val ang = (-PI / 2.0 + PI * i / 5.0).toFloat()
            val x = cx + cos(ang) * rad; val y = cy + sin(ang) * rad
            if (i == 0) moveTo(x, y) else lineTo(x, y)
        }
        close()
    }
    drawPath(path, color)
}

private fun DrawScope.drawSparkle4(cx: Float, cy: Float, r: Float, color: Color) {
    val path = Path().apply {
        moveTo(cx, cy - r); quadraticTo(cx, cy, cx + r, cy)
        quadraticTo(cx, cy, cx, cy + r); quadraticTo(cx, cy, cx - r, cy)
        quadraticTo(cx, cy, cx, cy - r); close()
    }
    drawPath(path, color)
}
