package com.phantom.sentinelx.ui.components

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.input.pointer.PointerEventPass
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalDensity
import com.phantom.sentinelx.sound.Sfx
import com.phantom.sentinelx.sound.SoundEngine
import com.phantom.sentinelx.ui.theme.Px
import kotlin.math.PI
import kotlin.math.cos
import kotlin.math.sin
import kotlin.random.Random

private class Bolt(val pts: List<Offset>, val color: Color)

private class Spark(val origin: Offset, val born: Long, val bolts: List<Bolt>)

private const val LIFE_NS = 480_000_000L
private const val MAX_SPARKS = 6

/**
 * Wraps the whole app. Every touch-down anywhere shows a blue/red electric lightning burst with a
 * zap sound. It only observes touches (never consumes them), so buttons and scrolling work as before.
 * Frames are drawn only while a burst is alive, so it costs nothing when idle.
 */
@Composable
fun ElectricTouch(content: @Composable () -> Unit) {
    val sparks = remember { mutableStateListOf<Spark>() }
    var now by remember { mutableLongStateOf(0L) }
    val dp = LocalDensity.current.density
    val rnd = remember { Random(System.nanoTime()) }

    LaunchedEffect(sparks.size) {
        while (sparks.isNotEmpty()) {
            withFrameNanos { t ->
                now = t
                sparks.removeAll { t - it.born > LIFE_NS }
            }
        }
    }

    fun spawn(at: Offset) {
        if (!SoundEngine.touchFx) return
        val t0 = System.nanoTime()
        val bolts = ArrayList<Bolt>()
        val count = 7
        val base = rnd.nextFloat() * (2 * PI).toFloat()
        for (i in 0 until count) {
            val ang = base + i * (2 * PI.toFloat() / count) + (rnd.nextFloat() - 0.5f) * 0.5f
            val len = (46f + rnd.nextFloat() * 78f) * dp
            val color = if (i % 2 == 0) Px.Blue else Px.Red
            bolts.add(Bolt(jag(at, ang, len, rnd), color))
            if (rnd.nextFloat() < 0.5f) {                       // short side branch
                val mid = bolts.last().pts[3]
                bolts.add(Bolt(jag(mid, ang + (rnd.nextFloat() - 0.5f) * 1.6f, len * 0.45f, rnd, 4), color))
            }
        }
        if (sparks.size >= MAX_SPARKS) sparks.removeAt(0)
        sparks.add(Spark(at, t0, bolts))
        now = t0
        SoundEngine.play(if (rnd.nextBoolean()) Sfx.ZAP1 else Sfx.ZAP2)
    }

    Box(
        Modifier
            .fillMaxSize()
            .pointerInput(Unit) {
                awaitPointerEventScope {
                    while (true) {
                        val ev = awaitPointerEvent(PointerEventPass.Initial)
                        for (c in ev.changes) if (c.pressed && !c.previousPressed) spawn(c.position)
                    }
                }
            }
    ) {
        content()
        Canvas(Modifier.fillMaxSize()) {
            val t = now
            for (s in sparks) {
                val p = ((t - s.born).toFloat() / LIFE_NS).coerceIn(0f, 1f)
                val fade = (1f - p)
                val flick = if (((t - s.born) / 40_000_000L) % 2L == 0L) 1f else 0.62f
                val a = fade * flick
                // shockwave ring in both colours
                drawCircle(Px.Blue.copy(alpha = 0.55f * fade), radius = (8f + 64f * p) * dp, center = s.origin, style = Stroke(2f * dp))
                drawCircle(Px.Red.copy(alpha = 0.40f * fade), radius = (4f + 42f * p) * dp, center = s.origin, style = Stroke(1.5f * dp))
                // core flash
                drawCircle(Color.White.copy(alpha = 0.55f * fade * fade), radius = 9f * dp * (1f - 0.5f * p), center = s.origin)
                for (b in s.bolts) {
                    for (i in 0 until b.pts.size - 1) {
                        val p0 = b.pts[i]
                        val p1 = b.pts[i + 1]
                        drawLine(b.color.copy(alpha = 0.18f * a), p0, p1, 11f * dp, StrokeCap.Round)
                        drawLine(b.color.copy(alpha = 0.55f * a), p0, p1, 4.5f * dp, StrokeCap.Round)
                        drawLine(Color.White.copy(alpha = 0.95f * a), p0, p1, 1.4f * dp, StrokeCap.Round)
                    }
                }
            }
        }
    }
}

/** Zig-zag polyline from [from] in direction [ang], [n] segments, jitter grows toward the tip. */
private fun jag(from: Offset, ang: Float, len: Float, rnd: Random, n: Int = 8): List<Offset> {
    val dx = cos(ang)
    val dy = sin(ang)
    val px = -dy
    val py = dx
    val out = ArrayList<Offset>(n + 1)
    out.add(from)
    for (i in 1..n) {
        val f = i / n.toFloat()
        val j = if (i == n) 0f else (rnd.nextFloat() - 0.5f) * 0.34f * len * (0.35f + f)
        out.add(Offset(from.x + dx * len * f + px * j, from.y + dy * len * f + py * j))
    }
    return out
}
