package com.phantom.sentinelx.ui.components

import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.gestures.detectDragGestures
import androidx.compose.foundation.gestures.detectTapGestures
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.unit.dp
import com.phantom.sentinelx.ui.theme.Px
import kotlin.math.cos
import kotlin.math.hypot
import kotlin.math.sin

/**
 * Cybernetic red retina eye. Purely the visual front-end of the REAL device scan:
 * tapping calls [onScan]; while [scanning] a beam sweeps over the eye. It shows no numbers of its own.
 * The pupil follows the finger (touch-responsive).
 */
@Composable
fun RetinaScanner(scanning: Boolean, onScan: () -> Unit, modifier: Modifier = Modifier) {
    val t = rememberInfiniteTransition(label = "retina")
    val spin by t.animateFloat(0f, 360f, infiniteRepeatable(tween(14000, easing = LinearEasing)), label = "spin")
    val spin2 by t.animateFloat(360f, 0f, infiniteRepeatable(tween(9000, easing = LinearEasing)), label = "spin2")
    val beam by t.animateFloat(-1f, 1f, infiniteRepeatable(tween(1400, easing = LinearEasing), RepeatMode.Reverse), label = "beam")
    val pulse by t.animateFloat(0.85f, 1.0f, infiniteRepeatable(tween(1800), RepeatMode.Reverse), label = "iris")
    var look by remember { mutableStateOf(Offset.Zero) }   // -1..1 in both axes

    Box(
        modifier
            .fillMaxWidth()
            .height(230.dp)
            .pointerInput(Unit) {
                detectTapGestures(
                    onPress = { p ->
                        look = Offset(
                            ((p.x / size.width) - 0.5f) * 2f, ((p.y / size.height) - 0.5f) * 2f
                        )
                    },
                    onTap = { onScan() }
                )
            }
            .pointerInput(Unit) {
                detectDragGestures { change, _ ->
                    look = Offset(
                        (((change.position.x / size.width) - 0.5f) * 2f).coerceIn(-1f, 1f),
                        (((change.position.y / size.height) - 0.5f) * 2f).coerceIn(-1f, 1f)
                    )
                }
            }
    ) {
        Canvas(Modifier.matchParentSize()) {
            val c = center
            val R = minOf(size.width, size.height) / 2f * 0.94f
            val red = Px.Red
            // atmosphere
            drawCircle(
                Brush.radialGradient(listOf(red.copy(alpha = 0.26f), Px.BlueDeep.copy(alpha = 0.18f), Color.Transparent), c, R * 1.25f),
                radius = R * 1.25f, center = c
            )
            // rotating dashed HUD rings
            rotate(spin, c) {
                for (i in 0 until 24) {
                    drawArc(
                        red.copy(alpha = 0.85f), i * 15f, 9f, false,
                        topLeft = Offset(c.x - R, c.y - R), size = Size(R * 2, R * 2), style = Stroke(2.5.dp.toPx())
                    )
                }
            }
            rotate(spin2, c) {
                val r2 = R * 0.84f
                for (i in 0 until 8) {
                    drawArc(
                        Px.Blue.copy(alpha = 0.85f), i * 45f, 28f, false,
                        topLeft = Offset(c.x - r2, c.y - r2), size = Size(r2 * 2, r2 * 2), style = Stroke(1.5.dp.toPx(), cap = StrokeCap.Round)
                    )
                }
            }
            // iris
            val ir = R * 0.62f * pulse
            drawCircle(
                Brush.radialGradient(listOf(Color(0xFF1A0206), Px.RedDeep, red, Color(0xFF3A0510)), c, ir),
                radius = ir, center = c
            )
            val pr = R * 0.22f
            for (i in 0 until 110) {
                val a = i * (Math.PI * 2 / 110.0)
                val wob = 0.55f + 0.45f * kotlin.math.abs((sin(i * 12.9898f) * 43758.545f) % 1f)
                val r0 = pr * 1.05f
                val r1 = ir * (0.7f + 0.3f * wob)
                drawLine(
                    Color(0xFFFF8A9B).copy(alpha = 0.10f + 0.25f * wob),
                    Offset(c.x + (r0 * cos(a)).toFloat(), c.y + (r0 * sin(a)).toFloat()),
                    Offset(c.x + (r1 * cos(a)).toFloat(), c.y + (r1 * sin(a)).toFloat()), 1.dp.toPx()
                )
            }
            drawCircle(red, radius = ir, center = c, style = Stroke(2.dp.toPx()))
            // pupil follows touch
            val maxOff = ir - pr - 4.dp.toPx()
            val len = hypot(look.x, look.y)
            val k = if (len > 1f) 1f / len else 1f
            val pc = Offset(c.x + look.x * k * maxOff * 0.6f, c.y + look.y * k * maxOff * 0.6f)
            drawCircle(Color.Black, radius = pr, center = pc)
            drawCircle(red.copy(alpha = 0.9f), radius = pr, center = pc, style = Stroke(2.dp.toPx()))
            drawCircle(Color.White.copy(alpha = 0.85f), radius = pr * 0.16f, center = Offset(pc.x - pr * 0.35f, pc.y - pr * 0.35f))
            // crosshair through the pupil
            val ch = Px.Blue.copy(alpha = 0.6f)
            drawLine(ch, Offset(c.x - R, pc.y), Offset(c.x + R, pc.y), 1.dp.toPx())
            drawLine(ch, Offset(pc.x, c.y - R), Offset(pc.x, c.y + R), 1.dp.toPx())
            // scan beam (only while a real scan is running)
            if (scanning) {
                val y = c.y + beam * ir
                drawRect(
                    Brush.verticalGradient(
                        listOf(Color.Transparent, Px.Blue.copy(alpha = 0.6f), Color.Transparent),
                        startY = y - 26.dp.toPx(), endY = y + 26.dp.toPx()
                    ),
                    topLeft = Offset(c.x - R, y - 26.dp.toPx()), size = Size(R * 2, 52.dp.toPx())
                )
                drawLine(Px.BlueGlow, Offset(c.x - ir, y), Offset(c.x + ir, y), 2.dp.toPx())
            }
        }
    }
}
