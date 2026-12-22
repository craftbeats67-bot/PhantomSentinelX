package com.phantom.sentinelx.ui.components

import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.unit.dp
import com.phantom.sentinelx.ui.theme.Px

/**
 * Neural-network style visualization of the on-device rule engine:
 * inputs (logs, DNS, IPs, apps) -> correlation rules -> verdict. It is a diagram, it carries no data;
 * signal pulses animate only while the analyzer is really running ([running]).
 */
@Composable
fun NeuralGraph(running: Boolean, modifier: Modifier = Modifier) {
    val t = rememberInfiniteTransition(label = "neural")
    val phase by t.animateFloat(0f, 1f, infiniteRepeatable(tween(2200, easing = LinearEasing)), label = "ph")
    Canvas(modifier.fillMaxWidth().height(150.dp)) {
        val layers = intArrayOf(4, 6, 6, 3)
        val w = size.width
        val h = size.height
        val pad = 14.dp.toPx()
        fun pos(l: Int, i: Int): Offset {
            val x = pad + (w - 2 * pad) * l / (layers.size - 1)
            val y = pad + (h - 2 * pad) * (i + 0.5f) / layers[l]
            return Offset(x, y)
        }
        // edges
        for (l in 0 until layers.size - 1) {
            for (i in 0 until layers[l]) for (j in 0 until layers[l + 1]) {
                val a = pos(l, i)
                val b = pos(l + 1, j)
                drawLine(Px.Red.copy(alpha = 0.16f), a, b, 1.dp.toPx())
                if (running && (i * 3 + j * 5 + l) % 4 == 0) {
                    val q = (phase + (i * 7 + j * 3) % 10 / 10f) % 1f
                    val p = Offset(a.x + (b.x - a.x) * q, a.y + (b.y - a.y) * q)
                    drawCircle(Px.Red.copy(alpha = 0.35f), 5.dp.toPx(), p)
                    drawCircle(Px.Silver, 1.8.dp.toPx(), p)
                }
            }
        }
        // nodes
        for (l in layers.indices) for (i in 0 until layers[l]) {
            val p = pos(l, i)
            drawCircle(Px.Red.copy(alpha = 0.25f), 8.dp.toPx(), p)
            drawCircle(Px.Black, 4.5.dp.toPx(), p)
            drawCircle(if (l == layers.size - 1) Px.Silver else Px.Red, 4.5.dp.toPx(), p, style = androidx.compose.ui.graphics.drawscope.Stroke(1.6.dp.toPx()))
        }
    }
}
