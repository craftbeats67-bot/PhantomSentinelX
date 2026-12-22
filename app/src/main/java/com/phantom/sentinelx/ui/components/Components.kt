package com.phantom.sentinelx.ui.components

import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.interaction.collectIsPressedAsState
import androidx.compose.runtime.remember
import com.phantom.sentinelx.sound.Sfx
import com.phantom.sentinelx.sound.SoundEngine
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.rotate
import androidx.compose.ui.graphics.drawscope.scale
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.phantom.sentinelx.core.Fmt
import com.phantom.sentinelx.data.EventView
import com.phantom.sentinelx.data.Severity
import com.phantom.sentinelx.ui.theme.Px
import kotlin.math.cos
import kotlin.math.sin

fun sevColor(s: Int): Color = when (s) {
    Severity.INFO -> Px.Purple
    Severity.LOW -> Px.Cyan
    Severity.MEDIUM -> Px.Amber
    Severity.HIGH -> Px.RedSoft
    else -> Px.Red
}

@Composable
fun GlassCard(
    modifier: Modifier = Modifier,
    border: Color = Px.Red,
    onClick: (() -> Unit)? = null,
    content: @Composable ColumnScope.() -> Unit
) {
    val shape = RoundedCornerShape(16.dp)
    var m = modifier
        .clip(shape)
        .background(Color(0xCC050104), shape)
        .background(
            Brush.verticalGradient(listOf(border.copy(alpha = 0.14f), Color.White.copy(alpha = 0.02f))),
            shape
        )
        .border(1.dp, Brush.linearGradient(listOf(border.copy(alpha = 0.75f), Px.Blue.copy(alpha = 0.55f))), shape)
        .drawWithContent {
            drawContent()
            // sci-fi corner brackets
            val l = 14.dp.toPx()
            val sw = 2.dp.toPx()
            val c = border.copy(alpha = 0.95f)
            val w = size.width
            val h = size.height
            drawLine(c, Offset(0f, 0f), Offset(l, 0f), sw)
            drawLine(c, Offset(0f, 0f), Offset(0f, l), sw)
            val cb = Px.Blue.copy(alpha = 0.95f)
            drawLine(cb, Offset(w, h), Offset(w - l, h), sw)
            drawLine(cb, Offset(w, h), Offset(w, h - l), sw)
        }
    if (onClick != null) m = m.clickable { onClick() }
    Column(m.padding(14.dp), content = content)
}

@Composable
fun NeonButton(
    text: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    color: Color = Px.Red,
    filled: Boolean = false,
    enabled: Boolean = true,
    loading: Boolean = false,
    sound: Sfx? = Sfx.CLICK
) {
    val shape = RoundedCornerShape(12.dp)
    val active = enabled && !loading
    val a = if (enabled) 1f else 0.35f
    val src = remember { MutableInteractionSource() }
    val pressed by src.collectIsPressedAsState()
    val scale by animateFloatAsState(if (pressed) 0.95f else 1f, tween(90), label = "press")
    val glow by animateFloatAsState(if (pressed) 22f else if (enabled) 8f else 0f, tween(120), label = "glow")
    val dots = rememberInfiniteTransition(label = "load")
    val ph by dots.animateFloat(0f, 3f, infiniteRepeatable(tween(900, easing = LinearEasing)), label = "dots")
    Box(
        modifier
            .graphicsLayer { scaleX = scale; scaleY = scale }
            .shadow(glow.dp, shape, clip = false, ambientColor = if (pressed) Px.Blue else color, spotColor = if (pressed) Px.Blue else color)
            .clip(shape)
            .background(Color(0xE6050104), shape)
            .background(
                if (filled) color.copy(alpha = (if (pressed) 1f else 0.85f) * a)
                else color.copy(alpha = (if (pressed) 0.28f else 0.10f) * a), shape
            )
            .border(1.dp, (if (pressed) Px.Blue else color).copy(alpha = a), shape)
            .clickable(interactionSource = src, indication = null, enabled = active) {
                if (sound != null && sound != Sfx.CLICK) SoundEngine.play(sound)
                onClick()
            }
            .padding(horizontal = 16.dp, vertical = 11.dp),
        contentAlignment = Alignment.Center
    ) {
        val label = if (loading) text + ".".repeat(1 + ph.toInt().coerceIn(0, 2)) else text
        Text(
            label, color = if (filled) Color.White else color.copy(alpha = a),
            fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold, fontSize = 12.sp, letterSpacing = 1.sp
        )
    }
}

@Composable
fun SectionTitle(text: String, modifier: Modifier = Modifier) {
    Row(modifier.fillMaxWidth().padding(top = 6.dp), verticalAlignment = Alignment.CenterVertically) {
        Box(Modifier.width(3.dp).height(14.dp).background(Px.Red))
        Text(
            "  $text", color = Px.Text, fontFamily = FontFamily.Monospace,
            fontWeight = FontWeight.Bold, fontSize = 12.sp, letterSpacing = 2.sp
        )
    }
}

@Composable
fun StatTile(
    title: String,
    value: String,
    sub: String,
    color: Color,
    modifier: Modifier = Modifier,
    onClick: (() -> Unit)? = null
) {
    GlassCard(modifier, border = color, onClick = onClick) {
        Text(title, color = Px.Muted, fontFamily = FontFamily.Monospace, fontSize = 9.sp, letterSpacing = 1.2.sp)
        Text(
            value, color = color, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold,
            fontSize = 17.sp, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.padding(top = 4.dp)
        )
        Text(sub, color = Px.Muted, fontSize = 10.sp, maxLines = 2, overflow = TextOverflow.Ellipsis, modifier = Modifier.padding(top = 2.dp))
    }
}

@Composable
fun SeverityChip(sev: Int) {
    val c = sevColor(sev)
    Text(
        Severity.name(sev), color = c, fontFamily = FontFamily.Monospace, fontSize = 9.sp, fontWeight = FontWeight.Bold,
        modifier = Modifier
            .border(1.dp, c.copy(alpha = 0.8f), RoundedCornerShape(6.dp))
            .padding(horizontal = 6.dp, vertical = 2.dp)
    )
}

@Composable
fun EventRow(e: EventView, onClick: (() -> Unit)? = null) {
    val c = sevColor(e.severity)
    GlassCard(Modifier.fillMaxWidth(), border = c, onClick = onClick) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            SeverityChip(e.severity)
            Text(
                "  ${e.module}", color = Px.Muted, fontFamily = FontFamily.Monospace, fontSize = 9.sp,
                modifier = Modifier.weight(1f), maxLines = 1, overflow = TextOverflow.Ellipsis
            )
            Text(Fmt.short(e.ts), color = Px.Muted, fontFamily = FontFamily.Monospace, fontSize = 9.sp)
        }
        Text(e.title, color = Px.Text, fontWeight = FontWeight.SemiBold, fontSize = 13.sp, modifier = Modifier.padding(top = 6.dp))
        if (e.detail.isNotEmpty()) {
            Text(e.detail, color = Px.Muted, fontSize = 11.sp, maxLines = 4, overflow = TextOverflow.Ellipsis, modifier = Modifier.padding(top = 2.dp))
        }
    }
}

/** A blip is a real event / IP; position is derived deterministically from [seed]. */
class Blip(val seed: Int, val severity: Int)

@Composable
fun RadarView(blips: List<Blip>, modifier: Modifier = Modifier, active: Boolean = true) {
    val t = rememberInfiniteTransition(label = "radar")
    val angle by t.animateFloat(
        0f, 360f, infiniteRepeatable(tween(3600, easing = LinearEasing)), label = "sweep"
    )
    val pulse by t.animateFloat(
        0.35f, 1f, infiniteRepeatable(tween(900), RepeatMode.Reverse), label = "pulse"
    )
    Canvas(modifier) {
        val c = center
        val r = size.minDimension / 2f * 0.96f
        val ring = Px.Red.copy(alpha = 0.28f)
        for (i in 1..4) drawCircle(ring, radius = r * i / 4f, center = c, style = Stroke(1.dp.toPx()))
        drawLine(ring, Offset(c.x - r, c.y), Offset(c.x + r, c.y), 1.dp.toPx())
        drawLine(ring, Offset(c.x, c.y - r), Offset(c.x, c.y + r), 1.dp.toPx())
        for (d in 0 until 360 step 30) {
            val rad = Math.toRadians(d.toDouble())
            val a = Offset(c.x + (r * 0.94f * cos(rad)).toFloat(), c.y + (r * 0.94f * sin(rad)).toFloat())
            val b = Offset(c.x + (r * cos(rad)).toFloat(), c.y + (r * sin(rad)).toFloat())
            drawLine(Px.Red.copy(alpha = 0.5f), a, b, 1.dp.toPx())
        }
        if (active) {
            rotate(angle, pivot = c) {
                drawCircle(
                    brush = Brush.sweepGradient(
                        0f to Color.Transparent,
                        0.78f to Color.Transparent,
                        1f to Px.Red.copy(alpha = 0.55f),
                        center = c
                    ),
                    radius = r, center = c
                )
                drawLine(Px.Red, c, Offset(c.x + r, c.y), 2.dp.toPx(), StrokeCap.Round)
            }
        }
        for (b in blips) {
            val ang = Math.toRadians(((b.seed * 137L) % 360).toDouble())
            val dist = r * (0.25f + ((b.seed * 53L) % 70) / 100f)
            val p = Offset(c.x + (dist * cos(ang)).toFloat(), c.y + (dist * sin(ang)).toFloat())
            val col = sevColor(b.severity)
            drawCircle(col.copy(alpha = 0.25f * pulse), radius = 9.dp.toPx(), center = p)
            drawCircle(col, radius = 3.5.dp.toPx(), center = p)
        }
    }
}

@Composable
fun HoloShield(modifier: Modifier = Modifier, color: Color = Px.Red, alert: Boolean = false) {
    val t = rememberInfiniteTransition(label = "shield")
    val rot by t.animateFloat(
        -24f, 24f, infiniteRepeatable(tween(3200, easing = FastOutSlowInEasing), RepeatMode.Reverse), label = "rot"
    )
    val glow by t.animateFloat(
        0.35f, 0.9f, infiniteRepeatable(tween(1400), RepeatMode.Reverse), label = "glow"
    )
    Canvas(
        modifier.graphicsLayer {
            rotationY = rot
            cameraDistance = 14f * density
        }
    ) {
        val w = size.width
        val h = size.height
        val path = Path().apply {
            moveTo(w * 0.5f, h * 0.03f)
            lineTo(w * 0.92f, h * 0.2f)
            lineTo(w * 0.92f, h * 0.5f)
            cubicTo(w * 0.92f, h * 0.78f, w * 0.7f, h * 0.92f, w * 0.5f, h * 0.98f)
            cubicTo(w * 0.3f, h * 0.92f, w * 0.08f, h * 0.78f, w * 0.08f, h * 0.5f)
            lineTo(w * 0.08f, h * 0.2f)
            close()
        }
        drawPath(path, Brush.verticalGradient(listOf(color.copy(alpha = 0.55f), Px.Purple.copy(alpha = 0.18f))))
        drawPath(path, color.copy(alpha = glow * 0.5f), style = Stroke(9.dp.toPx()))
        drawPath(path, color, style = Stroke(2.5.dp.toPx()))
        scale(0.76f, pivot = Offset(w * 0.5f, h * 0.5f)) {
            drawPath(path, Px.Purple.copy(alpha = 0.8f), style = Stroke(1.2.dp.toPx()))
        }
        val s = 3.5.dp.toPx()
        if (alert) {
            drawLine(Color.White, Offset(w * 0.5f, h * 0.30f), Offset(w * 0.5f, h * 0.56f), s, StrokeCap.Round)
            drawCircle(Color.White, radius = s * 0.7f, center = Offset(w * 0.5f, h * 0.68f))
        } else {
            drawLine(Color.White, Offset(w * 0.32f, h * 0.50f), Offset(w * 0.45f, h * 0.64f), s, StrokeCap.Round)
            drawLine(Color.White, Offset(w * 0.45f, h * 0.64f), Offset(w * 0.69f, h * 0.36f), s, StrokeCap.Round)
        }
    }
}

/** Dashboard module card: title, one-line description of what it really does, and an ENTER hint. */
@Composable
fun ModuleTile(title: String, sub: String, color: Color, modifier: Modifier = Modifier, onClick: () -> Unit) {
    GlassCard(modifier, border = color, onClick = onClick) {
        Text(
            title, color = Px.Silver, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold,
            fontSize = 12.sp, letterSpacing = 1.sp, maxLines = 1, overflow = TextOverflow.Ellipsis
        )
        Text(sub, color = Px.Muted, fontSize = 10.sp, maxLines = 2, overflow = TextOverflow.Ellipsis, modifier = Modifier.padding(top = 3.dp))
        Text(
            "\u00BB ENTER", color = color, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold,
            fontSize = 10.sp, modifier = Modifier.padding(top = 6.dp)
        )
    }
}
