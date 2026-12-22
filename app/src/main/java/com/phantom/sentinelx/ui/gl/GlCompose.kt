package com.phantom.sentinelx.ui.gl

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.phantom.sentinelx.ui.components.Blip
import com.phantom.sentinelx.ui.components.HoloShield
import com.phantom.sentinelx.ui.components.RadarView
import com.phantom.sentinelx.ui.components.sevColor
import com.phantom.sentinelx.ui.theme.Px
import kotlin.math.cos
import kotlin.math.sin

/** Pause the GL render thread whenever the app is not visible. */
@Composable
private fun PauseWhenStopped(view: GlTextureView) {
    val owner = LocalLifecycleOwner.current
    DisposableEffect(owner, view) {
        val obs = LifecycleEventObserver { _, e ->
            when (e) {
                Lifecycle.Event.ON_START, Lifecycle.Event.ON_RESUME -> view.setRendering(true)
                Lifecycle.Event.ON_STOP -> view.setRendering(false)
                else -> {}
            }
        }
        owner.lifecycle.addObserver(obs)
        onDispose { owner.lifecycle.removeObserver(obs) }
    }
}

/**
 * Animated GPU backdrop behind every screen. If OpenGL ES can't start, a static dark red
 * gradient is drawn instead, so the app still works and looks fine.
 */
@Composable
fun GlBackdrop(modifier: Modifier = Modifier) {
    var failed by remember { mutableStateOf(false) }
    if (failed) {
        Canvas(modifier) {
            drawRect(Px.Black)
            drawRect(
                Brush.radialGradient(
                    listOf(Px.RedDeep.copy(alpha = 0.35f), Color.Transparent),
                    center = Offset(size.width / 2f, 0f), radius = size.height * 0.7f
                )
            )
        }
        return
    }
    val ctx = LocalContext.current
    val view = remember { GlTextureView(ctx, BackdropScene(), opaqueSurface = true, bufferScale = 0.5f, fps = 30) { failed = true } }
    PauseWhenStopped(view)
    AndroidView(factory = { view }, modifier = modifier)
}

/** Hero: GPU radar + rotating 3D holographic shield. Falls back to the Canvas radar/shield if GL is unavailable. */
@Composable
fun GlHero(blips: List<Blip>, active: Boolean, alert: Boolean, modifier: Modifier = Modifier) {
    var failed by remember { mutableStateOf(false) }
    if (failed) {
        Box(modifier, contentAlignment = Alignment.Center) {
            RadarView(blips, Modifier.fillMaxSize().padding(4.dp), active = active)
            HoloShield(Modifier.size(118.dp), color = Px.Red, alert = alert)
        }
        return
    }
    val ctx = LocalContext.current
    val scene = remember { HeroScene() }
    val view = remember { GlTextureView(ctx, scene, opaqueSurface = false, bufferScale = 1f, fps = 45) { failed = true } }
    PauseWhenStopped(view)
    SideEffect {
        val pos = FloatArray(HeroScene.MAX_BLIPS * 3)
        val col = FloatArray(HeroScene.MAX_BLIPS * 3)
        val list = blips.take(HeroScene.MAX_BLIPS)
        for ((i, b) in list.withIndex()) {
            // same deterministic placement as the Canvas radar; y flipped for GL (y up)
            val ang = Math.toRadians(((b.seed * 137L) % 360).toDouble())
            val dist = (0.25f + ((b.seed * 53L) % 70) / 100f) * 0.94f
            pos[i * 3] = (dist * cos(ang)).toFloat()
            pos[i * 3 + 1] = -(dist * sin(ang)).toFloat()
            pos[i * 3 + 2] = 0.03f
            val c = sevColor(b.severity)
            col[i * 3] = c.red; col[i * 3 + 1] = c.green; col[i * 3 + 2] = c.blue
        }
        scene.blipPos = pos
        scene.blipCol = col
        scene.blipCount = list.size
        scene.active = if (active) 1f else 0f
        scene.alert = alert
    }
    AndroidView(factory = { view }, modifier = modifier)
}
