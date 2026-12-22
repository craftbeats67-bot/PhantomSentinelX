package com.phantom.sentinelx.ui.screens

import android.media.MediaPlayer
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.LinearEasing
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.phantom.sentinelx.R
import com.phantom.sentinelx.ui.theme.Px
import kotlin.math.abs

private const val TOTAL_MS = 6200f

private fun seg(t: Float, a: Float, b: Float): Float = ((t - a) / (b - a)).coerceIn(0f, 1f)

private fun typed(s: String, p: Float, cursor: Boolean): String {
    val n = (s.length * p).toInt()
    return s.take(n) + if (cursor && p > 0f && p < 1f) "_" else ""
}

/**
 * Intro: Phantom Team logo -> impact -> Phantom Sentinel X logo, with typed credits and an
 * original synthesized intro sound (res/raw/phantom_intro.wav). Tap anywhere to skip.
 */
@Composable
fun SplashScreen(onDone: () -> Unit) {
    val ctx = LocalContext.current
    val time = remember { Animatable(0f) }

    DisposableEffect(Unit) {
        var mp: MediaPlayer? = null
        try {
            if (com.phantom.sentinelx.sound.SoundEngine.enabled(com.phantom.sentinelx.sound.SoundModule.SYSTEM)) {
                mp = MediaPlayer.create(ctx, R.raw.phantom_intro)
                val v = com.phantom.sentinelx.sound.SoundEngine.volume
                mp?.setVolume(v, v)
                mp?.start()
            }
        } catch (e: Exception) {
            // no sound available: the animation still plays
        }
        onDispose {
            try {
                mp?.stop()
            } catch (e: Exception) {
                // already stopped
            }
            try {
                mp?.release()
            } catch (e: Exception) {
                // ignore
            }
        }
    }
    LaunchedEffect(Unit) {
        time.animateTo(TOTAL_MS, tween(TOTAL_MS.toInt(), easing = LinearEasing))
        onDone()
    }

    val t = time.value
    val teamIn = seg(t, 300f, 1500f)
    val teamOut = seg(t, 3300f, 3900f)
    val sentIn = seg(t, 3400f, 4300f)
    val hit1 = (1f - abs(t - 2500f) / 350f).coerceIn(0f, 1f)
    val hit2 = (1f - abs(t - 3400f) / 300f).coerceIn(0f, 1f)
    val flicker = if (t < 1500f && ((t / 70f).toInt() % 5 == 0)) 0.55f else 1f
    val fadeAll = 1f - seg(t, 5800f, 6200f)

    Box(
        Modifier
            .fillMaxSize()
            .background(Color.Black)
            .clickable(interactionSource = remember { MutableInteractionSource() }, indication = null) { onDone() }
            .graphicsLayer { alpha = fadeAll },
        contentAlignment = Alignment.Center
    ) {
        // sweeping scan line
        Canvas(Modifier.fillMaxSize()) {
            val y = size.height * ((t / 1800f) % 1f)
            drawRect(
                Brush.verticalGradient(
                    listOf(Color.Transparent, Px.Red.copy(alpha = 0.35f), Color.Transparent),
                    startY = y - 60f, endY = y + 60f
                ),
                topLeft = Offset(0f, y - 60f), size = androidx.compose.ui.geometry.Size(size.width, 120f)
            )
        }

        // Phantom Team logo (cyan glow)
        val teamAlpha = teamIn * (1f - teamOut) * flicker
        if (teamAlpha > 0f) {
            Canvas(Modifier.size(430.dp)) {
                drawCircle(
                    Brush.radialGradient(
                        listOf(Color(0xFF00E5FF).copy(alpha = (0.22f + 0.35f * hit1) * teamAlpha), Color.Transparent),
                        center = center, radius = size.minDimension / 2f
                    ),
                    radius = size.minDimension / 2f
                )
            }
            Image(
                painterResource(R.drawable.logo_team), contentDescription = "Phantom Team",
                contentScale = ContentScale.Fit,
                modifier = Modifier
                    .size(300.dp)
                    .graphicsLayer {
                        alpha = teamAlpha
                        val s = 0.86f + 0.14f * teamIn + 0.05f * hit1
                        scaleX = s
                        scaleY = s
                    }
            )
        }

        // Phantom Sentinel X logo (red glow)
        if (sentIn > 0f) {
            Canvas(Modifier.size(430.dp)) {
                drawCircle(
                    Brush.radialGradient(
                        listOf(Px.Red.copy(alpha = (0.25f + 0.35f * hit2) * sentIn), Color.Transparent),
                        center = center, radius = size.minDimension / 2f
                    ),
                    radius = size.minDimension / 2f
                )
            }
            Image(
                painterResource(R.drawable.logo_sentinel), contentDescription = "Phantom Sentinel X",
                contentScale = ContentScale.Fit,
                modifier = Modifier
                    .size(300.dp)
                    .graphicsLayer {
                        alpha = sentIn
                        val s = 1.15f - 0.15f * sentIn + 0.04f * hit2
                        scaleX = s
                        scaleY = s
                    }
            )
        }

        // 2.0 title block
        Column(
            Modifier.align(Alignment.TopCenter).fillMaxWidth().padding(top = 84.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Credit(typed("PHANTOM SENTINEL X 2.0", seg(t, 4300f, 4900f), true), Px.Silver, 1f)
            Credit(typed("NEURAL CYBER DEFENSE SYSTEM", seg(t, 4700f, 5300f), true), Px.Red, 1f)
            Credit(typed("SEE BEYOND THE THREAT. DEFEND THE DIGITAL WORLD.", seg(t, 5100f, 5800f), true), Px.Muted, 1f)
        }

        // credits
        Column(
            Modifier
                .align(Alignment.BottomCenter)
                .fillMaxWidth()
                .padding(bottom = 72.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            val teamLine = typed("Member of Phantom Team", seg(t, 2600f, 3200f), true)
            if (teamLine.isNotEmpty() && teamOut < 1f) {
                Credit(teamLine, Color(0xFF00E5FF), 1f - teamOut)
            }
            Credit(typed("Created by MrKrrish", seg(t, 4300f, 4750f), true), Px.Text, 1f)
            Credit(typed("Idea given by MrRaunak", seg(t, 4800f, 5250f), true), Px.Text, 1f)
            Credit(typed("Powered by Phantom Team", seg(t, 5300f, 5750f), true), Px.Red, 1f)
        }
        Text(
            "tap to skip", color = Px.Muted.copy(alpha = 0.45f), fontFamily = FontFamily.Monospace, fontSize = 10.sp,
            modifier = Modifier
                .align(Alignment.BottomCenter)
                .padding(bottom = 28.dp)
        )
    }
}

@Composable
private fun Credit(text: String, color: Color, alpha: Float) {
    if (text.isEmpty()) return
    Text(
        text, color = color.copy(alpha = alpha), fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold,
        fontSize = 15.sp, letterSpacing = 2.sp, textAlign = TextAlign.Center,
        modifier = Modifier.padding(vertical = 3.dp)
    )
}
