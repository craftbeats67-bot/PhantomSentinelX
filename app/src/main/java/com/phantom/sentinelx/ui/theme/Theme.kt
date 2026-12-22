package com.phantom.sentinelx.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.sp

object Px {
    val Black = Color(0xFF000000)
    val Panel = Color(0xFF0C0508)
    val Red = Color(0xFFFF1744)
    val RedSoft = Color(0xFFFF5C77)
    val RedDeep = Color(0xFF8E0E22)
    val Purple = Color(0xFFB066FF)
    val Cyan = Color(0xFF00E5FF)
    val Ok = Color(0xFF00E676)
    val Amber = Color(0xFFFFB300)
    val Silver = Color(0xFFD7DBE0)
    val Blue = Color(0xFF1E9BFF)
    val BlueDeep = Color(0xFF0B3C8A)
    val BlueGlow = Color(0xFF6FD3FF)
    val SilverDark = Color(0xFF7C838C)
    val Text = Color(0xFFF3E9EC)
    val Muted = Color(0xFF9C8B92)
}

private val scheme = darkColorScheme(
    primary = Px.Red,
    onPrimary = Color.White,
    secondary = Px.Purple,
    background = Px.Black,
    onBackground = Px.Text,
    surface = Px.Panel,
    onSurface = Px.Text,
    surfaceVariant = Color(0xFF1A0A0F),
    onSurfaceVariant = Px.Muted,
    outline = Px.RedDeep,
    error = Px.Red
)

private val type = Typography(
    headlineSmall = TextStyle(fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold, fontSize = 20.sp, letterSpacing = 2.sp),
    titleMedium = TextStyle(fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold, fontSize = 15.sp, letterSpacing = 1.5.sp),
    bodyMedium = TextStyle(fontFamily = FontFamily.Default, fontSize = 13.sp),
    bodySmall = TextStyle(fontFamily = FontFamily.Default, fontSize = 11.sp),
    labelSmall = TextStyle(fontFamily = FontFamily.Monospace, fontSize = 10.sp, letterSpacing = 1.sp)
)

@Composable
fun PhantomTheme(content: @Composable () -> Unit) {
    // The app is always dark (pure black command-centre look).
    @Suppress("UNUSED_VARIABLE") val dark = isSystemInDarkTheme()
    MaterialTheme(colorScheme = scheme, typography = type, content = content)
}
