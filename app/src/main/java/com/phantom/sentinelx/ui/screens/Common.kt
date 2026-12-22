package com.phantom.sentinelx.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.RowScope
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.phantom.sentinelx.ui.theme.Px

class Actions(
    val startProtection: () -> Unit,
    val stopProtection: () -> Unit,
    val startFirewall: (com.phantom.sentinelx.data.FirewallMode) -> Unit,
    val stopFirewall: () -> Unit,
    val pickFile: () -> Unit,
    val batteryExempt: () -> Unit,
    val openAppInfo: (String) -> Unit,
    val openAccessibility: () -> Unit,
    val share: (android.net.Uri, String) -> Unit,
    val openPrivateDns: () -> Unit
)

enum class Screen(val title: String) {
    HOME("COMMAND CENTER"),
    FIREWALL("PHANTOM FIREWALL"),
    WATCH("ZERO-DAY WATCH"),
    INTEL("IP INTELLIGENCE"),
    TERMINAL("TERMINAL"),
    SANDBOX("HYDRA SANDBOX"),
    PHISHING("PHISHING DEFENSE"),
    ANALYZER("AI THREAT ANALYZER"),
    FORENSICS("DIGITAL FORENSICS"),
    EMERGENCY("EMERGENCY DEFENSE"),
    SETTINGS("SETTINGS")
}

@Composable
fun Page(title: String, onBack: (() -> Unit)?, content: LazyListScope.() -> Unit) {
    LazyColumn(
        Modifier.fillMaxSize().padding(horizontal = 14.dp),
        contentPadding = PaddingValues(vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        item {
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                if (onBack != null) {
                    Icon(
                        Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back", tint = Px.Red,
                        modifier = Modifier.size(28.dp).clickable { com.phantom.sentinelx.sound.SoundEngine.play(com.phantom.sentinelx.sound.Sfx.NAV); onBack() }
                    )
                    Text("  ", fontSize = 8.sp)
                }
                Text(
                    title, color = Px.Text, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold,
                    fontSize = 17.sp, letterSpacing = 2.sp
                )
            }
        }
        content()
    }
}

@Composable
fun TileRow(content: @Composable RowScope.() -> Unit) {
    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(10.dp), content = content)
}

@Composable
fun PhantomField(
    value: String,
    onChange: (String) -> Unit,
    label: String,
    modifier: Modifier = Modifier,
    keyboard: KeyboardType = KeyboardType.Text,
    singleLine: Boolean = true
) {
    OutlinedTextField(
        value = value, onValueChange = onChange, label = { Text(label) }, singleLine = singleLine,
        modifier = modifier.fillMaxWidth(),
        keyboardOptions = KeyboardOptions(keyboardType = keyboard),
        colors = OutlinedTextFieldDefaults.colors(
            focusedBorderColor = Px.Red, unfocusedBorderColor = Px.RedDeep, cursorColor = Px.Red,
            focusedTextColor = Px.Text, unfocusedTextColor = Px.Text,
            focusedLabelColor = Px.Red, unfocusedLabelColor = Px.Muted
        )
    )
}

@Composable
fun PhantomSwitch(checked: Boolean, onChange: (Boolean) -> Unit) {
    Switch(
        checked = checked, onCheckedChange = { com.phantom.sentinelx.sound.SoundEngine.play(com.phantom.sentinelx.sound.Sfx.TOGGLE); onChange(it) },
        colors = SwitchDefaults.colors(
            checkedThumbColor = Px.Text, checkedTrackColor = Px.Red,
            uncheckedThumbColor = Px.Muted, uncheckedTrackColor = Px.Panel
        )
    )
}

@Composable
fun Mono(text: String, color: androidx.compose.ui.graphics.Color = Px.Text, size: Int = 11, modifier: Modifier = Modifier) {
    Text(text, color = color, fontFamily = FontFamily.Monospace, fontSize = size.sp, modifier = modifier)
}
