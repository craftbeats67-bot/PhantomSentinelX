package com.phantom.sentinelx.sound

import android.content.Context
import android.content.SharedPreferences
import android.media.AudioAttributes
import android.media.SoundPool
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import com.phantom.sentinelx.R

/** Sound groups the user can switch on/off individually. */
enum class SoundModule(val label: String, val key: String) {
    UI("Buttons & navigation", "ui"),
    DASHBOARD("Dashboard / protection", "dashboard"),
    SCANNER("Retina scanner & scans", "scanner"),
    MALWARE("Malware lab / sandbox", "malware"),
    FIREWALL("Aegis firewall", "firewall"),
    RADAR("Network radar / intel", "radar"),
    AI("AI core / analyzer", "ai"),
    ALERTS("Threat alerts", "alerts"),
    SETTINGS("Settings", "settings"),
    SYSTEM("Startup & shutdown", "system")
}

/** Every effect is an original, synthesized WAV (tools/gen_sounds.py). priority: higher is never cut off by lower. */
enum class Sfx(val res: Int, val module: SoundModule, val ms: Int, val priority: Int) {
    ZAP1(R.raw.snd_zap1, SoundModule.UI, 340, 1),
    ZAP2(R.raw.snd_zap2, SoundModule.UI, 340, 1),
    CLICK(R.raw.snd_click, SoundModule.UI, 70, 1),
    NAV(R.raw.snd_nav, SoundModule.UI, 110, 1),
    TOGGLE(R.raw.snd_toggle, SoundModule.UI, 140, 1),
    SUCCESS(R.raw.snd_success, SoundModule.UI, 380, 2),
    ERROR(R.raw.snd_error, SoundModule.UI, 400, 2),
    SETTINGS(R.raw.snd_settings, SoundModule.SETTINGS, 500, 2),
    DASHBOARD(R.raw.snd_dashboard, SoundModule.DASHBOARD, 1000, 3),
    SCAN(R.raw.snd_scan, SoundModule.SCANNER, 1800, 3),
    COMPLETE(R.raw.snd_complete, SoundModule.SCANNER, 1300, 4),
    MALWARE(R.raw.snd_malware, SoundModule.MALWARE, 1400, 3),
    FIREWALL(R.raw.snd_firewall, SoundModule.FIREWALL, 1000, 3),
    RADAR(R.raw.snd_radar, SoundModule.RADAR, 1300, 3),
    AI(R.raw.snd_ai, SoundModule.AI, 1200, 3),
    ALERT(R.raw.snd_alert, SoundModule.ALERTS, 900, 5),
    SHUTDOWN(R.raw.snd_shutdown, SoundModule.SYSTEM, 1700, 5)
}

/**
 * Low-latency SoundPool engine. Only one effect plays at a time: a new effect replaces the running one
 * unless the running one has a higher priority and has not finished yet.
 */
object SoundEngine {
    private var pool: SoundPool? = null
    private var sp: SharedPreferences? = null
    private val ids = HashMap<Sfx, Int>()
    private val loaded = HashSet<Int>()
    private var streamId = 0
    private var curPriority = 0
    private var curEnd = 0L

    var muted by mutableStateOf(false)
        private set
    var volume by mutableFloatStateOf(0.8f)
        private set
    private val moduleOn = HashMap<SoundModule, Boolean>()
    var touchFx by mutableStateOf(true)   // electric touch effect on/off
        private set
    var revision by mutableStateOf(0)   // bumps when per-module switches change (for Compose)
        private set

    @Synchronized
    fun init(context: Context) {
        if (pool != null) return
        val prefs = context.applicationContext.getSharedPreferences("phantom_sound", Context.MODE_PRIVATE)
        sp = prefs
        muted = prefs.getBoolean("muted", false)
        volume = prefs.getFloat("volume", 0.8f).coerceIn(0f, 1f)
        touchFx = prefs.getBoolean("touch_fx", true)
        for (m in SoundModule.values()) moduleOn[m] = prefs.getBoolean("mod_${m.key}", true)
        try {
            val p = SoundPool.Builder()
                .setMaxStreams(2)
                .setAudioAttributes(
                    AudioAttributes.Builder()
                        .setUsage(AudioAttributes.USAGE_MEDIA)
                        .setContentType(AudioAttributes.CONTENT_TYPE_SONIFICATION)
                        .build()
                ).build()
            p.setOnLoadCompleteListener { _, id, status -> if (status == 0) synchronized(loaded) { loaded.add(id) } }
            for (s in Sfx.values()) ids[s] = p.load(context.applicationContext, s.res, 1)
            pool = p
        } catch (e: Exception) {
            pool = null   // sound is optional; the app keeps working silently
        }
    }

    fun applyMuted(v: Boolean) { muted = v; sp?.edit()?.putBoolean("muted", v)?.apply(); if (v) stopNow() }
    fun applyTouchFx(v: Boolean) { touchFx = v; sp?.edit()?.putBoolean("touch_fx", v)?.apply() }
    fun applyVolume(v: Float) { volume = v.coerceIn(0f, 1f); sp?.edit()?.putFloat("volume", volume)?.apply() }
    fun isModuleOn(m: SoundModule) = moduleOn[m] ?: true
    fun setModule(m: SoundModule, on: Boolean) {
        moduleOn[m] = on
        sp?.edit()?.putBoolean("mod_${m.key}", on)?.apply()
        revision++
        if (!on) stopNow()
    }

    /** True when effects of this module would currently be audible (used e.g. by the splash intro). */
    fun enabled(m: SoundModule) = !muted && isModuleOn(m) && volume > 0f

    @Synchronized
    private fun stopNow() { try { pool?.stop(streamId) } catch (e: Exception) { }; streamId = 0; curEnd = 0L; curPriority = 0 }

    @Synchronized
    fun play(s: Sfx) {
        val p = pool ?: return
        if (!enabled(s.module)) return
        val id = ids[s] ?: return
        if (synchronized(loaded) { !loaded.contains(id) }) return
        val now = System.currentTimeMillis()
        if (now < curEnd && curPriority > s.priority) return   // never cut a more important sound
        try { if (now < curEnd) p.stop(streamId) } catch (e: Exception) { }
        val v = volume
        streamId = try { p.play(id, v, v, s.priority, 0, 1f) } catch (e: Exception) { 0 }
        curPriority = s.priority
        curEnd = now + s.ms
    }

    fun release() { pool?.release(); pool = null; ids.clear(); loaded.clear() }
}
