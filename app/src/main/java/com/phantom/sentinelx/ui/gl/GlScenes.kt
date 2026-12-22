package com.phantom.sentinelx.ui.gl

import android.opengl.GLES20
import kotlin.math.sin
import kotlin.random.Random

private val QUAD = floatArrayOf(-1f, -1f, 1f, -1f, -1f, 1f, 1f, 1f)

/** Full-screen animated red sci-fi backdrop (hex grid, scan beam, embers). Opaque. */
class BackdropScene : GlScene {
    private var prog = 0
    private var vbo = 0
    private var aPos = 0
    private var uRes = 0
    private var uTime = 0
    private var w = 1
    private var h = 1

    override fun onCreated() {
        prog = GlUtil.program(GlShaders.QUAD_VS, GlShaders.BACKDROP_FS)
        vbo = GlUtil.buffer(QUAD)
        aPos = GLES20.glGetAttribLocation(prog, "aPos")
        uRes = GLES20.glGetUniformLocation(prog, "uRes")
        uTime = GLES20.glGetUniformLocation(prog, "uTime")
    }

    override fun onSize(w: Int, h: Int) { this.w = w.coerceAtLeast(1); this.h = h.coerceAtLeast(1) }

    override fun onFrame(timeSec: Float) {
        GLES20.glDisable(GLES20.GL_BLEND)
        GLES20.glUseProgram(prog)
        GLES20.glBindBuffer(GLES20.GL_ARRAY_BUFFER, vbo)
        GLES20.glEnableVertexAttribArray(aPos)
        GLES20.glVertexAttribPointer(aPos, 2, GLES20.GL_FLOAT, false, 0, 0)
        GLES20.glUniform2f(uRes, w.toFloat(), h.toFloat())
        GLES20.glUniform1f(uTime, timeSec)
        GLES20.glDrawArrays(GLES20.GL_TRIANGLE_STRIP, 0, 4)
    }

    override fun onRelease() {}
}

/**
 * Hero: radar disc (shader) + rotating 3D holographic shield + orbiting particles.
 * The radar blips are fed from real events by the caller; nothing is invented here.
 */
class HeroScene : GlScene {
    @Volatile var blipPos = FloatArray(MAX_BLIPS * 3)
    @Volatile var blipCol = FloatArray(MAX_BLIPS * 3)
    @Volatile var blipCount = 0
    @Volatile var active = 1f
    @Volatile var alert = false

    private var w = 1
    private var h = 1

    private var radar = 0
    private var mesh = 0
    private var part = 0
    private var quadVbo = 0
    private var lineVbo = 0
    private var fillFrontVbo = 0
    private var fillBackVbo = 0
    private var okVbo = 0
    private var alertVbo = 0
    private var partVbo = 0
    private var lineCount = 0
    private var fillCount = 0
    private var okCount = 0
    private var alertCount = 0

    override fun onCreated() {
        radar = GlUtil.program(GlShaders.QUAD_VS, GlShaders.RADAR_FS)
        mesh = GlUtil.program(GlShaders.MESH_VS, GlShaders.MESH_FS)
        part = GlUtil.program(GlShaders.PART_VS, GlShaders.PART_FS)
        quadVbo = GlUtil.buffer(QUAD)

        val o = outline()
        val n = o.size / 2
        val lines = ArrayList<Float>()
        fun seg(ax: Float, ay: Float, az: Float, aa: Float, bx: Float, by: Float, bz: Float, ba: Float) {
            lines.add(ax); lines.add(ay); lines.add(az); lines.add(aa)
            lines.add(bx); lines.add(by); lines.add(bz); lines.add(ba)
        }
        fun ring(s: Float, z: Float, a: Float, cy: Float) {
            for (i in 0 until n) {
                val j = (i + 1) % n
                seg(o[i * 2] * s, o[i * 2 + 1] * s + cy, z, a, o[j * 2] * s, o[j * 2 + 1] * s + cy, z, a)
            }
        }
        ring(1f, 0.12f, 1f, 0f)
        ring(1f, -0.12f, 0.55f, 0f)
        ring(0.76f, 0.12f, -0.75f, 0f)      // negative alpha = blue tint in the shader
        ring(0.52f, 0.12f, -0.50f, 0.02f)
        for (i in 0 until n step 3) {
            seg(o[i * 2], o[i * 2 + 1], 0.12f, 0.55f, o[i * 2], o[i * 2 + 1], -0.12f, 0.55f)
            seg(o[i * 2] * 0.52f, o[i * 2 + 1] * 0.52f + 0.02f, 0.12f, -0.3f, o[i * 2], o[i * 2 + 1], 0.12f, -0.3f)
        }
        lineCount = lines.size / 4
        lineVbo = GlUtil.buffer(lines.toFloatArray())

        fun fan(z: Float, centerA: Float, edgeA: Float): FloatArray {
            val f = ArrayList<Float>()
            f.add(0f); f.add(0.02f); f.add(z); f.add(centerA)
            for (i in 0..n) {
                val k = i % n
                f.add(o[k * 2]); f.add(o[k * 2 + 1]); f.add(z); f.add(edgeA)
            }
            return f.toFloatArray()
        }
        val ff = fan(0.12f, 0.32f, 0.06f)
        fillCount = ff.size / 4
        fillFrontVbo = GlUtil.buffer(ff)
        fillBackVbo = GlUtil.buffer(fan(-0.12f, 0.12f, 0.02f))

        val ok = emblem(false)
        val al = emblem(true)
        okCount = ok.size / 4
        alertCount = al.size / 4
        okVbo = GlUtil.buffer(ok)
        alertVbo = GlUtil.buffer(al)

        val rnd = Random(7)
        val p = FloatArray(PARTICLES * 4)
        for (i in 0 until PARTICLES) {
            p[i * 4] = rnd.nextFloat() * 6.2831853f
            p[i * 4 + 1] = 1.25f + rnd.nextFloat() * 0.6f
            p[i * 4 + 2] = (0.25f + rnd.nextFloat() * 0.7f) * (if (rnd.nextBoolean()) 1f else -1f)
            p[i * 4 + 3] = rnd.nextFloat() * 6.2831853f
        }
        partVbo = GlUtil.buffer(p)
    }

    override fun onSize(w: Int, h: Int) { this.w = w.coerceAtLeast(1); this.h = h.coerceAtLeast(1) }

    override fun onFrame(timeSec: Float) {
        val t = timeSec
        val alertNow = alert
        GLES20.glClearColor(0f, 0f, 0f, 0f)
        GLES20.glClear(GLES20.GL_COLOR_BUFFER_BIT)
        GLES20.glEnable(GLES20.GL_BLEND)
        GLES20.glBlendFunc(GLES20.GL_ONE, GLES20.GL_ONE)   // additive, premultiplied

        // ---- radar disc ----
        GLES20.glUseProgram(radar)
        GLES20.glBindBuffer(GLES20.GL_ARRAY_BUFFER, quadVbo)
        val aq = GLES20.glGetAttribLocation(radar, "aPos")
        GLES20.glEnableVertexAttribArray(aq)
        GLES20.glVertexAttribPointer(aq, 2, GLES20.GL_FLOAT, false, 0, 0)
        GLES20.glUniform2f(u(radar, "uRes"), w.toFloat(), h.toFloat())
        GLES20.glUniform1f(u(radar, "uTime"), t)
        GLES20.glUniform1f(u(radar, "uActive"), active)
        GLES20.glUniform1f(u(radar, "uAlert"), if (alertNow) 1f else 0f)
        GLES20.glUniform1i(u(radar, "uCount"), blipCount.coerceIn(0, MAX_BLIPS))
        GLES20.glUniform3fv(u(radar, "uBlip"), MAX_BLIPS, blipPos, 0)
        GLES20.glUniform3fv(u(radar, "uBlipCol"), MAX_BLIPS, blipCol, 0)
        GLES20.glDrawArrays(GLES20.GL_TRIANGLE_STRIP, 0, 4)
        GLES20.glDisableVertexAttribArray(aq)

        // ---- shield mesh ----
        val m = minOf(w, h).toFloat()
        val fitX = m / w
        val fitY = m / h
        val yaw = t * 0.7f
        val breath = 1f + 0.03f * sin(t * 2f)
        GLES20.glUseProgram(mesh)
        GLES20.glUniform1f(u(mesh, "uYaw"), yaw)
        GLES20.glUniform1f(u(mesh, "uPitch"), 0.18f * sin(t * 0.5f))
        GLES20.glUniform1f(u(mesh, "uScale"), SHIELD_SCALE)
        GLES20.glUniform2f(u(mesh, "uFit"), fitX, fitY)
        GLES20.glUniform1f(u(mesh, "uBreath"), breath)
        if (alertNow) GLES20.glUniform3f(u(mesh, "uColor"), 1f, 0.30f, 0.35f)
        else GLES20.glUniform3f(u(mesh, "uColor"), 1f, 0.09f, 0.22f)
        GLES20.glUniform3f(u(mesh, "uBlue"), 0.10f, 0.58f, 1.0f)
        val am = GLES20.glGetAttribLocation(mesh, "aPos")
        GLES20.glEnableVertexAttribArray(am)
        val gain = u(mesh, "uGain")
        fun draw(vbo: Int, mode: Int, count: Int, g: Float) {
            GLES20.glBindBuffer(GLES20.GL_ARRAY_BUFFER, vbo)
            GLES20.glVertexAttribPointer(am, 4, GLES20.GL_FLOAT, false, 0, 0)
            GLES20.glUniform1f(gain, g)
            GLES20.glDrawArrays(mode, 0, count)
        }
        draw(fillFrontVbo, GLES20.GL_TRIANGLE_FAN, fillCount, 1f)
        draw(fillBackVbo, GLES20.GL_TRIANGLE_FAN, fillCount, 1f)
        GLES20.glLineWidth(3f)
        draw(lineVbo, GLES20.GL_LINES, lineCount, 0.35f)   // soft glow pass
        GLES20.glLineWidth(1.5f)
        draw(lineVbo, GLES20.GL_LINES, lineCount, 1f)
        GLES20.glLineWidth(1.5f)
        if (alertNow) draw(alertVbo, GLES20.GL_LINES, alertCount, 1f)
        else draw(okVbo, GLES20.GL_LINES, okCount, 1f)
        GLES20.glDisableVertexAttribArray(am)

        // ---- orbiting particles ----
        GLES20.glUseProgram(part)
        val ap = GLES20.glGetAttribLocation(part, "aP")
        GLES20.glEnableVertexAttribArray(ap)
        GLES20.glBindBuffer(GLES20.GL_ARRAY_BUFFER, partVbo)
        GLES20.glVertexAttribPointer(ap, 4, GLES20.GL_FLOAT, false, 0, 0)
        GLES20.glUniform1f(u(part, "uTime"), t)
        GLES20.glUniform1f(u(part, "uYaw"), yaw)
        GLES20.glUniform1f(u(part, "uScale"), SHIELD_SCALE)
        GLES20.glUniform2f(u(part, "uFit"), fitX, fitY)
        GLES20.glUniform1f(u(part, "uBreath"), 1f)
        GLES20.glUniform3f(u(part, "uColor"), 1f, 0.35f, 0.45f)
        GLES20.glUniform3f(u(part, "uBlue"), 0.35f, 0.75f, 1.0f)
        GLES20.glDrawArrays(GLES20.GL_POINTS, 0, PARTICLES)
        GLES20.glDisableVertexAttribArray(ap)
    }

    override fun onRelease() {}

    private fun u(p: Int, name: String) = GLES20.glGetUniformLocation(p, name)

    /** Shield silhouette as x,y pairs in [-1,1], same outline as the launcher/Canvas shield. */
    private fun outline(): FloatArray {
        val pts = ArrayList<FloatArray>()
        fun ln(ax: Float, ay: Float, bx: Float, by: Float, n: Int) {
            for (i in 1..n) { val t = i / n.toFloat(); pts.add(floatArrayOf(ax + (bx - ax) * t, ay + (by - ay) * t)) }
        }
        fun bez(a: FloatArray, b: FloatArray, c: FloatArray, d: FloatArray, n: Int) {
            for (i in 1..n) {
                val t = i / n.toFloat(); val u = 1 - t
                pts.add(floatArrayOf(
                    u * u * u * a[0] + 3 * u * u * t * b[0] + 3 * u * t * t * c[0] + t * t * t * d[0],
                    u * u * u * a[1] + 3 * u * u * t * b[1] + 3 * u * t * t * c[1] + t * t * t * d[1]
                ))
            }
        }
        pts.add(floatArrayOf(0.5f, 0.03f))
        ln(0.5f, 0.03f, 0.92f, 0.2f, 4)
        ln(0.92f, 0.2f, 0.92f, 0.5f, 4)
        bez(floatArrayOf(0.92f, 0.5f), floatArrayOf(0.92f, 0.78f), floatArrayOf(0.7f, 0.92f), floatArrayOf(0.5f, 0.98f), 10)
        bez(floatArrayOf(0.5f, 0.98f), floatArrayOf(0.3f, 0.92f), floatArrayOf(0.08f, 0.78f), floatArrayOf(0.08f, 0.5f), 10)
        ln(0.08f, 0.5f, 0.08f, 0.2f, 4)
        ln(0.08f, 0.2f, 0.5f, 0.03f, 3)
        pts.removeAt(pts.size - 1)   // last point duplicates the first
        val out = FloatArray(pts.size * 2)
        for ((i, p) in pts.withIndex()) {
            out[i * 2] = (p[0] - 0.5f) * 2.2f
            out[i * 2 + 1] = (0.5f - p[1]) * 2f
        }
        return out
    }

    /** Thick "check" (protected) or "!" (alert) emblem built from parallel lines. */
    private fun emblem(alert: Boolean): FloatArray {
        val e = ArrayList<Float>()
        fun thick(ax: Float, ay: Float, bx: Float, by: Float, z: Float) {
            for (k in -3..3) {
                val o = k * 0.012f
                e.addAll(listOf(ax + o, ay, z, 1f, bx + o, by, z, 1f))
                e.addAll(listOf(ax, ay + o, z, 1f, bx, by + o, z, 1f))
            }
        }
        if (alert) {
            thick(0f, 0.42f, 0f, -0.06f, 0.16f)
            thick(0f, -0.28f, 0f, -0.34f, 0.16f)
        } else {
            thick(-0.32f, -0.02f, -0.10f, -0.28f, 0.16f)
            thick(-0.10f, -0.28f, 0.34f, 0.30f, 0.16f)
        }
        return e.toFloatArray()
    }

    companion object {
        const val MAX_BLIPS = 14
        private const val PARTICLES = 90
        private const val SHIELD_SCALE = 0.52f
    }
}
