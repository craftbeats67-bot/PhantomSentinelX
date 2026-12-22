package com.phantom.sentinelx.ui.gl

import android.content.Context
import android.graphics.SurfaceTexture
import android.opengl.EGL14
import android.opengl.EGLConfig
import android.opengl.EGLContext
import android.opengl.EGLDisplay
import android.opengl.EGLSurface
import android.opengl.GLES20
import android.os.Handler
import android.os.Looper
import android.view.TextureView

/** A drawable GL scene. All methods are called on the render thread. */
interface GlScene {
    fun onCreated()
    fun onSize(w: Int, h: Int)
    fun onFrame(timeSec: Float)
    fun onRelease()
}

/**
 * TextureView-backed OpenGL ES 2.0 surface (EGL14, own render thread).
 * TextureView is used instead of GLSurfaceView because it composes correctly inside
 * scrolling Compose lists and supports a transparent background.
 */
class GlTextureView(
    context: Context,
    private val scene: GlScene,
    opaqueSurface: Boolean,
    private val bufferScale: Float,
    private val fps: Int,
    private val onFailure: () -> Unit
) : TextureView(context), TextureView.SurfaceTextureListener {

    private var thread: RenderThread? = null
    private var pausedFlag = false
    private val main = Handler(Looper.getMainLooper())

    init {
        isOpaque = opaqueSurface
        surfaceTextureListener = this
    }

    fun setRendering(active: Boolean) {
        pausedFlag = !active
        thread?.paused = !active
    }

    override fun onSurfaceTextureAvailable(st: SurfaceTexture, w: Int, h: Int) {
        val bw = (w * bufferScale).toInt().coerceAtLeast(2)
        val bh = (h * bufferScale).toInt().coerceAtLeast(2)
        st.setDefaultBufferSize(bw, bh)
        val t = RenderThread(st, scene, fps) { main.post { onFailure() } }
        t.paused = pausedFlag
        thread = t
        t.start()
    }

    override fun onSurfaceTextureSizeChanged(st: SurfaceTexture, w: Int, h: Int) {
        val bw = (w * bufferScale).toInt().coerceAtLeast(2)
        val bh = (h * bufferScale).toInt().coerceAtLeast(2)
        st.setDefaultBufferSize(bw, bh)
    }

    override fun onSurfaceTextureDestroyed(st: SurfaceTexture): Boolean {
        thread?.finish()
        thread = null
        return true
    }

    override fun onSurfaceTextureUpdated(st: SurfaceTexture) {}

    private class RenderThread(
        private val st: SurfaceTexture,
        private val scene: GlScene,
        fps: Int,
        private val fail: () -> Unit
    ) : Thread("phantom-gl") {
        @Volatile var paused = false
        @Volatile private var running = true
        private val frameMs = (1000L / fps.coerceIn(10, 60))

        fun finish() {
            running = false
            interrupt()
            try { join(1500) } catch (e: InterruptedException) { }
        }

        override fun run() {
            var dpy: EGLDisplay = EGL14.EGL_NO_DISPLAY
            var ctx: EGLContext = EGL14.EGL_NO_CONTEXT
            var surf: EGLSurface = EGL14.EGL_NO_SURFACE
            var sceneReady = false
            try {
                dpy = EGL14.eglGetDisplay(EGL14.EGL_DEFAULT_DISPLAY)
                check(dpy != EGL14.EGL_NO_DISPLAY) { "no EGL display" }
                val ver = IntArray(2)
                check(EGL14.eglInitialize(dpy, ver, 0, ver, 1)) { "eglInitialize failed" }
                val cfgAttr = intArrayOf(
                    EGL14.EGL_RENDERABLE_TYPE, EGL14.EGL_OPENGL_ES2_BIT,
                    EGL14.EGL_RED_SIZE, 8, EGL14.EGL_GREEN_SIZE, 8, EGL14.EGL_BLUE_SIZE, 8, EGL14.EGL_ALPHA_SIZE, 8,
                    EGL14.EGL_NONE
                )
                val cfgs = arrayOfNulls<EGLConfig>(1)
                val num = IntArray(1)
                check(EGL14.eglChooseConfig(dpy, cfgAttr, 0, cfgs, 0, 1, num, 0) && num[0] > 0) { "no EGL config" }
                val cfg = cfgs[0]!!
                ctx = EGL14.eglCreateContext(
                    dpy, cfg, EGL14.EGL_NO_CONTEXT, intArrayOf(EGL14.EGL_CONTEXT_CLIENT_VERSION, 2, EGL14.EGL_NONE), 0
                )
                check(ctx != EGL14.EGL_NO_CONTEXT) { "no EGL context" }
                surf = EGL14.eglCreateWindowSurface(dpy, cfg, st, intArrayOf(EGL14.EGL_NONE), 0)
                check(surf != EGL14.EGL_NO_SURFACE) { "no EGL surface" }
                check(EGL14.eglMakeCurrent(dpy, surf, surf, ctx)) { "eglMakeCurrent failed" }

                scene.onCreated()
                sceneReady = true
                val dim = IntArray(1)
                var lastW = -1
                var lastH = -1
                val t0 = System.nanoTime()
                while (running) {
                    if (paused) {
                        try { sleep(120) } catch (e: InterruptedException) { }
                        continue
                    }
                    val start = System.nanoTime()
                    EGL14.eglQuerySurface(dpy, surf, EGL14.EGL_WIDTH, dim, 0)
                    val w = dim[0]
                    EGL14.eglQuerySurface(dpy, surf, EGL14.EGL_HEIGHT, dim, 0)
                    val h = dim[0]
                    if (w != lastW || h != lastH) {
                        lastW = w; lastH = h
                        GLES20.glViewport(0, 0, w, h)
                        scene.onSize(w, h)
                    }
                    scene.onFrame((start - t0) / 1_000_000_000f)
                    if (!EGL14.eglSwapBuffers(dpy, surf)) break
                    val spent = (System.nanoTime() - start) / 1_000_000L
                    val wait = frameMs - spent
                    if (wait > 0) {
                        try { sleep(wait) } catch (e: InterruptedException) { }
                    }
                }
            } catch (e: Throwable) {
                if (running) fail()
            } finally {
                try { if (sceneReady) scene.onRelease() } catch (e: Throwable) { }
                try {
                    if (dpy != EGL14.EGL_NO_DISPLAY) {
                        EGL14.eglMakeCurrent(dpy, EGL14.EGL_NO_SURFACE, EGL14.EGL_NO_SURFACE, EGL14.EGL_NO_CONTEXT)
                        if (surf != EGL14.EGL_NO_SURFACE) EGL14.eglDestroySurface(dpy, surf)
                        if (ctx != EGL14.EGL_NO_CONTEXT) EGL14.eglDestroyContext(dpy, ctx)
                        EGL14.eglTerminate(dpy)
                    }
                } catch (e: Throwable) { }
            }
        }
    }
}

internal object GlUtil {
    fun program(vs: String, fs: String): Int {
        val v = shader(GLES20.GL_VERTEX_SHADER, vs)
        val f = shader(GLES20.GL_FRAGMENT_SHADER, fs)
        val p = GLES20.glCreateProgram()
        GLES20.glAttachShader(p, v)
        GLES20.glAttachShader(p, f)
        GLES20.glLinkProgram(p)
        val ok = IntArray(1)
        GLES20.glGetProgramiv(p, GLES20.GL_LINK_STATUS, ok, 0)
        if (ok[0] == 0) {
            val log = GLES20.glGetProgramInfoLog(p)
            GLES20.glDeleteProgram(p)
            throw RuntimeException("link: $log")
        }
        GLES20.glDeleteShader(v)
        GLES20.glDeleteShader(f)
        return p
    }

    private fun shader(type: Int, src: String): Int {
        val s = GLES20.glCreateShader(type)
        GLES20.glShaderSource(s, src)
        GLES20.glCompileShader(s)
        val ok = IntArray(1)
        GLES20.glGetShaderiv(s, GLES20.GL_COMPILE_STATUS, ok, 0)
        if (ok[0] == 0) {
            val log = GLES20.glGetShaderInfoLog(s)
            GLES20.glDeleteShader(s)
            throw RuntimeException("compile: $log")
        }
        return s
    }

    fun buffer(data: FloatArray): Int {
        val ids = IntArray(1)
        GLES20.glGenBuffers(1, ids, 0)
        GLES20.glBindBuffer(GLES20.GL_ARRAY_BUFFER, ids[0])
        val bb = java.nio.ByteBuffer.allocateDirect(data.size * 4).order(java.nio.ByteOrder.nativeOrder())
        val fb = bb.asFloatBuffer()
        fb.put(data).position(0)
        GLES20.glBufferData(GLES20.GL_ARRAY_BUFFER, data.size * 4, fb, GLES20.GL_STATIC_DRAW)
        return ids[0]
    }
}
