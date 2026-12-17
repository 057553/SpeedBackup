package io.github.yawasau.speedbackup.webview

import android.content.Context
import android.graphics.BitmapFactory
import android.graphics.SurfaceTexture
import android.opengl.EGL14.*
import android.opengl.EGLConfig
import android.opengl.GLES30.*
import android.opengl.GLUtils
import android.os.Handler
import android.os.HandlerThread
import android.view.Choreographer
import android.view.TextureView
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.viewinterop.AndroidView
import java.nio.ByteBuffer
import java.nio.ByteOrder
import kotlin.math.*

/** Workshop 3849944732, Classic preset. No browser, audio capture or JS bridge. */
@Composable
internal fun NativeCrimsonEye(modifier: Modifier, gaze: CrimsonGaze?, active: Boolean) {
    var unavailable by remember { mutableStateOf(false) }
    if (unavailable) {
        CrimsonFallback(modifier, gaze, active)
    } else {
        AndroidView(
            factory = { context -> EyeView(context) { unavailable = true } },
            modifier = modifier,
            onRelease = { it.dispose() },
            update = { it.gaze = gaze; it.animateEye = active }
        )
    }
}

// Main-thread handoff for the dispose-before-detach case. The framework
// still owns the texture until its destroy callback transfers ownership.
private class RetiringSurface<T : Any>(private val release: (T) -> Unit) {
    private var producer: T? = null
    private var transferred = false

    fun begin(surface: T) { producer = surface }
    fun frameworkCanRelease(surface: T): Boolean {
        if (producer !== surface) return true
        transferred = true
        return false
    }
    fun producerClosed() {
        val surface = producer
        producer = null
        if (transferred && surface != null) {
            transferred = false
            release(surface)
        }
    }
}

private class EyeView(context: Context, private val fallback: () -> Unit) :
    TextureView(context), TextureView.SurfaceTextureListener, Choreographer.FrameCallback {
    var gaze: CrimsonGaze? = null
    var animateEye = false
        set(value) {
            if (field != value) {
                field = value
                requestFrame()
            }
        }
    private val worker = HandlerThread("CrimsonGL").apply { start() }
    private val handler = Handler(worker.looper)
    private val clock = Choreographer.getInstance()
    private var current: EyeGpu? = null
    private val retiring = RetiringSurface<SurfaceTexture> { it.release() }
    private var queued = false
    private var lastDraw = 0L
    private var interactiveUntil = 0L
    private var busy = false
    private var dirty = false
    private var closed = false

    init {
        surfaceTextureListener = this
        isClickable = false
        importantForAccessibility = IMPORTANT_FOR_ACCESSIBILITY_NO
    }

    override fun onSurfaceTextureAvailable(surface: SurfaceTexture, w: Int, h: Int) {
        if (closed) return
        current = EyeGpu(context.applicationContext, surface)
        requestFrame()
    }
    override fun onSurfaceTextureSizeChanged(surface: SurfaceTexture, w: Int, h: Int) = requestFrame()
    override fun onSurfaceTextureUpdated(surface: SurfaceTexture) = Unit
    override fun onSurfaceTextureDestroyed(surface: SurfaceTexture): Boolean {
        val old = current
        current = null
        clock.removeFrameCallback(this)
        queued = false
        if (old == null) return retiring.frameworkCanRelease(surface)
        // Release the producer first. TextureView must not release the consumer
        // while the worker could still be inside eglSwapBuffers.
        handler.post { try { old.close() } finally { surface.release() } }
        return false
    }
    fun dispose() {
        if (closed) return
        closed = true
        clock.removeFrameCallback(this)
        val old = current
        current = null
        if (old != null) {
            retiring.begin(old.surface)
            handler.post {
                try { old.close() } finally { main.post { retiring.producerClosed() } }
            }
        }
        worker.quitSafely()
    }
    private fun requestFrame() {
        dirty = true
        scheduleFrame()
    }
    private fun scheduleFrame() {
        if (closed || queued || busy || current == null) return
        queued = true
        clock.postFrameCallback(this)
    }
    override fun doFrame(frameTimeNanos: Long) {
        queued = false
        val gpu = current ?: return
        val w = width
        val h = height
        if (closed || w <= 0 || h <= 0) return
        val input = gaze
        val tap = input?.tap
        val touch = input?.touch ?: tap
        // Sample input every vsync. Only skip expensive draws with no fresh input.
        if (touch != null) interactiveUntil = frameTimeNanos + 550_000_000L
        val interval = if (frameTimeNanos < interactiveUntil) 16_000_000L else 32_000_000L
        if (!dirty && touch == null && frameTimeNanos - lastDraw < interval) {
            if (animateEye) scheduleFrame()
            return
        }
        lastDraw = frameTimeNanos
        input?.tap = null
        val active = animateEye
        dirty = false
        busy = true
        handler.post {
            val success = try {
                gpu.draw(frameTimeNanos, w, h, active, touch?.x, touch?.y, tap != null)
                true
            } catch (e: LinkageError) {
                android.util.Log.w("CrimsonEye", "Motion library unavailable", e)
                false
            } catch (e: Exception) {
                android.util.Log.w("CrimsonEye", "GL unavailable", e)
                false
            }
            main.post {
                busy = false
                if (!closed) {
                    if (!success && current === gpu) fallback()
                    else if (dirty || animateEye) scheduleFrame()
                }
            }
        }
    }
    private val main = Handler(android.os.Looper.getMainLooper())
}

private object CrimsonNative {
    init { System.loadLibrary("crimson") }
    external fun step(state: DoubleArray, time: Double, x: Double, y: Double, pressed: Boolean)
}

private class EyeGpu(private val app: Context, val surface: SurfaceTexture) {
    private var display = EGL_NO_DISPLAY
    private var window = EGL_NO_SURFACE
    private var context = EGL_NO_CONTEXT
    private var program = 0
    private val locations = HashMap<String, Int>()
    private var start = 0L
    private val eye = DoubleArray(16).apply { this[2] = 1.0 }
    private fun location(name: String) = locations.getOrPut(name) { glGetUniformLocation(program, name) }
    private fun uniform(name: String, value: Double) = glUniform1f(location(name), value.toFloat())
    private fun shader(kind: Int, asset: String): Int {
        val id = glCreateShader(kind)
        glShaderSource(id, app.assets.open("crimson/$asset").bufferedReader().use { it.readText() })
        glCompileShader(id)
        val result = IntArray(1)
        glGetShaderiv(id, GL_COMPILE_STATUS, result, 0)
        check(result[0] == GL_TRUE) { glGetShaderInfoLog(id) }
        return id
    }
    private fun texture(unit: Int, name: String, mipmaps: Boolean) {
        val bitmap = app.assets.open("crimson/$name").use { requireNotNull(BitmapFactory.decodeStream(it)) }
        try {
            val id = IntArray(1)
            glGenTextures(1,id,0)
            glActiveTexture(GL_TEXTURE0+unit)
            glBindTexture(GL_TEXTURE_2D,id[0])
            GLUtils.texImage2D(GL_TEXTURE_2D,0,bitmap,0)
            if (mipmaps) glGenerateMipmap(GL_TEXTURE_2D)
            glTexParameteri(GL_TEXTURE_2D,GL_TEXTURE_MIN_FILTER,if (mipmaps) GL_LINEAR_MIPMAP_LINEAR else GL_LINEAR)
            glTexParameteri(GL_TEXTURE_2D,GL_TEXTURE_MAG_FILTER,GL_LINEAR)
            glTexParameteri(GL_TEXTURE_2D,GL_TEXTURE_WRAP_S,GL_CLAMP_TO_EDGE)
            glTexParameteri(GL_TEXTURE_2D,GL_TEXTURE_WRAP_T,GL_CLAMP_TO_EDGE)
        } finally { bitmap.recycle() }
    }
    private fun initGl() {
        val candidate = eglGetDisplay(EGL_DEFAULT_DISPLAY)
        check(candidate != EGL_NO_DISPLAY && eglInitialize(candidate,null,0,null,0))
        // Only publish an owned initialization reference after success.
        display = candidate
        val configs = arrayOfNulls<EGLConfig>(1)
        val attrs = intArrayOf(EGL_RENDERABLE_TYPE,0x40,EGL_SURFACE_TYPE,EGL_WINDOW_BIT,
            EGL_RED_SIZE,8,EGL_GREEN_SIZE,8,EGL_BLUE_SIZE,8,EGL_ALPHA_SIZE,8,EGL_NONE)
        check(eglChooseConfig(display,attrs,0,configs,0,1,IntArray(1),0))
        val cfg = checkNotNull(configs[0])
        context = eglCreateContext(display,cfg,EGL_NO_CONTEXT,intArrayOf(EGL_CONTEXT_CLIENT_VERSION,3,EGL_NONE),0)
        check(context != EGL_NO_CONTEXT)
        window = eglCreateWindowSurface(display,cfg,surface,intArrayOf(EGL_NONE),0)
        check(window != EGL_NO_SURFACE && eglMakeCurrent(display,window,window,context))
        program = glCreateProgram()
        for (id in intArrayOf(shader(GL_VERTEX_SHADER,"eye.vert"),shader(GL_FRAGMENT_SHADER,"eye.frag"))) {
            glAttachShader(program,id)
            glDeleteShader(id)
        }
        glLinkProgram(program)
        val status = IntArray(1)
        glGetProgramiv(program,GL_LINK_STATUS,status,0)
        check(status[0] == GL_TRUE) { glGetProgramInfoLog(program) }
        glUseProgram(program)
        val quad = ByteBuffer.allocateDirect(32).order(ByteOrder.nativeOrder()).asFloatBuffer()
        quad.put(floatArrayOf(-1f,-1f,1f,-1f,-1f,1f,1f,1f)).rewind()
        glGenBuffers(1,status,0)
        glBindBuffer(GL_ARRAY_BUFFER,status[0])
        glBufferData(GL_ARRAY_BUFFER,32,quad,GL_STATIC_DRAW)
        val position = glGetAttribLocation(program,"in_pos")
        glEnableVertexAttribArray(position)
        glVertexAttribPointer(position,2,GL_FLOAT,false,0,0)
        texture(0,"glyphs.png",true)
        texture(1,"ref_crimson_eye.jpg",false)
        glUniform1i(location("u_atlas_tex"),0)
        glUniform1i(location("u_ref_tex"),1)
        // The classic preset leaves code background, audio and world layers off.
        uniform("u_ref_loaded",1.0)
        uniform("u_ascii_detail",300.0)
        glUniform3f(location("u_accent"),.62f,.08f,.10f)
        check(glGetError() == GL_NO_ERROR)
    }
    fun draw(now: Long, w: Int, h: Int, animated: Boolean, x: Float?, y: Float?, pressed: Boolean) {
        if (program == 0) initGl()
        if (start == 0L) start = now
        val t = (now-start)*1e-9
        if (animated) CrimsonNative.step(eye, t, x?.toDouble() ?: Double.NaN,
            y?.toDouble() ?: Double.NaN, pressed)
        glViewport(0,0,w,h)
        glUniform2f(location("u_res"),w.toFloat(),h.toFloat())
        val center = eyeCenterY(w.toFloat(), h.toFloat())
        glUniform1f(location("u_center_y"), center)
        glUniform1f(location("u_eye_size"), .72f + (.5f - center) * .75f)
        uniform("u_time",t)
        uniform("u_yaw",eye[0])
        uniform("u_pitch",eye[1])
        uniform("u_lid_open",if (animated) eye[3] else .66)
        uniform("u_pupil_scale",eye[2])
        uniform("u_threat",eye[4])
        uniform("u_glitch_pulse",if (animated) eye[5] else 0.0)
        glDrawArrays(GL_TRIANGLE_STRIP,0,4)
        check(eglSwapBuffers(display,window))
    }
    fun close() {
        val ownedDisplay = display
        val ownedWindow = window
        val ownedContext = context
        display = EGL_NO_DISPLAY
        window = EGL_NO_SURFACE
        context = EGL_NO_CONTEXT
        program = 0
        locations.clear()
        try {
            if (ownedDisplay == EGL_NO_DISPLAY) return
            try {
                if (ownedContext != EGL_NO_CONTEXT && eglGetCurrentContext() == ownedContext) {
                    eglMakeCurrent(ownedDisplay,EGL_NO_SURFACE,EGL_NO_SURFACE,EGL_NO_CONTEXT)
                }
                if (ownedWindow != EGL_NO_SURFACE) eglDestroySurface(ownedDisplay,ownedWindow)
                if (ownedContext != EGL_NO_CONTEXT) eglDestroyContext(ownedDisplay,ownedContext)
            } finally {
                eglTerminate(ownedDisplay)
            }
        } finally {
            eglReleaseThread()
        }
    }
}
