package app.layergram

import android.view.ScaleGestureDetector
import android.Manifest
import android.app.Dialog
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.Color
import android.os.SystemClock
import android.view.Gravity
import android.view.WindowManager
import android.graphics.Canvas
import android.graphics.Paint
import android.graphics.Path
import android.graphics.RectF
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.RippleDrawable
import android.content.res.ColorStateList
import android.widget.FrameLayout
import android.widget.ImageButton
import android.widget.ImageView
import android.widget.LinearLayout
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.core.content.ContextCompat
import androidx.core.util.Consumer
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.window.java.layout.WindowInfoTrackerCallbackAdapter
import androidx.window.layout.FoldingFeature
import androidx.window.layout.WindowInfoTracker
import androidx.window.layout.WindowLayoutInfo
import io.flutter.embedding.android.FlutterActivity
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodChannel
import java.io.ByteArrayOutputStream
import java.util.concurrent.Executors

/** The shutter freezes the displayed frame. No external camera or storage URI. */
internal class PrivatePhotoCamera(private val host: FlutterActivity) {
  private val permissionCode = 0x4c47
  private val main by lazy { ContextCompat.getMainExecutor(host) }
  private var channel: MethodChannel? = null
  private var pending: MethodChannel.Result? = null
  private var dialog: Dialog? = null
  private var switchLabel = ""
  private var scan = false
  private var shutterLabel = ""
  private var protectPreview = true

  fun setProtection(enabled: Boolean) {
    protectPreview = enabled
    val window = dialog?.window ?: return
    val flag = WindowManager.LayoutParams.FLAG_SECURE
    if (enabled) window.addFlags(flag) else window.clearFlags(flag)
    if (android.os.Build.VERSION.SDK_INT >= 31) window.setHideOverlayWindows(enabled)
  }

  fun attach(messenger: BinaryMessenger) {
    channel = MethodChannel(messenger, "layergram/private_photo").also { api ->
      api.setMethodCallHandler { call, result ->
        when {
          call.method == "cancel" -> {
            finish()
            result.success(null)
          }
          call.method != "capture" -> result.notImplemented()
          pending != null -> result.error("busy", null, null)
          else -> {
            pending = result
            switchLabel = call.argument<String>("switchLabel") ?: "Switch camera"
            scan = call.argument<Boolean>("scan") == true
            shutterLabel = call.argument<String>("label") ?: "Take photo"
            if (permitted()) open() else {
              host.requestPermissions(arrayOf(Manifest.permission.CAMERA), permissionCode)
            }
          }
        }
      }
    }
  }

  private fun permitted() =
    host.checkSelfPermission(Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED

  fun onPermissionResult(code: Int): Boolean {
    if (code != permissionCode) return false
    if (pending != null) {
      if (permitted()) open() else finish(error = "denied")
    }
    return true
  }

  fun cancelPreview() { if (dialog != null) finish() }

  fun detach() {
    finish()
    channel?.setMethodCallHandler(null)
    channel = null
  }

  private fun finish(bytes: ByteArray? = null, error: String? = null) {
    val result = pending ?: return
    pending = null
    val current = dialog
    dialog = null
    current?.dismiss()
    if (error == null) result.success(bytes) else result.error(error, null, null)
  }

  private fun open() {
    try {
      showPreview()
    } catch (_: Exception) {
      finish(error = "unavailable")
    }
  }

  private fun showPreview() {
    if (host.isFinishing || host.isDestroyed) return finish()
    val screen = Dialog(host, android.R.style.Theme_Black_NoTitleBar)
    dialog = screen
    setProtection(protectPreview)
    val density = host.resources.displayMetrics.density
    fun dp(value: Int) = (value * density + 0.5f).toInt()
    val accent = Color.rgb(72, 224, 238)
    val rail = Color.rgb(13, 23, 32)
    val preview = object : ImageView(host) {
      private val bounds = RectF()
      private val corner = Path()
      private val line = Paint(Paint.ANTI_ALIAS_FLAG).apply {
        style = Paint.Style.STROKE
        strokeCap = Paint.Cap.ROUND
      }

      override fun onDraw(canvas: Canvas) {
        super.onDraw(canvas)
        if (!scan) return
        val image = drawable ?: return
        bounds.set(image.bounds)
        imageMatrix.mapRect(bounds)
        val unit = minOf(bounds.width(), bounds.height())
        val inset = unit * .075f
        val arm = minOf(unit * .11f, dp(36).toFloat())
        bounds.inset(inset, inset)
        corner.rewind()
        corner.moveTo(0f, arm)
        corner.lineTo(0f, arm / 3)
        corner.quadTo(0f, 0f, arm / 3, 0f)
        corner.lineTo(arm, 0f)
        for (x in -1..1 step 2) for (y in -1..1 step 2) {
          canvas.save()
          canvas.translate(if (x == 1) bounds.left else bounds.right,
            if (y == 1) bounds.top else bounds.bottom)
          canvas.scale(x.toFloat(), y.toFloat())
          line.color = 0x66000000
          line.strokeWidth = 5 * density
          canvas.drawPath(corner, line)
          line.color = accent
          line.strokeWidth = 3 * density
          canvas.drawPath(corner, line)
          canvas.restore()
        }
      }
    }.apply { setBackgroundColor(Color.BLACK) }
    fun circle(fill: Int) = GradientDrawable().apply {
      shape = GradientDrawable.OVAL
      setColor(fill)
    }
    fun button(label: String, fill: Int) = ImageButton(host).apply {
      contentDescription = label
      scaleType = ImageView.ScaleType.CENTER
      setPadding(0, 0, 0, 0)
      background = RippleDrawable(ColorStateList.valueOf(0x44000000), circle(fill), null)
    }
    val secondary = Color.rgb(38, 51, 63)
    val cancel = button(host.getString(android.R.string.cancel), secondary).apply {
      setImageResource(app.layergram.R.drawable.ic_camera_close)
      setOnClickListener { screen.cancel() }
    }
    val fill = if (scan) accent else Color.WHITE
    val shutter = button(shutterLabel, fill).apply {
      if (scan) setImageResource(app.layergram.R.drawable.ic_scan_page)
      isEnabled = false
    }
    val ring = FrameLayout(host).apply {
      background = circle(Color.TRANSPARENT).apply { setStroke(dp(3), fill) }
      addView(shutter, FrameLayout.LayoutParams(dp(62), dp(62), Gravity.CENTER))
      alpha = .38f
    }
    val flip = button(switchLabel, secondary).apply {
      setImageResource(app.layergram.R.drawable.ic_flip_lens)
      visibility = android.view.View.INVISIBLE
      isEnabled = false
    }
    val controls = FrameLayout(host).apply {
      setBackgroundColor(rail)
      addView(cancel, FrameLayout.LayoutParams(dp(48), dp(48)))
      addView(ring, FrameLayout.LayoutParams(dp(76), dp(76), Gravity.CENTER))
      addView(flip, FrameLayout.LayoutParams(dp(48), dp(48)))
      addOnLayoutChangeListener { v, _, _, _, _, _, _, _, _ ->
        val horizontal = v.width >= v.height
        val offset = minOf(dp(116), (maxOf(v.width, v.height) - dp(48)) / 2)
        for (child in listOf(cancel, flip)) {
          val delta = if (child === cancel) -offset else offset
          child.x = (v.width - child.width) / 2f + if (horizontal) delta else 0
          child.y = (v.height - child.height) / 2f + if (horizontal) 0 else delta
        }
      }
    }
    val root = LinearLayout(host).apply {
      orientation = LinearLayout.VERTICAL
      setBackgroundColor(rail)
      addView(preview, LinearLayout.LayoutParams(-1, 0, 1f))
      addView(controls, LinearLayout.LayoutParams(-1, dp(112)))
    }
    screen.setContentView(root)
    val tracker = WindowInfoTrackerCallbackAdapter(WindowInfoTracker.getOrCreate(host))
    var division: FoldingFeature? = null
    fun layoutPreview() {
      if (root.width == 0 || root.height == 0) return
      val position = IntArray(2)
      root.getLocationInWindow(position)
      val safe = ViewCompat.getRootWindowInsets(root)?.getInsets(
        WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout())
      val left = ((safe?.left ?: 0) - position[0]).coerceAtLeast(0)
      val top = ((safe?.top ?: 0) - position[1]).coerceAtLeast(0)
      var right = safe?.right ?: 0
      var bottom = safe?.bottom ?: 0
      division?.let { fold ->
        val x = fold.bounds.left - position[0]
        val y = fold.bounds.top - position[1]
        if (fold.orientation == FoldingFeature.Orientation.VERTICAL && x in 1 until root.width) {
          right = maxOf(right, root.width - x)
        } else if (fold.orientation == FoldingFeature.Orientation.HORIZONTAL && y in 1 until root.height) {
          bottom = maxOf(bottom, root.height - y)
        }
      }
      root.setPadding(left, top, right, bottom)
      val width = root.width - left - right
      val side = width > root.height - top - bottom && width >= 460 * density
      val axis = if (side) LinearLayout.HORIZONTAL else LinearLayout.VERTICAL
      if (root.orientation != axis) {
        root.orientation = axis
        preview.layoutParams = if (side) LinearLayout.LayoutParams(0, -1, 1f)
          else LinearLayout.LayoutParams(-1, 0, 1f)
        controls.layoutParams = if (side) LinearLayout.LayoutParams(dp(112), -1)
          else LinearLayout.LayoutParams(-1, dp(112))
      }
    }
    val onLayout = Consumer<WindowLayoutInfo> { info ->
      division = info.displayFeatures.filterIsInstance<FoldingFeature>().firstOrNull { it.isSeparating }
      if (dialog === screen) layoutPreview()
    }
    root.addOnLayoutChangeListener { _, _, _, _, _, _, _, _, _ -> layoutPreview() }
    ViewCompat.setOnApplyWindowInsetsListener(root) { _, insets ->
      root.post { layoutPreview() }
      insets
    }
    screen.setOnCancelListener { if (dialog === screen) finish() }
    screen.show()
    val worker = Executors.newSingleThreadExecutor()
    var capturing = false
    var frame: Bitmap? = null
    var provider: ProcessCameraProvider? = null
    var active: ImageAnalysis? = null
    screen.setOnDismissListener {
      preview.setOnTouchListener(null)
      tracker.removeWindowLayoutInfoListener(onLayout)
      active?.let { it.clearAnalyzer(); provider?.unbind(it) }
      active = null
      worker.shutdown()
      preview.setImageDrawable(null)
      frame = null
    }
    tracker.addWindowLayoutInfoListener(host, main, onLayout)
    shutter.setOnClickListener {
      val photo = frame ?: return@setOnClickListener
      capturing = true
      ring.alpha = .38f
      shutter.isEnabled = false
      flip.isEnabled = false
      active?.clearAnalyzer()
      worker.execute {
        val jpeg = runCatching {
          val output = object : ByteArrayOutputStream() {
            fun wipe() { buf.fill(0) }
          }
          try {
            check(photo.compress(Bitmap.CompressFormat.JPEG, 92, output))
            output.toByteArray()
          } finally {
            output.wipe()
          }
        }.getOrNull()
        main.execute {
          try {
            if (dialog === screen) {
              if (jpeg == null) finish(error = "capture") else finish(jpeg)
            }
          } finally {
            jpeg?.fill(0)
          }
        }
      }
    }
    preview.addOnLayoutChangeListener { view, _, _, _, _, _, _, _, _ ->
      view.display?.let { active?.targetRotation = it.rotation }
    }
    fun bind(camera: ProcessCameraProvider, front: Boolean) {
      flip.isEnabled = false
      ring.alpha = .38f
      shutter.isEnabled = false
      frame = null
      preview.setImageDrawable(null)
      preview.scaleX = if (front) -1f else 1f
      active?.let { it.clearAnalyzer(); camera.unbind(it) }
      val analysis = ImageAnalysis.Builder()
        .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
        // A dialog's ImageView may not be attached until the first layout.
        // The layout listener below keeps rotation current after attachment.
        .setTargetRotation(preview.display?.rotation
          ?: host.window.decorView.display?.rotation ?: android.view.Surface.ROTATION_0)
        .setOutputImageRotationEnabled(true)
        .build()
      active = analysis
      // Bound the queue even when the main thread is slow to draw the preview.
      val pendingFrame = java.util.concurrent.atomic.AtomicBoolean(false)
      var lastFrame = 0L
      analysis.setAnalyzer(worker) { image ->
        try {
          val now = SystemClock.elapsedRealtime()
          if (now - lastFrame >= 66 && pendingFrame.compareAndSet(false, true)) {
            lastFrame = now
            val bitmap = image.toBitmap()
            main.execute {
              pendingFrame.set(false)
              if (dialog === screen && active === analysis && !capturing) {
                frame = bitmap
                preview.setImageBitmap(bitmap)
                ring.alpha = 1f
                shutter.isEnabled = true
                flip.isEnabled = true
              }
            }
          }
        } catch (_: Exception) {
          main.execute { if (dialog === screen && active === analysis) finish(error = "capture") }
        } finally {
          image.close()
        }
      }
      val lens = if (front) CameraSelector.DEFAULT_FRONT_CAMERA else CameraSelector.DEFAULT_BACK_CAMERA
      val bound = camera.bindToLifecycle(host, lens, analysis)
      val pinch = ScaleGestureDetector(host, object : ScaleGestureDetector.SimpleOnScaleGestureListener() {
        private var zoom = 0f

        override fun onScaleBegin(detector: ScaleGestureDetector): Boolean {
          zoom = 0f
          return true
        }

        override fun onScale(detector: ScaleGestureDetector): Boolean {
          if (dialog !== screen || active !== analysis || capturing || frame == null ||
              host.isFinishing || host.isDestroyed) return true
          val state = bound.cameraInfo.zoomState.value ?: return true
          val minZoom = state.minZoomRatio
          val maxZoom = minOf(state.maxZoomRatio, 8f)
          if (maxZoom <= minZoom) return true
          val factor = detector.scaleFactor
          if (!factor.isFinite() || factor <= 0f) return true
          val base = if (zoom > 0f) zoom else state.zoomRatio
          zoom = (base * factor).coerceIn(minZoom, maxZoom)
          if (zoom != base) bound.cameraControl.setZoomRatio(zoom)
          return true
        }
      }).apply { isQuickScaleEnabled = false }
      preview.setOnTouchListener { _, event -> pinch.onTouchEvent(event); true }
      flip.setOnClickListener {
        try {
          bind(camera, !front)
        } catch (_: Exception) {
          finish(error = "unavailable")
        }
      }
      preview.postDelayed({
        if (dialog === screen && active === analysis && frame == null) finish(error = "unavailable")
      }, 30000)
    }
    // Fail closed on camera contention or a disabled camera with no frames.
    preview.postDelayed({
      if (dialog === screen && provider == null) finish(error = "unavailable")
    }, 30000)
    val future = ProcessCameraProvider.getInstance(host)
    future.addListener({
      if (dialog === screen) {
        try {
          val camera = future.get()
          provider = camera
          val back = camera.hasCamera(CameraSelector.DEFAULT_BACK_CAMERA)
          val front = camera.hasCamera(CameraSelector.DEFAULT_FRONT_CAMERA)
          if (back && front) flip.visibility = android.view.View.VISIBLE
          bind(camera, !back)
        } catch (_: Exception) {
          finish(error = "unavailable")
        }
      }
    }, main)
  }
}
