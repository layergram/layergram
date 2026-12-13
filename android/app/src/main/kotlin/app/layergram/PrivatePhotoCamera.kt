package app.layergram

import android.Manifest
import android.app.Dialog
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.Color
import android.os.SystemClock
import android.view.Gravity
import android.view.WindowManager
import android.widget.Button
import android.widget.ImageView
import android.widget.LinearLayout
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.core.content.ContextCompat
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
    val preview = ImageView(host).apply { setBackgroundColor(Color.BLACK) }
    val shutter = Button(host).apply { text = shutterLabel; isEnabled = false }
    val cancel = Button(host).apply {
      setText(android.R.string.cancel)
      setOnClickListener { screen.cancel() }
    }
    val controls = LinearLayout(host).apply {
      gravity = Gravity.CENTER
      addView(cancel)
      addView(shutter)
    }
    screen.setContentView(LinearLayout(host).apply {
      orientation = LinearLayout.VERTICAL
      addView(preview, LinearLayout.LayoutParams(-1, 0, 1f))
      addView(controls, LinearLayout.LayoutParams(-1, -2))
    })
    screen.setOnCancelListener { if (dialog === screen) finish() }
    screen.show()
    val worker = Executors.newSingleThreadExecutor()
    var capturing = false
    var frame: Bitmap? = null
    var provider: ProcessCameraProvider? = null
    val analysis = ImageAnalysis.Builder()
      .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
      .setTargetRotation(preview.display.rotation)
      .setOutputImageRotationEnabled(true)
      .build()
    screen.setOnDismissListener {
      analysis.clearAnalyzer()
      provider?.unbind(analysis)
      worker.shutdown()
      preview.setImageDrawable(null)
      frame = null
    }
    shutter.setOnClickListener {
      val photo = frame ?: return@setOnClickListener
      capturing = true
      shutter.isEnabled = false
      analysis.clearAnalyzer()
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
      view.display?.let { analysis.targetRotation = it.rotation }
    }
    var lastFrame = 0L
    analysis.setAnalyzer(worker) { image ->
      try {
        val now = SystemClock.elapsedRealtime()
        if (now - lastFrame >= 66) {
          lastFrame = now
          val bitmap = image.toBitmap()
          main.execute {
            if (dialog === screen && !capturing) {
              frame = bitmap
              preview.setImageBitmap(bitmap)
              shutter.isEnabled = true
            }
          }
        }
      } catch (_: Exception) {
        main.execute { if (dialog === screen) finish(error = "capture") }
      } finally {
        image.close()
      }
    }
    // Fail closed on camera contention or a disabled camera with no frames.
    preview.postDelayed({
      if (dialog === screen && frame == null) finish(error = "unavailable")
    }, 10000)
    val future = ProcessCameraProvider.getInstance(host)
    future.addListener({
      if (dialog === screen) {
        try {
          val camera = future.get()
          provider = camera
          val lens = if (camera.hasCamera(CameraSelector.DEFAULT_BACK_CAMERA))
            CameraSelector.DEFAULT_BACK_CAMERA else CameraSelector.DEFAULT_FRONT_CAMERA
          camera.bindToLifecycle(host, lens, analysis)
        } catch (_: Exception) {
          finish(error = "unavailable")
        }
      }
    }, main)
  }
}
