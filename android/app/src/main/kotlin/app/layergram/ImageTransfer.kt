package app.layergram

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.net.Uri
import androidx.core.content.FileProvider
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodChannel
import java.io.ByteArrayOutputStream
import java.io.File
import java.util.concurrent.Executors

class ImageClipboardProvider : FileProvider()

class ImageTransfer(private val activity: Activity) {
  private companion object {
    val copies = Executors.newSingleThreadExecutor()
    var previous: File? = null
  }
  private val limit = 16 * 1024 * 1024
  private val clipboard get() = activity.getSystemService(ClipboardManager::class.java)
  private var pending: Uri? = null
  private var channel: MethodChannel? = null

  // Keep the URI opaque until Flutter has restored the unlocked identity.
  @Suppress("DEPRECATION")
  fun capture(intent: Intent): Boolean {
    if (intent.action != Intent.ACTION_SEND || intent.type?.startsWith("image/") != true) return false
    pending = runCatching {
      intent.getParcelableExtra<Uri>(Intent.EXTRA_STREAM) ?: intent.clipData?.getItemAt(0)?.uri
    }.getOrNull() ?: Uri.EMPTY
    channel?.invokeMethod("available", null)
    return true
  }

  fun attach(messenger: BinaryMessenger) {
    channel = MethodChannel(messenger, "layergram/images").also { bridge ->
      bridge.setMethodCallHandler { call, result ->
        try {
          when (call.method) {
            "copy" -> {
              val bytes = call.arguments as ByteArray
              require(bytes.size in 1..limit)
              copies.execute {
                val clip = runCatching {
                  val dir = File(activity.cacheDir, "image-clipboard").apply { mkdirs() }
                  dir.listFiles()?.filter { System.currentTimeMillis() - it.lastModified() > 86400000L }
                    ?.forEach { it.delete() }
                  val file = File.createTempFile("layergram-", ".png", dir)
                  file.writeBytes(bytes)
                  val uri = FileProvider.getUriForFile(activity, activity.packageName + ".images", file)
                  ClipData.newUri(activity.contentResolver, "Layergram", uri) to file
                }
                activity.runOnUiThread {
                  try {
                    val (data, file) = clip.getOrThrow()
                    clipboard.setPrimaryClip(data)
                    previous?.delete()
                    previous = file
                    result.success(true)
                  } catch (_: Exception) { result.error("copy", null, null) }
                }
              }
            }
            "take" -> {
              val uri = pending
              pending = null
              read(uri, result)
            }
            "paste" -> {
              val uri = if (clipboard.primaryClipDescription?.hasMimeType("image/*") == true)
                clipboard.primaryClip?.getItemAt(0)?.uri ?: Uri.EMPTY else null
              read(uri, result)
            }
            else -> result.notImplemented()
          }
        } catch (_: Exception) { result.error("image", null, null) }
      }
    }
  }

  private fun read(uri: Uri?, result: MethodChannel.Result) {
    if (uri == null) return result.success(null)
    kotlin.concurrent.thread {
      try {
        require(uri.scheme == "content")
        val bytes = requireNotNull(activity.contentResolver.openInputStream(uri)).use { input ->
          val out = ByteArrayOutputStream()
          val buffer = ByteArray(32768)
          while (true) {
            val count = input.read(buffer)
            if (count < 0) break
            require(count > 0 && out.size() + count <= limit)
            out.write(buffer, 0, count)
          }
          out.toByteArray()
        }
        result.success(bytes)
      } catch (_: Exception) { result.error("read", null, null) }
    }
  }
}
