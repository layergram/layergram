// Copyright 2026 Layergram. Licensed under the Apache License, Version 2.0.
package app.layergram.keyboardprobe;

import android.app.Activity;
import android.content.Intent;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.net.Uri;
import android.os.Bundle;
import android.widget.TextView;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.UUID;
import java.nio.charset.StandardCharsets;

/** QA only. An offline messaging recipient. Never reads Layergram state. */
public final class ImageTransportActivity extends Activity {
  private static final int MAX_BYTES = 16 * 1024 * 1024;
  private static final long MAX_PIXELS = 16000000L;

  @Override public void onCreate(Bundle state) {
    super.onCreate(state);
    accept(getIntent());
  }

  @Override protected void onNewIntent(Intent intent) {
    super.onNewIntent(intent);
    setIntent(intent);
    accept(intent);
  }

  private void accept(Intent intent) {
    TextView status = new TextView(this);
    status.setPadding(48, 96, 48, 48);
    status.setTextSize(20);
    setContentView(status);
    if (!Intent.ACTION_SEND.equals(intent.getAction())) {
      finish();
      return;
    }
    if ("text/plain".equals(intent.getType())) {
      CharSequence text = intent.getCharSequenceExtra(Intent.EXTRA_TEXT);
      if (text == null || text.length() == 0 || text.length() > 64000) {
        status.setText("Transport QA · Invalid text length");
        return;
      }
      byte[] bytes = text.toString().getBytes(StandardCharsets.UTF_8);
      File dir = new File(getCacheDir(), "transport/" + UUID.randomUUID());
      try {
        if (!dir.mkdirs()) throw new IOException();
        try (FileOutputStream stream = new FileOutputStream(new File(dir, "text.txt"))) {
          stream.write(bytes);
        }
        if (!new File(dir, "ready").createNewFile()) throw new IOException();
        status.setText("Transport QA · Text received · " + bytes.length + " bytes");
      } catch (IOException e) {
        status.setText("Transport QA · Text delivery failed");
      }
      return;
    }
    Uri uri = intent.getParcelableExtra(Intent.EXTRA_STREAM);
    if (uri == null || !"content".equals(uri.getScheme())) {
      status.setText("Transport QA · Missing content URI");
      return;
    }
    status.setText("Transport QA · Processing image…");
    new Thread(() -> {
      try {
        String result = receive(uri);
        runOnUiThread(() -> status.setText(result));
      } catch (IOException | RuntimeException e) {
        runOnUiThread(() -> status.setText("Transport QA · Failed: " + e.getClass().getSimpleName()));
      }
    }, "image-transport").start();
  }

  private String receive(Uri uri) throws IOException {
    File dir = new File(getCacheDir(), "transport/" + UUID.randomUUID());
    if (!dir.mkdirs()) throw new IOException();
    File original = new File(dir, "original.png");
    try (InputStream in = getContentResolver().openInputStream(uri);
         FileOutputStream out = new FileOutputStream(original)) {
      if (in == null) throw new IOException();
      byte[] buffer = new byte[32768];
      int total = 0;
      for (int n; (n = in.read(buffer)) != -1;) {
        total += n;
        if (total > MAX_BYTES) throw new IOException();
        out.write(buffer, 0, n);
      }
    }
    BitmapFactory.Options bounds = new BitmapFactory.Options();
    bounds.inJustDecodeBounds = true;
    BitmapFactory.decodeFile(original.getPath(), bounds);
    int w = bounds.outWidth, h = bounds.outHeight;
    if (w < 2 || h < 2 || (long) w * h > MAX_PIXELS || !"image/png".equals(bounds.outMimeType)) {
      throw new IOException();
    }
    Bitmap bitmap = BitmapFactory.decodeFile(original.getPath());
    if (bitmap == null) throw new IOException();
    try {
      save(bitmap, dir, "lossless.png", Bitmap.CompressFormat.PNG, 100);
      for (int quality : new int[]{95, 85, 75, 50, 25}) {
        save(bitmap, dir, "q" + quality + ".jpg", Bitmap.CompressFormat.JPEG, quality);
      }
      Bitmap half = Bitmap.createScaledBitmap(bitmap, w / 2, h / 2, true);
      try {
        save(half, dir, "half.png", Bitmap.CompressFormat.PNG, 100);
        save(half, dir, "half75.jpg", Bitmap.CompressFormat.JPEG, 75);
      } finally {
        half.recycle();
      }
    } finally {
      bitmap.recycle();
    }
    if (!new File(dir, "ready").createNewFile()) throw new IOException();
    return "Transport QA\n\nReceived PNG · " + w + " × " + h + "\n" + original.length()
        + " bytes\n\nOriginal + lossless PNG\nJPEG 95 / 85 / 75 / 50 / 25\nHalf size PNG + JPEG 75\n\nReady for delivery";
  }

  private static void save(Bitmap image, File dir, String name, Bitmap.CompressFormat format,
                           int quality) throws IOException {
    try (FileOutputStream stream = new FileOutputStream(new File(dir, name))) {
      if (!image.compress(format, quality, stream)) throw new IOException();
    }
  }
}
