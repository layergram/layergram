// Copyright 2026 Layergram. Licensed under the Apache License, Version 2.0.
package app.layergram.keyboardprobe;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.database.Cursor;
import android.net.Uri;
import android.os.ParcelFileDescriptor;
import java.io.File;
import java.io.FileNotFoundException;

/** Non-exported input for offline phone-to-phone tests via the development bridge.
 * Only staged PNG carriers are readable, never arbitrary paths or app data.
 */
public final class FixtureImageProvider extends ContentProvider {
  @Override public boolean onCreate() { return true; }
  @Override public String getType(Uri uri) { return "image/png"; }
  @Override public ParcelFileDescriptor openFile(Uri uri, String mode)
      throws FileNotFoundException {
    if (!"r".equals(mode) || !uri.toString().matches(
        "content://app[.]layergram[.]keyboardprobe[.]fixture/(android|ios)-(back|front)[.]png")) {
      throw new FileNotFoundException();
    }
    File file = new File(getContext().getCacheDir(), uri.getLastPathSegment());
    return ParcelFileDescriptor.open(file, ParcelFileDescriptor.MODE_READ_ONLY);
  }
  @Override public Cursor query(Uri uri, String[] fields, String where,
      String[] args, String order) { return null; }
  @Override public Uri insert(Uri uri, ContentValues values) { throw new UnsupportedOperationException(); }
  @Override public int update(Uri uri, ContentValues values, String where, String[] args) {
    throw new UnsupportedOperationException();
  }
  @Override public int delete(Uri uri, String where, String[] args) {
    throw new UnsupportedOperationException();
  }
}
