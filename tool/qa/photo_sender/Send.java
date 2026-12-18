package app.layergram.photosender;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;

/** Only the local transport probe is allowed to receive the staged test file. */
public final class Send extends Activity {
  @Override public void onCreate(Bundle state) {
    super.onCreate(state);
    startActivity(new Intent(Intent.ACTION_SEND)
        .setClassName("app.layergram.keyboardprobe", "app.layergram.keyboardprobe.ImageTransportActivity")
        .setType("image/png")
        .putExtra(Intent.EXTRA_STREAM, Uri.parse(Source.URI))
        .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION));
    finish();
  }
}
