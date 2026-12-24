package app.layergram.waprobe;

import android.app.Activity;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;

public class Probe extends Activity {
  private String expected;
  private TextView status;

  @Override
  public void onCreate(Bundle state) {
    super.onCreate(state);
    ScrollView scroll = new ScrollView(this);
    LinearLayout list = new LinearLayout(this);
    list.setOrientation(LinearLayout.VERTICAL);
    list.setPadding(32, 32, 32, 32);
    scroll.addView(list);
    setContentView(scroll);
    status = new TextView(this);
    status.setTextSize(18);
    list.addView(status);
    status.setText("Solo chat personale. Copia il messaggio inviato e torna qui.");
    Button check = new Button(this);
    check.setText("Confronta con appunti");
    list.addView(check);
    check.setOnClickListener(v -> compare());
    try {
      for (String file : getAssets().list("")) {
        if (!file.matches("(cover|link|limit|bytes|points)[0-9]+")) continue;
        String text = readFixture(file);
        LinearLayout row = new LinearLayout(this);
        list.addView(row);
        for (boolean view : new boolean[]{true, false}) {
          Button button = new Button(this);
          row.addView(button, new LinearLayout.LayoutParams(0, -2, 1));
          button.setText(file + " " + text.length() + (view ? " VIEW" : " SEND"));
          button.setOnClickListener(v -> launch(file, text, view));
        }
      }
    } catch (IOException e) {
      status.setText("Fixture unavailable");
    }
  }

  private String readFixture(String file) throws IOException {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    try (InputStream in = getAssets().open(file)) {
      byte[] buf = new byte[4096];
      int count;
      while ((count = in.read(buf)) > 0) out.write(buf, 0, count);
    }
    return out.toString("UTF-8");
  }

  private void launch(String file, String text, boolean view) {
    expected = text;
    Uri uri = new Uri.Builder().scheme("whatsapp").authority("send")
        .appendQueryParameter("text", text).build();
    if (!text.equals(uri.getQueryParameter("text"))) throw new AssertionError();
    Intent intent = view ? new Intent(Intent.ACTION_VIEW, uri)
        : new Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, text);
    status.setText(file + " " + text.length() + (view ? " URI " + uri.toString().length() : " SEND"));
    try {
      startActivity(intent.setPackage("com.whatsapp"));
    } catch (RuntimeException e) {
      status.setText(e.getClass().getSimpleName());
    }
  }

  private static String invisible(String text, String alphabet) {
    StringBuilder result = new StringBuilder();
    for (int i = 0; i < text.length(); i++) {
      char c = text.charAt(i);
      if (alphabet.indexOf(c) >= 0) result.append(c);
    }
    return result.toString();
  }

  private static String stats(String label, String alphabet, String expected, String actual) {
    String a = invisible(expected, alphabet);
    String b = invisible(actual, alphabet);
    return " " + label + " " + b.length() + "/" + a.length() + (a.equals(b) ? " OK" : " KO");
  }

  private void compare() {
    if (expected == null) {
      status.setText("Seleziona prima una prova");
      return;
    }
    ClipData clip = getSystemService(ClipboardManager.class).getPrimaryClip();
    if (clip == null || clip.getItemAt(0).getText() == null) {
      status.setText("Nessun testo negli appunti");
      return;
    }
    String actual = clip.getItemAt(0).getText().toString();
    int i = 0;
    while (i < Math.min(actual.length(), expected.length())
        && actual.charAt(i) == expected.charAt(i)) i++;
    status.setText((actual.equals(expected) ? "INTEGRO " + i
        : "DIVERSO " + actual.length() + "/" + expected.length() + " prima differenza " + i)
        + stats("payload", "\u200b\u200c\u200d\u2061", expected, actual)
        + stats("noise", "\u2063\u2064\ufeff", expected, actual));
  }
}
