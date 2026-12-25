package org.akdbx.webviewfixture;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;
import android.webkit.JavascriptInterface;
import android.webkit.WebView;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;

/**
 * A synthetic sign-in page inside a web view, for akdbx's emulator test.
 *
 * Start it with "--ez debug true" to turn on web contents debugging (the
 * broker's proof route); without it the page's site cannot be read (the
 * approval route). On every input the page reports only SHA-256 hashes of
 * what its fields hold, in the log, so the test can check a fill without the
 * value.
 */
public final class Main extends Activity {
    static final String PAGE = "<!doctype html><meta name=viewport content='width=device-width'>"
            + "<style>body{margin:8px;font:16px sans-serif}input{display:block;margin:8px 0;width:300px;font:16px sans-serif}</style>"
            + "<form onsubmit='return false'><label>Email <input id=username name=username autocomplete=username></label>"
            + "<label>Password <input id=password name=password type=password autocomplete=current-password></label>"
            + "</form><script>for (const field of [username, password]) for (const kind of ['input', 'change'])"
            + " field.addEventListener(kind, () => fixture.report(username.value, password.value));</script>";

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        WebView.setWebContentsDebuggingEnabled(getIntent().getBooleanExtra("debug", false));
        WebView view = new WebView(this);
        view.getSettings().setJavaScriptEnabled(true);
        view.addJavascriptInterface(new Object() {
            @JavascriptInterface
            public void report(String username, String password) {
                Log.i("akdbx-fixture", "username=" + hash(username) + " password=" + hash(password));
            }
        }, "fixture");
        setContentView(view);
        // The history URL makes DevTools report the page's own address, as for a loaded page.
        view.loadDataWithBaseURL("https://example.com/login", PAGE, "text/html", "utf-8", "https://example.com/login");
    }

    static String hash(String value) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
            StringBuilder out = new StringBuilder();
            for (byte b : digest) {
                out.append(String.format("%02x", b));
            }
            return out.toString();
        } catch (Exception e) {
            return "error";
        }
    }
}
