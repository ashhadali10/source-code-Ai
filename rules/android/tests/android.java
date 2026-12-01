package com.test.app;

import android.content.Context;
import android.content.Intent;
import android.util.Log;
import android.webkit.WebView;
import javax.crypto.spec.SecretKeySpec;
import javax.crypto.spec.IvParameterSpec;

public class Cases {
    class C1 extends WebViewClient {
        public void onReceivedSslError(WebView webView, SslErrorHandler sslErrorHandler, SslError sslError) {
            // ruleid: android-webview-ssl-error-proceed
            sslErrorHandler.proceed();
        }
    }
    class C2 extends WebViewClient {
        public void onReceivedSslError(WebView webView, SslErrorHandler handler, SslError err) {
            // ok: android-webview-ssl-error-proceed
            handler.cancel();
        }
        public void other(Something s) {
            // ok: android-webview-ssl-error-proceed
            s.proceed();
        }
    }

    void web(WebView w, WebSettings s) {
        // ruleid: android-webview-file-url-access
        s.setAllowUniversalAccessFromFileURLs(true);
        // ruleid: android-webview-file-url-access
        w.getSettings().setAllowFileAccessFromFileURLs(true);
        // ok: android-webview-file-url-access
        s.setAllowFileAccessFromFileURLs(false);
        // ruleid: android-webview-debugging-enabled
        WebView.setWebContentsDebuggingEnabled(true);
        if (BuildConfig.DEBUG) {
            // ok: android-webview-debugging-enabled
            WebView.setWebContentsDebuggingEnabled(true);
        }
        // ok: android-webview-debugging-enabled
        WebView.setWebContentsDebuggingEnabled(false);
        // ruleid: android-webview-javascript-interface
        w.addJavascriptInterface(new Bridge(), "Android");
        // ruleid: android-webview-loads-http-url
        w.loadUrl("http://bank.example.pk/login");
        // ok: android-webview-loads-http-url
        w.loadUrl("https://bank.example.pk/login");
        // ok: android-webview-loads-http-url
        w.loadUrl("http://10.0.2.2:8080/");
    }

    void storage(Context ctx) throws Exception {
        // ruleid: android-world-readable-writable-storage
        ctx.openFileOutput("a.txt", 1);
        // ruleid: android-world-readable-writable-storage
        ctx.getSharedPreferences("prefs", Context.MODE_WORLD_WRITEABLE);
        // ok: android-world-readable-writable-storage
        ctx.getSharedPreferences("prefs", 0);
        // ok: android-world-readable-writable-storage
        ctx.openFileOutput("a.txt", Context.MODE_PRIVATE);
        // ruleid: android-external-storage-sensitive-write
        File f = new File(Environment.getExternalStorageDirectory(), "user_password.txt");
        // ok: android-external-storage-sensitive-write
        File g = new File(Environment.getExternalStorageDirectory(), "photo.jpg");
    }

    void intents(Activity a) {
        // ruleid: android-intent-redirection
        startActivity((Intent) getIntent().getParcelableExtra("next"));
        // ruleid: android-intent-redirection
        a.startActivity((Intent) a.getIntent().getParcelableExtra("next"));
        // ok: android-intent-redirection
        startActivity(new Intent(this, Main.class));
        // ruleid: android-pending-intent-implicit-mutable
        PendingIntent.getActivity(this, 0, new Intent(), 0);
        // ok: android-pending-intent-implicit-mutable
        PendingIntent.getActivity(this, 0, new Intent(this, Main.class), 67108864);
    }

    void sql(SQLiteDatabase db, String user, String id) {
        // ruleid: android-sqlite-raw-query-concatenation
        db.rawQuery("SELECT * FROM users WHERE name = '" + user + "'", null);
        // ruleid: android-sqlite-raw-query-concatenation
        db.execSQL("DELETE FROM t WHERE id=" + id);
        // ok: android-sqlite-raw-query-concatenation
        db.rawQuery("SELECT * FROM users WHERE name = ?", new String[]{user});
        // ok: android-sqlite-raw-query-concatenation
        db.execSQL("CREATE TABLE " + "t" + " (id INTEGER)");
    }

    void sqlVar(SQLiteDatabase db, EditText e, String user) {
        String str = "SELECT * FROM users WHERE username='" + ((Object) e.getText()) + "'";
        // ruleid: android-sqlite-raw-query-concatenation
        Cursor c = db != null ? db.rawQuery(str, null) : null;
        String q2 = "DELETE FROM " + TABLE_USERS;
        // ok: android-sqlite-raw-query-concatenation
        db.execSQL(q2);
        // ok: android-sqlite-raw-query-concatenation
        db.execSQL("DELETE FROM " + UserContract.TABLE_NAME);
        String q3 = "INSERT INTO users (u, p) VALUES('" + user + "','" + e.getText() + "')";
        // ruleid: android-sqlite-raw-query-concatenation
        db.execSQL(q3);
    }

    void prefs(Context ctx, String pw, String t) {
        SharedPreferences.Editor editorEdit = this$0.getSharedPreferences("users", 0).edit();
        // ruleid: android-sensitive-data-in-shared-preferences
        editorEdit.putString("password", pw);
        // ok: android-sensitive-data-in-shared-preferences
        editorEdit.putString("username", pw);
        // ruleid: android-sensitive-data-in-shared-preferences
        ctx.getSharedPreferences("s", 0).edit().putString("auth_token", t).apply();
        // ok: android-sensitive-data-in-shared-preferences
        ctx.getSharedPreferences("s", 0).edit().putString("fcm_token", t).apply();
        // ok: android-sensitive-data-in-shared-preferences
        ctx.getSharedPreferences("s", 0).edit().putString("password_hint", t).apply();
        SharedPreferences enc = EncryptedSharedPreferences.create("secret_prefs", alias, ctx, a, b);
        // ok: android-sensitive-data-in-shared-preferences
        enc.edit().putString("password", pw).apply();
    }

    void logs(String pwd, String token, String name) {
        // ruleid: android-sensitive-data-logged
        Log.d("LOGIN", "password: " + pwd);
        // ruleid: android-sensitive-data-logged
        Log.e("API", "auth token=" + token, null);
        // ok: android-sensitive-data-logged
        Log.d("LOGIN", "user: " + name);
        // ok: android-sensitive-data-logged
        Log.d("LOGIN", "password reset screen opened");
        // ok: android-sensitive-data-logged
        Log.d("LOGIN", "pinned certificate count " + 3);
        // ruleid: android-sensitive-data-logged
        Log.d("Successful Login:", ", account=" + DoLogin.this.username + ":" + DoLogin.this.password);
        // ruleid: android-sensitive-data-logged
        Log.i("AUTH", "got " + user.getAccessToken());
        // ok: android-sensitive-data-logged
        Log.d("AUTH", "expires " + tokenExpiry + " for " + name);
        // ok: android-sensitive-data-logged
        Log.d("AUTH", "has pin " + isPinSet());
    }

    void keys() {
        // ruleid: android-hardcoded-key-bytes
        SecretKeySpec k = new SecretKeySpec(new byte[]{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}, "AES");
        // ok: android-hardcoded-key-bytes
        SecretKeySpec k2 = new SecretKeySpec(keyFromKeystore(), "AES");
    }
}
