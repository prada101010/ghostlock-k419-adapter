package com.ghostlock.k419;

import android.app.Activity;
import android.content.ComponentName;
import android.content.pm.PackageManager;
import android.os.Bundle;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.content.ServiceConnection;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;

import rikka.shizuku.Shizuku;

/** GhostLock exploit runner and root terminal. */
public class ManagerActivity extends Activity {
    private static final int REQUEST = 71;
    private static final String STAGE = "/data/local/tmp/ghostlock-k419";
    private final Handler main = new Handler(Looper.getMainLooper());
    private TextView output;
    private EditText command;
    private volatile GhostLockService.Proxy service;
    private boolean bound;
    private Runnable pendingAction;
    private Shizuku.UserServiceArgs serviceArgs;
    private ServiceConnection connection;
    private final Shizuku.OnRequestPermissionResultListener permissionListener = (code, result) -> {
        Runnable action = pendingAction;
        pendingAction = null;
        if (code == REQUEST && result == PackageManager.PERMISSION_GRANTED && action != null) main.post(() -> withService(action));
        else if (code == REQUEST) show("Shizuku permission denied.");
    };

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        Shizuku.addRequestPermissionResultListener(permissionListener);
        LinearLayout page = new LinearLayout(this);
        page.setPadding(dp(16), dp(16), dp(16), dp(12));
        page.setOrientation(LinearLayout.VERTICAL);

        TextView title = new TextView(this);
        title.setText("GhostLock");
        title.setTextSize(24);
        page.addView(title);
        TextView note = new TextView(this);
        note.setText("Run the GhostLock exploit through Shizuku. Root access is temporary; app grant management is not supported.");
        page.addView(note);

        Button run = new Button(this);
        run.setText("Run GhostLock");
        run.setOnClickListener(v -> withService(this::runExploit));
        page.addView(run);

        TextView terminalTitle = new TextView(this);
        terminalTitle.setText("Root terminal (requires an available su command)");
        terminalTitle.setTextSize(18);
        terminalTitle.setPadding(0, dp(12), 0, dp(4));
        page.addView(terminalTitle);
        command = new EditText(this);
        command.setSingleLine(true);
        command.setHint("Command, e.g. id");
        page.addView(command);
        Button execute = new Button(this);
        execute.setText("Run as root");
        execute.setOnClickListener(v -> {
            String text = command.getText().toString().trim();
            if (!text.isEmpty()) withService(() -> runCommand("su -c " + quote(text)));
        });
        page.addView(execute);

        ScrollView scroll = new ScrollView(this);
        output = new TextView(this);
        output.setText("Shizuku permission is requested when an action is used.");
        output.setTextIsSelectable(true);
        output.setTypeface(android.graphics.Typeface.MONOSPACE);
        scroll.addView(output);
        page.addView(scroll, new LinearLayout.LayoutParams(-1, 0, 1));
        setContentView(page);
    }

    private void withService(Runnable action) {
        try {
            if (!Shizuku.pingBinder()) {
                show("Start Shizuku, then try again.");
                return;
            }
            if (Shizuku.checkSelfPermission() != PackageManager.PERMISSION_GRANTED) {
                pendingAction = action;
                Shizuku.requestPermission(REQUEST);
                show("Allow GhostLock in the Shizuku prompt.");
                return;
            }
            new Thread(() -> {
                try {
                    if (service == null) connect();
                    action.run();
                } catch (Throwable t) {
                    show("Failed: " + t);
                }
            }, "ghostlock-action").start();
        } catch (Throwable t) {
            show("Shizuku error: " + t);
        }
    }

    private void connect() throws Exception {
        ComponentName component = new ComponentName(this, GhostLockService.class);
        serviceArgs = new Shizuku.UserServiceArgs(component).daemon(false).processNameSuffix("shell").version(1);
        connection = new ServiceConnection() {
            @Override public void onServiceConnected(ComponentName name, IBinder binder) {
                service = new GhostLockService.Proxy(binder);
                synchronized (ManagerActivity.this) { ManagerActivity.this.notifyAll(); }
            }
            @Override public void onServiceDisconnected(ComponentName name) { service = null; }
        };
        Shizuku.bindUserService(serviceArgs, connection);
        bound = true;
        long until = System.currentTimeMillis() + 20000;
        synchronized (this) {
            while (service == null && System.currentTimeMillis() < until) wait(300);
        }
        if (service == null) throw new IllegalStateException("Shizuku shell service did not connect");
    }

    private void runExploit() {
        try {
            byte[] binary;
            try (InputStream in = getAssets().open("ghostlock"); ByteArrayOutputStream bytes = new ByteArrayOutputStream()) {
                byte[] buffer = new byte[8192];
                int count;
                while ((count = in.read(buffer)) != -1) bytes.write(buffer, 0, count);
                binary = bytes.toByteArray();
            }
            service.run("mkdir -p " + STAGE);
            service.writeFile(STAGE + "/ghostlock", binary);
            service.run("chmod 755 " + STAGE + "/ghostlock");
            show(service.run(STAGE + "/ghostlock"));
        } catch (Throwable t) {
            show("GhostLock failed: " + t);
        }
    }

    private void runCommand(String cmd) {
        try { show(service.run(cmd)); }
        catch (Throwable t) { show("Command failed: " + t); }
    }

    private static String quote(String value) { return "'" + value.replace("'", "'\\''") + "'"; }
    private int dp(int value) { return (int) (value * getResources().getDisplayMetrics().density + 0.5f); }
    private void show(String text) { main.post(() -> output.setText(text == null || text.isEmpty() ? "(no output)" : text)); }

    @Override protected void onDestroy() {
        Shizuku.removeRequestPermissionResultListener(permissionListener);
        if (bound && serviceArgs != null && connection != null) try { Shizuku.unbindUserService(serviceArgs, connection, true); } catch (Throwable ignored) { }
        super.onDestroy();
    }
}
