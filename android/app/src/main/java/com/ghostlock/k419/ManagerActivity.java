package com.ghostlock.k419;

import android.app.Activity;
import android.content.ComponentName;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.os.Bundle;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.content.ServiceConnection;
import android.text.SpannableStringBuilder;
import android.text.Spanned;
import android.text.style.ForegroundColorSpan;
import android.view.Gravity;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicReference;

import com.google.android.material.button.MaterialButton;
import com.google.android.material.card.MaterialCardView;
import com.google.android.material.color.DynamicColors;
import com.google.android.material.textfield.TextInputLayout;

import rikka.shizuku.Shizuku;

/** GhostLock exploit runner and root terminal. */
public class ManagerActivity extends Activity {
    private static final int REQUEST = 71;
    private static final String STAGE = "/data/local/tmp/ghostlock-k419";
    private final Handler main = new Handler(Looper.getMainLooper());
    private TextView output;
    private TextView prompt;
    private EditText command;
    private Button runButton;
    private final StringBuilder liveLog = new StringBuilder();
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
        DynamicColors.applyToActivityIfAvailable(this);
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

        runButton = button("Run GhostLock");
        runButton.setOnClickListener(v -> withService(this::runExploit));
        page.addView(runButton);

        Button stopButton = button("Stop exploit");
        stopButton.setOnClickListener(v -> withService(() -> {
            try { appendLog("\u001b[33m" + service.stop() + "\u001b[0m\n"); }
            catch (Throwable t) { show("Stop failed: " + t); }
        }));
        page.addView(stopButton);

        TextView terminalTitle = new TextView(this);
        terminalTitle.setText("GhostLock shell");
        terminalTitle.setTextSize(18);
        terminalTitle.setPadding(0, dp(12), 0, dp(4));
        page.addView(terminalTitle);
        LinearLayout commandLine = new LinearLayout(this);
        commandLine.setGravity(Gravity.CENTER_VERTICAL);
        prompt = new TextView(this);
        prompt.setText("$ ");
        prompt.setTextSize(16);
        commandLine.addView(prompt, new LinearLayout.LayoutParams(-2, -2));
        TextInputLayout inputLayout = new TextInputLayout(this);
        inputLayout.setHint("Command");
        command = new com.google.android.material.textfield.TextInputEditText(this);
        command.setSingleLine(true);
        inputLayout.addView(command);
        commandLine.addView(inputLayout, new LinearLayout.LayoutParams(0, -2, 1));
        page.addView(commandLine);
        Button execute = button("Execute");
        execute.setText("Execute");
        execute.setOnClickListener(v -> {
            String text = command.getText().toString().trim();
            if (!text.isEmpty()) {
                command.setText("");
                withService(() -> runCommand(text));
            }
        });
        page.addView(execute);

        TextView logTitle = new TextView(this);
        logTitle.setText("Live output");
        logTitle.setTextSize(18);
        logTitle.setPadding(0, dp(12), 0, dp(4));
        page.addView(logTitle);

        MaterialCardView logCard = new MaterialCardView(this);
        logCard.setRadius(dp(12));
        logCard.setCardElevation(0);
        ScrollView scroll = new ScrollView(this);
        output = new TextView(this);
        output.setText("Shizuku permission is requested when an action is used.");
        output.setTextIsSelectable(true);
        output.setTypeface(android.graphics.Typeface.MONOSPACE);
        output.setTextSize(12);
        output.setPadding(dp(12), dp(10), dp(12), dp(10));
        scroll.addView(output);
        logCard.addView(scroll);
        page.addView(logCard, new LinearLayout.LayoutParams(-1, 0, 1));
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
                    if (service == null) {
                        appendLog("\u001b[36m[GhostLock] connecting to Shizuku shell…\u001b[0m\n");
                        connect();
                        appendLog("\u001b[32m[GhostLock] Shizuku shell connected\u001b[0m\n");
                    }
                    refreshPrompt();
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
        serviceArgs = new Shizuku.UserServiceArgs(component).daemon(true).processNameSuffix("shell").version(3);
        CountDownLatch connected = new CountDownLatch(1);
        AtomicReference<Throwable> bindError = new AtomicReference<>();
        connection = new ServiceConnection() {
            @Override public void onServiceConnected(ComponentName name, IBinder binder) {
                service = new GhostLockService.Proxy(binder);
                connected.countDown();
            }
            @Override public void onServiceDisconnected(ComponentName name) {
                service = null;
                connected.countDown();
            }
        };
        main.post(() -> {
            try {
                Shizuku.bindUserService(serviceArgs, connection);
                bound = true;
            } catch (Throwable t) {
                bindError.set(t);
                connected.countDown();
            }
        });
        connected.await(20, java.util.concurrent.TimeUnit.SECONDS);
        if (bindError.get() != null) throw new IllegalStateException("Shizuku bind failed", bindError.get());
        if (service == null) throw new IllegalStateException("Shizuku shell service did not connect");
    }

    private void runExploit() {
        main.post(() -> runButton.setEnabled(false));
        try {
            byte[] binary;
            try (InputStream in = getAssets().open("ghostlock"); ByteArrayOutputStream bytes = new ByteArrayOutputStream()) {
                byte[] buffer = new byte[8192];
                int count;
                while ((count = in.read(buffer)) != -1) bytes.write(buffer, 0, count);
                binary = bytes.toByteArray();
            }
            service.run("mkdir -p /data/local/tmp/a");
            service.writeFile("/data/local/tmp/a/e", binary);
            service.run("chmod 755 /data/local/tmp/a/e");
            appendLog("\u001b[36m[GhostLock] starting exploit\u001b[0m\n");
            if (service.start("/data/local/tmp/a/e") != GhostLockService.OK) {
                throw new IllegalStateException("an exploit run is already active");
            }
            long offset = 0;
            GhostLockService.Poll poll;
            while (true) {
                poll = service.poll(offset);
                if (!poll.delta.isEmpty()) {
                    appendLog(poll.delta);
                    offset += poll.delta.length();
                }
                if (!poll.running) break;
                Thread.sleep(120L);
            }
            if (poll.exit != 0) {
                appendLog("\u001b[31m[GhostLock] exploit exited with status " + poll.exit + "\u001b[0m\n");
                refreshPrompt();
                return;
            }
            String log = "";
            try {
                String identity = service.run("__ghostlock_connect_root__");
                appendLog(identity);
                log += "\u001b[32m[GhostLock] root shell ready\u001b[0m\n";
            } catch (Throwable rootError) {
                log += "\u001b[31m[GhostLock] root shell unavailable: " + rootError + "\u001b[0m\n";
            }
            appendLog(log);
            refreshPrompt();
        } catch (Throwable t) {
            appendLog("\u001b[31mGhostLock failed: " + t + "\u001b[0m\n");
        } finally {
            main.post(() -> runButton.setEnabled(true));
        }
    }

    private void runCommand(String cmd) {
        appendLog("\u001b[36m" + (prompt.getText().toString().trim()) + " " + cmd + "\u001b[0m\n");
        try { appendLog(service.run(cmd)); }
        catch (Throwable t) { appendLog("\u001b[31mCommand failed: " + t + "\u001b[0m\n"); }
    }

    private void refreshPrompt() {
        try {
            String uid = service.run("id -u").trim();
            main.post(() -> prompt.setText("0".equals(uid) ? "# " : "$ "));
        } catch (Throwable ignored) {
            main.post(() -> prompt.setText("$ "));
        }
    }

    private int dp(int value) { return (int) (value * getResources().getDisplayMetrics().density + 0.5f); }
    private Button button(String text) {
        MaterialButton button = new MaterialButton(this);
        button.setText(text);
        return button;
    }

    private void appendLog(String text) {
        if (text == null || text.isEmpty()) return;
        main.post(() -> {
            liveLog.append(text);
            output.setText(renderAnsi(liveLog.toString()));
            output.getParent().requestChildFocus(output, output);
            ((ScrollView) output.getParent()).post(() -> ((ScrollView) output.getParent()).fullScroll(ScrollView.FOCUS_DOWN));
        });
    }

    private void show(String text) { appendLog((text == null || text.isEmpty() ? "(no output)" : text) + "\n"); }

    private static CharSequence renderAnsi(String raw) {
        int[] colors = {0xFF343A40, 0xFFC92A2A, 0xFF2B8A3E, 0xFFAD5F00,
                0xFF1864AB, 0xFF862E9C, 0xFF0B7285, 0xFF495057};
        SpannableStringBuilder result = new SpannableStringBuilder();
        StringBuilder run = new StringBuilder();
        int color = -1;
        for (int i = 0; i < raw.length();) {
            if (raw.charAt(i) == 27 && i + 1 < raw.length() && raw.charAt(i + 1) == '[') {
                int end = i + 2;
                while (end < raw.length() && raw.charAt(end) != 'm') end++;
                if (end == raw.length()) break;
                flushAnsi(result, run, color);
                String[] codes = raw.substring(i + 2, end).split(";");
                for (String value : codes) {
                    try {
                        int code = value.isEmpty() ? 0 : Integer.parseInt(value);
                        if (code == 0 || code == 39) color = -1;
                        else if (code >= 30 && code <= 37) color = colors[code - 30];
                        else if (code >= 90 && code <= 97) color = colors[code - 90];
                    } catch (NumberFormatException ignored) { }
                }
                i = end + 1;
            } else {
                run.append(raw.charAt(i++));
            }
        }
        flushAnsi(result, run, color);
        return result;
    }

    private static void flushAnsi(SpannableStringBuilder result, StringBuilder run, int color) {
        if (run.length() == 0) return;
        int start = result.length();
        result.append(run);
        if (color != -1) result.setSpan(new ForegroundColorSpan(color), start, result.length(),
                Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        run.setLength(0);
    }

    @Override protected void onDestroy() {
        Shizuku.removeRequestPermissionResultListener(permissionListener);
        if (bound && serviceArgs != null && connection != null) try { Shizuku.unbindUserService(serviceArgs, connection, false); } catch (Throwable ignored) { }
        super.onDestroy();
    }
}
