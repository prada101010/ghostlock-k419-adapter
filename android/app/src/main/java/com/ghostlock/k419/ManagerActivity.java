package com.ghostlock.k419;

import android.app.Activity;
import android.content.ComponentName;
import android.content.Context;
import android.content.ServiceConnection;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.os.Bundle;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.text.InputType;
import android.view.Gravity;
import android.view.KeyEvent;
import android.view.MotionEvent;
import android.view.View;
import android.view.inputmethod.EditorInfo;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicReference;

import com.google.android.material.button.MaterialButton;
import com.google.android.material.card.MaterialCardView;
import com.google.android.material.color.DynamicColors;
import com.termux.terminal.TerminalEmulator;
import com.termux.terminal.TerminalSession;
import com.termux.terminal.TerminalSessionClient;
import com.termux.view.TerminalView;
import com.termux.view.TerminalViewClient;

import rikka.shizuku.Shizuku;

/** GhostLock exploit runner and Termux terminal. */
public class ManagerActivity extends Activity {
    private static final int REQUEST = 71;
    private final Handler main = new Handler(Looper.getMainLooper());
    private TerminalView terminalView;
    private TerminalSession terminalSession;
    private TextView prompt;
    private EditText command;
    private Button runButton;
    private volatile String promptText = "$ ";
    private final StringBuilder liveLog = new StringBuilder();
    private final List<String> history = new ArrayList<>();
    private int historyIndex;
    private volatile GhostLockService.Proxy service;
    private volatile boolean monitoring;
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

    private final TerminalViewClient viewClient = new TerminalViewClient() {
        @Override public float onScale(float scale) { return 1f; }
        @Override public void onSingleTapUp(MotionEvent e) { command.requestFocus(); }
        @Override public boolean shouldBackButtonBeMappedToEscape() { return false; }
        @Override public boolean shouldEnforceCharBasedInput() { return true; }
        @Override public boolean shouldUseCtrlSpaceWorkaround() { return false; }
        @Override public boolean isTerminalViewSelected() { return false; }
        @Override public void copyModeChanged(boolean copyMode) { }
        @Override public boolean onKeyDown(int keyCode, KeyEvent e, TerminalSession session) { return false; }
        @Override public boolean onKeyUp(int keyCode, KeyEvent e) { return false; }
        @Override public boolean onLongPress(MotionEvent event) { return false; }
        @Override public boolean readControlKey() { return false; }
        @Override public boolean readAltKey() { return false; }
        @Override public boolean readShiftKey() { return false; }
        @Override public boolean readFnKey() { return false; }
        @Override public boolean onCodePoint(int codePoint, boolean ctrlDown, TerminalSession session) { return false; }
        @Override public void onEmulatorSet() { terminalView.setTerminalCursorBlinkerState(true, true); }
        @Override public void logError(String tag, String message) { }
        @Override public void logWarn(String tag, String message) { }
        @Override public void logInfo(String tag, String message) { }
        @Override public void logDebug(String tag, String message) { }
        @Override public void logVerbose(String tag, String message) { }
        @Override public void logStackTraceWithMessage(String tag, String message, Exception e) { }
        @Override public void logStackTrace(String tag, Exception e) { }
    };

    private final TerminalSessionClient sessionClient = new TerminalSessionClient() {
        @Override public void onTextChanged(TerminalSession changedSession) { terminalView.onScreenUpdated(); }
        @Override public void onTitleChanged(TerminalSession changedSession) { }
        @Override public void onSessionFinished(TerminalSession finishedSession) { }
        @Override public void onCopyTextToClipboard(TerminalSession session, String text) { }
        @Override public void onPasteTextFromClipboard(TerminalSession session) { }
        @Override public void onBell(TerminalSession session) { }
        @Override public void onColorsChanged(TerminalSession session) { terminalView.invalidate(); }
        @Override public void onTerminalCursorStateChange(boolean state) { }
        @Override public Integer getTerminalCursorStyle() { return TerminalEmulator.DEFAULT_TERMINAL_CURSOR_STYLE; }
        @Override public void logError(String tag, String message) { }
        @Override public void logWarn(String tag, String message) { }
        @Override public void logInfo(String tag, String message) { }
        @Override public void logDebug(String tag, String message) { }
        @Override public void logVerbose(String tag, String message) { }
        @Override public void logStackTraceWithMessage(String tag, String message, Exception e) { }
        @Override public void logStackTrace(String tag, Exception e) { }
    };

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        DynamicColors.applyToActivityIfAvailable(this);
        Shizuku.addRequestPermissionResultListener(permissionListener);

        LinearLayout page = new LinearLayout(this);
        page.setPadding(dp(12), dp(12), dp(12), dp(12));
        page.setOrientation(LinearLayout.VERTICAL);

        TextView title = new TextView(this);
        title.setText("GhostLock");
        title.setTextSize(24);
        page.addView(title);

        LinearLayout buttons = new LinearLayout(this);
        buttons.setOrientation(LinearLayout.HORIZONTAL);
        runButton = button("Run GhostLock");
        runButton.setOnClickListener(v -> withService(this::runExploit));
        buttons.addView(runButton, new LinearLayout.LayoutParams(0, -2, 1));
        Button stopButton = button("Stop");
        stopButton.setOnClickListener(v -> withService(() -> {
            try { appendTerminal("\u001b[33m" + service.stop() + "\u001b[0m\r\n"); }
            catch (Throwable t) { appendTerminal("Stop failed: " + t + "\r\n"); }
        }));
        buttons.addView(stopButton);
        page.addView(buttons);

        MaterialCardView terminalCard = new MaterialCardView(this);
        terminalCard.setRadius(dp(10));
        terminalCard.setCardElevation(0);
        terminalCard.setCardBackgroundColor(Color.BLACK);
        terminalView = new TerminalView(this, null);
        terminalView.setTerminalViewClient(viewClient);
        terminalView.setTextSize(13);
        terminalView.setTerminalCursorBlinkerRate(600);
        terminalView.setTypeface(Typeface.MONOSPACE);
        terminalView.setBackgroundColor(Color.BLACK);
        terminalView.setFocusable(false);
        terminalView.setFocusableInTouchMode(false);
        terminalSession = new TerminalSession(
                "/system/bin/sh", "/",
                new String[]{"/system/bin/sh", "-c", "while :; do sleep 3600; done"},
                new String[]{"TERM=xterm-256color", "PATH=/system/bin:/system/xbin", "HOME=/data/local/tmp"},
                3000, sessionClient);
        terminalView.attachSession(terminalSession);
        terminalCard.addView(terminalView, new LinearLayout.LayoutParams(-1, -1));
        page.addView(terminalCard, new LinearLayout.LayoutParams(-1, 0, 1));

        LinearLayout inputLine = new LinearLayout(this);
        inputLine.setGravity(Gravity.CENTER_VERTICAL);
        inputLine.setPadding(0, dp(6), 0, 0);
        prompt = new TextView(this);
        prompt.setText(promptText);
        prompt.setTextSize(16);
        prompt.setTypeface(Typeface.MONOSPACE);
        inputLine.addView(prompt, new LinearLayout.LayoutParams(-2, -2));

        command = new EditText(this);
        command.setSingleLine(true);
        command.setTypeface(Typeface.MONOSPACE);
        command.setTextSize(14);
        command.setHint("shell command");
        command.setImeOptions(EditorInfo.IME_ACTION_SEND | EditorInfo.IME_FLAG_NO_FULLSCREEN);
        command.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        command.setOnEditorActionListener((v, actionId, event) -> {
            if (actionId == EditorInfo.IME_ACTION_SEND ||
                    (event != null && event.getKeyCode() == KeyEvent.KEYCODE_ENTER &&
                            event.getAction() == KeyEvent.ACTION_DOWN)) {
                submitCommand();
                return true;
            }
            return false;
        });
        command.setOnKeyListener((v, keyCode, event) -> {
            if (event.getAction() != KeyEvent.ACTION_DOWN) return false;
            if (keyCode == KeyEvent.KEYCODE_DPAD_UP) return showHistory(-1);
            if (keyCode == KeyEvent.KEYCODE_DPAD_DOWN) return showHistory(1);
            return false;
        });
        inputLine.addView(command, new LinearLayout.LayoutParams(0, -2, 1));

        LinearLayout historyButtons = new LinearLayout(this);
        historyButtons.setOrientation(LinearLayout.VERTICAL);
        Button up = button("↑");
        up.setOnClickListener(v -> showHistory(-1));
        historyButtons.addView(up);
        Button down = button("↓");
        down.setOnClickListener(v -> showHistory(1));
        historyButtons.addView(down);
        inputLine.addView(historyButtons);
        page.addView(inputLine);
        setContentView(page);

        appendTerminal("\u001b[36m[GhostLock] terminal ready\u001b[0m\r\n");
        main.postDelayed(() -> {
            if (Shizuku.pingBinder() && Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED) {
                withService(() -> { });
            }
        }, 250L);
    }

    private boolean showHistory(int direction) {
        if (history.isEmpty()) return false;
        if (historyIndex >= history.size()) historyIndex = history.size();
        int next = historyIndex + direction;
        if (next < 0) next = 0;
        if (next > history.size()) next = history.size();
        historyIndex = next;
        if (historyIndex == history.size()) command.setText("");
        else command.setText(history.get(historyIndex));
        command.setSelection(command.getText().length());
        return true;
    }

    private void submitCommand() {
        String text = command.getText().toString().trim();
        if (text.isEmpty()) return;
        if (history.isEmpty() || !history.get(history.size() - 1).equals(text)) history.add(text);
        historyIndex = history.size();
        command.setText("");
        withService(() -> runCommand(text));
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
                        appendTerminal("\u001b[36m[GhostLock] connecting to Shizuku shell\u001b[0m\r\n");
                        connect();
                        appendTerminal("\u001b[32m[GhostLock] Shizuku shell connected\u001b[0m\r\n");
                    }
                    refreshPrompt();
                    syncRunning();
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
        serviceArgs = new Shizuku.UserServiceArgs(component).daemon(true).processNameSuffix("shell").version(4);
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

    private void syncRunning() {
        if (monitoring) return;
        try {
            GhostLockService.Poll poll = service.poll(0);
            if (!poll.running) {
                if (!poll.delta.isEmpty() && liveLog.length() == 0) appendTerminal(poll.delta);
                return;
            }
            monitoring = true;
            appendTerminal("\u001b[33m[GhostLock] reattached to running exploit\u001b[0m\r\n");
            new Thread(() -> {
                try { monitor(poll); }
                finally { monitoring = false; }
            }, "ghostlock-follow").start();
        } catch (Throwable ignored) { }
    }

    private void runExploit() {
        try {
            GhostLockService.Poll current = service.poll(0);
            if (current.running) {
                appendTerminal("\u001b[33m[GhostLock] exploit already running; attached\u001b[0m\r\n");
                if (!monitoring) {
                    monitoring = true;
                    try { monitor(current); }
                    finally { monitoring = false; }
                }
                return;
            }
            main.post(() -> runButton.setEnabled(false));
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
            appendTerminal("\u001b[36m[GhostLock] starting exploit\u001b[0m\r\n");
            if (service.start("/data/local/tmp/a/e") != GhostLockService.OK) {
                appendTerminal("\u001b[31m[GhostLock] exploit already active; retrying attach\u001b[0m\r\n");
                monitoring = true;
                try { monitor(service.poll(0)); }
                finally { monitoring = false; }
                return;
            }
            monitoring = true;
            try { monitor(service.poll(0)); }
            finally { monitoring = false; }
        } catch (Throwable t) {
            appendTerminal("\u001b[31mGhostLock failed: " + t + "\u001b[0m\r\n");
        } finally {
            main.post(() -> runButton.setEnabled(true));
        }
    }

    private void monitor(GhostLockService.Poll poll) {
        main.post(() -> runButton.setEnabled(false));
        try {
            long offset = 0;
            while (true) {
                if (!poll.delta.isEmpty()) {
                    appendTerminal(poll.delta);
                    offset += poll.delta.length();
                }
                if (!poll.running) break;
                Thread.sleep(120L);
                poll = service.poll(offset);
            }
            if (poll.exit != 0) {
                appendTerminal("\u001b[31m[GhostLock] exploit exited with status " + poll.exit + "\u001b[0m\r\n");
                refreshPrompt();
                return;
            }
            try {
                String identity = service.run("__ghostlock_connect_root__");
                appendTerminal(identity);
                appendTerminal("\u001b[32m[GhostLock] root shell ready\u001b[0m\r\n");
            } catch (Throwable rootError) {
                appendTerminal("\u001b[31m[GhostLock] root shell unavailable: " + rootError + "\u001b[0m\r\n");
            }
            refreshPrompt();
        } catch (Throwable t) {
            appendTerminal("\u001b[31mGhostLock monitor failed: " + t + "\u001b[0m\r\n");
        } finally {
            main.post(() -> runButton.setEnabled(true));
        }
    }

    private void runCommand(String cmd) {
        appendTerminal("\u001b[36m" + promptText.trim() + " " + cmd + "\u001b[0m\r\n");
        try { appendTerminal(service.run(cmd)); }
        catch (Throwable t) { appendTerminal("\u001b[31mCommand failed: " + t + "\u001b[0m\r\n"); }
    }

    private void refreshPrompt() {
        try {
            String uid = service.run("id -u").trim();
            setPrompt("0".equals(uid) ? "# " : "$ ");
        } catch (Throwable ignored) {
            setPrompt("$ ");
        }
    }

    private void setPrompt(String value) {
        promptText = value;
        main.post(() -> prompt.setText(value));
    }

    private int dp(int value) { return (int) (value * getResources().getDisplayMetrics().density + 0.5f); }

    private Button button(String text) {
        MaterialButton button = new MaterialButton(this);
        button.setText(text);
        return button;
    }

    private void appendTerminal(String text) {
        if (text == null || text.isEmpty()) return;
        String normalized = text.replace("\r\n", "\n").replace("\r", "\n").replace("\n", "\r\n");
        main.post(() -> {
            liveLog.append(text);
            if (liveLog.length() > 262144) liveLog.delete(0, liveLog.length() - 262144);
            TerminalEmulator emulator = terminalSession.getEmulator();
            if (emulator != null) {
                byte[] bytes = normalized.getBytes(StandardCharsets.UTF_8);
                emulator.append(bytes, bytes.length);
                terminalView.onScreenUpdated();
            }
        });
    }

    private void show(String text) { appendTerminal((text == null || text.isEmpty() ? "(no output)" : text) + "\r\n"); }

    @Override public void onResume() {
        super.onResume();
        if (terminalView != null) terminalView.setTerminalCursorBlinkerState(true, true);
        if (service != null && Shizuku.pingBinder()) withService(() -> { });
    }

    @Override public void onPause() {
        if (terminalView != null) terminalView.setTerminalCursorBlinkerState(false, false);
        super.onPause();
    }

    @Override protected void onDestroy() {
        Shizuku.removeRequestPermissionResultListener(permissionListener);
        if (bound && serviceArgs != null && connection != null) try { Shizuku.unbindUserService(serviceArgs, connection, false); } catch (Throwable ignored) { }
        if (terminalSession != null) terminalSession.finishIfRunning();
        super.onDestroy();
    }
}
