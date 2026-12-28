package com.ghostlock.k419;

import android.app.Activity;
import android.content.ComponentName;
import android.content.ServiceConnection;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.os.Bundle;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.text.Editable;
import android.text.TextWatcher;
import android.view.KeyEvent;
import android.view.MotionEvent;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputMethodManager;
import android.widget.EditText;
import android.widget.FrameLayout;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicReference;

import com.google.android.material.color.DynamicColors;
import com.google.android.material.color.MaterialColors;
import com.termux.terminal.TerminalEmulator;
import com.termux.terminal.TerminalSession;
import com.termux.terminal.TerminalSessionClient;
import com.termux.terminal.TextStyle;
import com.termux.view.TerminalView;
import com.termux.view.TerminalViewClient;

import rikka.shizuku.Shizuku;

public class ManagerActivity extends Activity {
    private static final int REQUEST = 71;
    private final Handler main = new Handler(Looper.getMainLooper());
    private TerminalView terminalView;
    private TerminalSession terminalSession;
    private EditText input;
    private volatile String promptText = "$ ";
    private String displayedInput = "";
    private boolean suppressInput;
    private final List<String> history = new ArrayList<>();
    private int historyIndex;
    private final StringBuilder liveLog = new StringBuilder();
    private volatile GhostLockService.Proxy service;
    private volatile boolean monitoring;
    private volatile boolean terminalPolling;
    private volatile long terminalOffset;
    private int terminalEpoch;
    private final Object pollLock = new Object();
    private final Object serviceLock = new Object();
    private boolean bound;
    private Runnable pendingAction;
    private Shizuku.UserServiceArgs serviceArgs;
    private ServiceConnection connection;
    private int themeBackground;
    private int themeForeground;
    private int themeAccent;
    private boolean terminalReadyShown;

    private final Shizuku.OnRequestPermissionResultListener permissionListener = (code, result) -> {
        Runnable action = pendingAction;
        pendingAction = null;
        if (code == REQUEST && result == PackageManager.PERMISSION_GRANTED && action != null) main.post(() -> withService(action));
        else if (code == REQUEST) appendTerminal("\u001b[31mShizuku permission denied\u001b[0m\r\n");
    };

    private final TerminalViewClient viewClient = new TerminalViewClient() {
        @Override public float onScale(float scale) { return 1f; }
        @Override public void onSingleTapUp(MotionEvent e) { showKeyboard(); }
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
        @Override public void onEmulatorSet() {
            applyTerminalColors();
            terminalView.setTerminalCursorBlinkerState(true, true);
            terminalView.invalidate();
            if (!terminalReadyShown) {
                terminalReadyShown = true;
                appendTerminal("\u001b[36m[GhostLock] terminal ready\u001b[0m\r\n" + promptText);
                showStoredError();
            }
        }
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
        themeBackground = MaterialColors.getColor(this, com.google.android.material.R.attr.colorSurfaceContainerHigh, Color.BLACK);
        themeForeground = MaterialColors.getColor(this, com.google.android.material.R.attr.colorOnSurface, Color.WHITE);
        themeAccent = MaterialColors.getColor(this, android.R.attr.colorAccent, Color.CYAN);

        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(themeBackground);
        terminalView = (TerminalView) getLayoutInflater().inflate(R.layout.terminal_view, root, false);
        terminalView.setTerminalViewClient(viewClient);
        terminalView.setTextSize(13);
        terminalView.setTerminalCursorBlinkerRate(600);
        terminalView.setTypeface(Typeface.MONOSPACE);
        terminalView.setBackgroundColor(themeBackground);
        root.addView(terminalView, new FrameLayout.LayoutParams(-1, -1));

        input = new EditText(this);
        input.setBackgroundColor(Color.TRANSPARENT);
        input.setTextColor(Color.TRANSPARENT);
        input.setCursorVisible(false);
        input.setSingleLine(true);
        input.setImeOptions(EditorInfo.IME_ACTION_DONE | EditorInfo.IME_FLAG_NO_FULLSCREEN);
        input.setInputType(android.text.InputType.TYPE_CLASS_TEXT
                | android.text.InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
                | android.text.InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        input.setAlpha(0f);
        root.addView(input, new FrameLayout.LayoutParams(dp(1), dp(1)));

        input.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) { }
            @Override public void onTextChanged(CharSequence s, int start, int before, int count) { }
            @Override public void afterTextChanged(Editable s) {
                if (suppressInput) return;
                try {
                    String text = s.toString();
                    if (text.indexOf('\u0003') >= 0) {
                        clearHiddenInput();
                        stopCurrent();
                        return;
                    }
                    if (text.startsWith(displayedInput) && text.length() > displayedInput.length()) {
                        appendTerminal(text.substring(displayedInput.length()));
                    } else if (displayedInput.startsWith(text) && text.length() < displayedInput.length()) {
                        int n = displayedInput.length() - text.length();
                        StringBuilder bs = new StringBuilder();
                        for (int i = 0; i < n; i++) bs.append("\b \b");
                        appendTerminal(bs.toString());
                    } else {
                        appendTerminal("\r\u001b[K" + promptText + text);
                    }
                    displayedInput = text;
                } catch (Throwable t) {
                    reportError(t);
                }
            }
        });
        input.setOnEditorActionListener((v, actionId, event) -> {
            try {
                if (actionId == EditorInfo.IME_ACTION_DONE || actionId == EditorInfo.IME_ACTION_GO
                        || (event != null && event.getKeyCode() == KeyEvent.KEYCODE_ENTER
                        && event.getAction() == KeyEvent.ACTION_DOWN)) {
                    submitInput();
                    return true;
                }
            } catch (Throwable t) {
                reportError(t);
            }
            return false;
        });
        input.setOnKeyListener((v, keyCode, event) -> {
            try {
                if (event.getAction() != KeyEvent.ACTION_DOWN) return false;
                if (keyCode == KeyEvent.KEYCODE_ENTER || keyCode == KeyEvent.KEYCODE_NUMPAD_ENTER) {
                    submitInput();
                    return true;
                }
                if (keyCode == KeyEvent.KEYCODE_C && event.isCtrlPressed()) {
                    clearHiddenInput();
                    stopCurrent();
                    return true;
                }
                if (keyCode == KeyEvent.KEYCODE_DPAD_UP) return showHistory(-1);
                if (keyCode == KeyEvent.KEYCODE_DPAD_DOWN) return showHistory(1);
            } catch (Throwable t) {
                reportError(t);
            }
            return false;
        });

        setContentView(root);
        startTerminal();
    }

    private void startTerminal() {
        try {
            terminalSession = new TerminalSession(
                    "/system/bin/sh", "/",
                    new String[]{"/system/bin/sh", "-c", "while :; do sleep 3600; done"},
                    new String[]{"TERM=xterm-256color", "PATH=/system/bin:/system/xbin", "HOME=/data/local/tmp"},
                    3000, sessionClient);
            terminalView.attachSession(terminalSession);
            main.postDelayed(() -> {
                if (Shizuku.pingBinder() && Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED) {
                    withService(() -> { });
                } else {
                    appendPrompt();
                }
            }, 250L);
        } catch (Throwable t) {
            appendTerminal("\u001b[31mTerminal init failed: " + t + "\u001b[0m\r\n");
        }
    }

    private void applyTerminalColors() {
        TerminalEmulator emulator = terminalSession == null ? null : terminalSession.getEmulator();
        if (emulator == null) return;
        int[] palette = emulator.mColors.mCurrentColors;
        palette[TextStyle.COLOR_INDEX_BACKGROUND] = themeBackground;
        palette[TextStyle.COLOR_INDEX_FOREGROUND] = themeForeground;
        palette[TextStyle.COLOR_INDEX_CURSOR] = themeAccent;
        int[] base = {
                0xFF343A40, 0xFFC92A2A, 0xFF2B8A3E, 0xFFAD5F00,
                0xFF1864AB, 0xFF862E9C, 0xFF0B7285, 0xFF6C757D,
                0xFF868E96, 0xFFE03131, 0xFF2F9E44, 0xFFF08C00,
                0xFF1C7ED6, 0xFFAE3EC9, 0xFF1098AD, 0xFFF8F9FA
        };
        for (int i = 0; i < 16; i++) palette[i] = MaterialColors.harmonizeWithPrimary(this, base[i]);
        terminalView.setBackgroundColor(themeBackground);
    }

    private void showKeyboard() {
        input.requestFocus();
        InputMethodManager imm = (InputMethodManager) getSystemService(INPUT_METHOD_SERVICE);
        if (imm != null) imm.showSoftInput(input, InputMethodManager.SHOW_IMPLICIT);
    }

    private void clearHiddenInput() {
        suppressInput = true;
        input.setText("");
        suppressInput = false;
        displayedInput = "";
    }

    private boolean showHistory(int direction) {
        if (history.isEmpty()) return false;
        if (historyIndex >= history.size()) historyIndex = history.size();
        int next = historyIndex + direction;
        if (next < 0) next = 0;
        if (next > history.size()) next = history.size();
        historyIndex = next;
        String value = historyIndex == history.size() ? "" : history.get(historyIndex);
        suppressInput = true;
        input.setText(value);
        input.setSelection(value.length());
        suppressInput = false;
        appendTerminal("\r\u001b[K" + promptText + value);
        displayedInput = value;
        return true;
    }

    private void submitInput() {
        String cmd = input.getText().toString();
        if (!cmd.trim().isEmpty() && (history.isEmpty() || !history.get(history.size() - 1).equals(cmd))) {
            history.add(cmd);
        }
        historyIndex = history.size();
        clearHiddenInput();
        appendTerminal("\r\n");
        String trimmed = cmd.trim();
        if (trimmed.equals("gl run")) {
            withService(this::runExploit);
        } else if (trimmed.equals("gl stop")) {
            stopCurrent();
        } else if (trimmed.isEmpty()) {
            appendPrompt();
        } else {
            withService(() -> sendTerminalInput(cmd));
        }
    }

    private void stopCurrent() {
        appendTerminal("^C\r\n");
        if (service != null) {
            try {
                String result = service.stop();
                if ("stopped".equals(result)) appendTerminal("[stopped]\r\n");
            } catch (Throwable t) {
                appendTerminal("\u001b[31mStop failed: " + t + "\u001b[0m\r\n");
            }
        }
        appendPrompt();
    }

    private void withService(Runnable action) {
        try {
            if (!Shizuku.pingBinder()) {
                appendTerminal("\u001b[31mStart Shizuku, then try again.\u001b[0m\r\n");
                appendPrompt();
                return;
            }
            if (Shizuku.checkSelfPermission() != PackageManager.PERMISSION_GRANTED) {
                pendingAction = action;
                main.post(() -> Shizuku.requestPermission(REQUEST));
                appendTerminal("\u001b[33mAllow GhostLock in the Shizuku prompt.\u001b[0m\r\n");
                return;
            }
            new Thread(() -> {
                try {
                    synchronized (serviceLock) {
                        if (service == null) {
                            connect();
                            restartTerminal();
                            syncRunning();
                        }
                    }
                    action.run();
                } catch (Throwable t) {
                    reportError(t);
                    appendTerminal("\u001b[31mFailed: " + t + "\u001b[0m\r\n");
                    appendPrompt();
                }
            }, "ghostlock-action").start();
        } catch (Throwable t) {
            appendTerminal("\u001b[31mShizuku error: " + t + "\u001b[0m\r\n");
        }
    }

    private void connect() throws Exception {
        ComponentName component = new ComponentName(this, GhostLockService.class);
        serviceArgs = new Shizuku.UserServiceArgs(component).daemon(true).processNameSuffix("shell").version(6);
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
            appendPrompt();
        }
    }

    private void monitor(GhostLockService.Poll poll) {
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
                if (poll.exit != 143) appendTerminal("\u001b[31m[GhostLock] exploit exited with status " + poll.exit + "\u001b[0m\r\n");
                appendPrompt();
                return;
            }
            try {
                String identity = service.run("__ghostlock_connect_root__");
                appendTerminal(identity);
                appendTerminal("\u001b[32m[GhostLock] root shell ready\u001b[0m\r\n");
                restartTerminal();
            } catch (Throwable rootError) {
                appendTerminal("\u001b[31m[GhostLock] root shell unavailable: " + rootError + "\u001b[0m\r\n");
                appendPrompt();
            }
        } catch (Throwable t) {
            appendTerminal("\u001b[31mGhostLock monitor failed: " + t + "\u001b[0m\r\n");
        }
    }

    private void sendTerminalInput(String line) {
        try {
            service.terminalWrite((line + "\n").getBytes(StandardCharsets.UTF_8));
        } catch (Throwable t) {
            appendTerminal("\u001b[31mInput failed: " + t + "\u001b[0m\r\n");
            appendPrompt();
        }
    }

    private void restartTerminal() {
        try {
            String mode = service.terminalStart();
            synchronized (pollLock) {
                terminalEpoch++;
                terminalOffset = 0;
            }
            setPrompt("root".equals(mode) ? "# " : "$ ");
            startTerminalPoller();
        } catch (Throwable t) {
            appendTerminal("\u001b[31mTerminal failed: " + t + "\u001b[0m\r\n");
        }
    }

    private void startTerminalPoller() {
        if (terminalPolling) return;
        terminalPolling = true;
        Thread t = new Thread(() -> {
            while (terminalPolling) {
                GhostLockService.Proxy s = service;
                if (s == null) {
                    try { Thread.sleep(100L); } catch (InterruptedException e) { return; }
                    continue;
                }
                try {
                    int epoch;
                    long offset;
                    synchronized (pollLock) {
                        epoch = terminalEpoch;
                        offset = terminalOffset;
                    }
                    String delta = s.terminalPoll(offset);
                    if (!delta.isEmpty()) {
                        boolean current;
                        synchronized (pollLock) {
                            current = epoch == terminalEpoch;
                            if (current) terminalOffset = offset + delta.length();
                        }
                        if (current) appendTerminal(delta);
                    }
                } catch (Throwable ignored) { }
                try { Thread.sleep(60L); } catch (InterruptedException e) { return; }
            }
        }, "ghostlock-term-poll");
        t.setDaemon(true);
        t.start();
    }

    private void setPrompt(String value) {
        promptText = value;
    }

    private void appendPrompt() {
        appendTerminal(promptText);
    }

    private int dp(int value) { return (int) (value * getResources().getDisplayMetrics().density + 0.5f); }

    private void appendTerminal(String text) {
        if (text == null || text.isEmpty()) return;
        String normalized = text.replace("\r\n", "\n").replace("\r", "\n").replace("\n", "\r\n");
        main.post(() -> {
            try {
                liveLog.append(text);
                if (liveLog.length() > 262144) liveLog.delete(0, liveLog.length() - 262144);
                TerminalEmulator emulator = terminalSession == null ? null : terminalSession.getEmulator();
                if (emulator != null) {
                    byte[] bytes = normalized.getBytes(StandardCharsets.UTF_8);
                    emulator.append(bytes, bytes.length);
                    terminalView.onScreenUpdated();
                    terminalView.invalidate();
                }
            } catch (Throwable t) {
                reportError(t);
            }
        });
    }

    private void reportError(Throwable t) {
        String text = android.util.Log.getStackTraceString(t);
        android.util.Log.e("GhostLock", text);
        try {
            java.io.FileOutputStream out = openFileOutput("ui-error.log", MODE_APPEND);
            out.write((text + "\n").getBytes(StandardCharsets.UTF_8));
            out.close();
        } catch (Throwable ignored) { }
    }

    private void showStoredError() {
        try {
            java.io.File file = new java.io.File(getFilesDir(), "ui-error.log");
            if (!file.exists()) return;
            java.io.FileInputStream in = new java.io.FileInputStream(file);
            byte[] data = new byte[(int) Math.min(file.length(), 4096)];
            int n = in.read(data);
            in.close();
            file.delete();
            if (n > 0) appendTerminal("\u001b[31m" + new String(data, 0, n, StandardCharsets.UTF_8) + "\u001b[0m\r\n" + promptText);
        } catch (Throwable ignored) { }
    }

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
        terminalPolling = false;
        Shizuku.removeRequestPermissionResultListener(permissionListener);
        if (bound && serviceArgs != null && connection != null) try { Shizuku.unbindUserService(serviceArgs, connection, false); } catch (Throwable ignored) { }
        if (terminalSession != null) terminalSession.finishIfRunning();
        super.onDestroy();
    }
}
