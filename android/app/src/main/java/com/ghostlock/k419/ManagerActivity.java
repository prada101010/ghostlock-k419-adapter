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
import android.view.Gravity;
import android.view.KeyEvent;
import android.view.MotionEvent;
import android.view.inputmethod.EditorInfo;
import android.view.inputmethod.InputMethodManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicReference;

import com.google.android.material.button.MaterialButton;
import com.google.android.material.card.MaterialCardView;
import com.google.android.material.color.DynamicColors;
import com.google.android.material.color.MaterialColors;
import com.termux.terminal.TerminalEmulator;
import com.termux.terminal.TerminalSession;
import com.termux.terminal.TerminalSessionClient;
import com.termux.view.TerminalView;
import com.termux.view.TerminalViewClient;

import rikka.shizuku.Shizuku;

public class ManagerActivity extends Activity {
    private static final int REQUEST = 71;
    private final Handler main = new Handler(Looper.getMainLooper());
    private TerminalView terminalView;
    private TerminalSession terminalSession;
    private Button runButton;
    private TextView status;
    private volatile String promptText = "$ ";
    private final StringBuilder liveLog = new StringBuilder();
    private volatile GhostLockService.Proxy service;
    private volatile boolean monitoring;
    private volatile boolean readingCommands;
    private volatile boolean terminalPolling;
    private volatile long terminalOffset;
    private final Object pollLock = new Object();
    private File commandFile;
    private boolean bound;
    private Runnable pendingAction;
    private Shizuku.UserServiceArgs serviceArgs;
    private ServiceConnection connection;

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
        @Override public boolean isTerminalViewSelected() { return true; }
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
        page.setOrientation(LinearLayout.VERTICAL);
        page.setPadding(dp(10), dp(10), dp(10), dp(10));
        page.setBackgroundColor(MaterialColors.getColor(this, com.google.android.material.R.attr.colorSurface, Color.BLACK));

        MaterialCardView header = new MaterialCardView(this);
        header.setRadius(dp(18));
        header.setCardElevation(0);
        header.setCardBackgroundColor(MaterialColors.getColor(this, com.google.android.material.R.attr.colorSurfaceContainerHigh, Color.DKGRAY));
        LinearLayout headerBody = new LinearLayout(this);
        headerBody.setOrientation(LinearLayout.VERTICAL);
        headerBody.setPadding(dp(14), dp(10), dp(14), dp(10));
        LinearLayout top = new LinearLayout(this);
        top.setGravity(Gravity.CENTER_VERTICAL);
        TextView title = new TextView(this);
        title.setText("GhostLock");
        title.setTextColor(MaterialColors.getColor(this, com.google.android.material.R.attr.colorOnSurface, Color.WHITE));
        title.setTextSize(20);
        top.addView(title, new LinearLayout.LayoutParams(0, -2, 1));
        status = new TextView(this);
        status.setText("$");
        status.setTextColor(MaterialColors.getColor(this, com.google.android.material.R.attr.colorPrimary, Color.GREEN));
        status.setTypeface(Typeface.MONOSPACE);
        status.setTextSize(18);
        top.addView(status);
        headerBody.addView(top);
        LinearLayout buttons = new LinearLayout(this);
        buttons.setPadding(0, dp(6), 0, 0);
        runButton = button("Run GhostLock");
        runButton.setOnClickListener(v -> withService(this::runExploit));
        buttons.addView(runButton, new LinearLayout.LayoutParams(0, -2, 1));
        Button stopButton = button("Stop");
        stopButton.setOnClickListener(v -> withService(() -> {
            try { appendTerminal("\u001b[33m" + service.stop() + "\u001b[0m\r\n"); }
            catch (Throwable t) { appendTerminal("Stop failed: " + t + "\r\n"); }
        }));
        buttons.addView(stopButton);
        headerBody.addView(buttons);
        header.addView(headerBody);
        page.addView(header, new LinearLayout.LayoutParams(-1, -2));

        MaterialCardView terminalCard = new MaterialCardView(this);
        terminalCard.setRadius(dp(14));
        terminalCard.setCardElevation(0);
        terminalCard.setCardBackgroundColor(Color.BLACK);
        LinearLayout.LayoutParams terminalParams = new LinearLayout.LayoutParams(-1, 0, 1);
        terminalParams.topMargin = dp(10);
        terminalView = (TerminalView) getLayoutInflater().inflate(R.layout.terminal_view, terminalCard, false);
        terminalView.setTerminalViewClient(viewClient);
        terminalView.setTextSize(13);
        terminalView.setTerminalCursorBlinkerRate(600);
        terminalView.setTypeface(Typeface.MONOSPACE);
        terminalCard.addView(terminalView, new LinearLayout.LayoutParams(-1, -1));
        page.addView(terminalCard, terminalParams);
        setContentView(page);

        startTerminal();
    }

    private void startTerminal() {
        try {
            commandFile = new File(getFilesDir(), "terminal-commands.txt");
            if (commandFile.exists()) commandFile.delete();
            commandFile.createNewFile();
            String script = "trap '' INT; while IFS= read -r line; do printf '%s\\n' \"$line\" >> '" + commandFile.getAbsolutePath() + "'; done";
            terminalSession = new TerminalSession(
                    "/system/bin/sh", "/",
                    new String[]{"/system/bin/sh", "-c", script},
                    new String[]{"TERM=xterm-256color", "PATH=/system/bin:/system/xbin", "HOME=/data/local/tmp"},
                    3000, sessionClient);
            terminalView.attachSession(terminalSession);
            appendTerminal("\u001b[36m[GhostLock] terminal ready\u001b[0m\r\n");
            startCommandReader();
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

    private void startCommandReader() {
        if (readingCommands) return;
        readingCommands = true;
        Thread t = new Thread(() -> {
            long offset = 0;
            StringBuilder line = new StringBuilder();
            try (RandomAccessFile raf = new RandomAccessFile(commandFile, "r")) {
                while (readingCommands) {
                    long length = commandFile.length();
                    if (length > offset) {
                        raf.seek(offset);
                        int b;
                        while (offset < length && (b = raf.read()) != -1) {
                            offset++;
                            if (b == '\n') {
                                String cmd = line.toString();
                                line.setLength(0);
                                withService(() -> sendTerminalInput(cmd));
                            } else if (b != '\r') {
                                line.append((char) b);
                            }
                        }
                    } else {
                        Thread.sleep(50L);
                    }
                }
            } catch (Throwable ignored) { }
        }, "ghostlock-input");
        t.setDaemon(true);
        t.start();
    }

    private void showKeyboard() {
        terminalView.requestFocus();
        InputMethodManager imm = (InputMethodManager) getSystemService(INPUT_METHOD_SERVICE);
        if (imm != null) imm.showSoftInput(terminalView, InputMethodManager.SHOW_IMPLICIT);
    }

    private void withService(Runnable action) {
        try {
            if (!Shizuku.pingBinder()) {
                appendTerminal("\u001b[31mStart Shizuku, then try again.\u001b[0m\r\n");
                return;
            }
            if (Shizuku.checkSelfPermission() != PackageManager.PERMISSION_GRANTED) {
                pendingAction = action;
                Shizuku.requestPermission(REQUEST);
                appendTerminal("\u001b[33mAllow GhostLock in the Shizuku prompt.\u001b[0m\r\n");
                return;
            }
            new Thread(() -> {
                try {
                    boolean fresh = service == null;
                    if (fresh) connect();
                    if (fresh) {
                        restartTerminal();
                        syncRunning();
                    }
                    action.run();
                } catch (Throwable t) {
                    appendTerminal("\u001b[31mFailed: " + t + "\u001b[0m\r\n");
                }
            }, "ghostlock-action").start();
        } catch (Throwable t) {
            appendTerminal("\u001b[31mShizuku error: " + t + "\u001b[0m\r\n");
        }
    }

    private void connect() throws Exception {
        ComponentName component = new ComponentName(this, GhostLockService.class);
        serviceArgs = new Shizuku.UserServiceArgs(component).daemon(true).processNameSuffix("shell").version(5);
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
                return;
            }
            try {
                String identity = service.run("__ghostlock_connect_root__");
                appendTerminal(identity);
                appendTerminal("\u001b[32m[GhostLock] root shell ready\u001b[0m\r\n");
                restartTerminal();
            } catch (Throwable rootError) {
                appendTerminal("\u001b[31m[GhostLock] root shell unavailable: " + rootError + "\u001b[0m\r\n");
            }
        } catch (Throwable t) {
            appendTerminal("\u001b[31mGhostLock monitor failed: " + t + "\u001b[0m\r\n");
        } finally {
            main.post(() -> runButton.setEnabled(true));
        }
    }

    private void sendTerminalInput(String line) {
        try {
            service.terminalWrite((line + "\n").getBytes(StandardCharsets.UTF_8));
        } catch (Throwable t) {
            appendTerminal("\u001b[31mInput failed: " + t + "\u001b[0m\r\n");
        }
    }

    private void restartTerminal() {
        try {
            String mode = service.terminalStart();
            synchronized (pollLock) { terminalOffset = 0; }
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
                    long offset;
                    synchronized (pollLock) { offset = terminalOffset; }
                    String delta = s.terminalPoll(offset);
                    if (!delta.isEmpty()) {
                        synchronized (pollLock) { terminalOffset = offset + delta.length(); }
                        appendTerminal(delta);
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
        main.post(() -> {
            status.setText(value.trim());
            status.setTextColor("0".equals(value.trim())
                    ? Color.parseColor("#FF5252")
                    : MaterialColors.getColor(this, com.google.android.material.R.attr.colorPrimary, Color.parseColor("#4CAF50")));
        });
    }

    private void appendPrompt() {
        appendTerminal(promptText);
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
            TerminalEmulator emulator = terminalSession == null ? null : terminalSession.getEmulator();
            if (emulator != null) {
                byte[] bytes = normalized.getBytes(StandardCharsets.UTF_8);
                emulator.append(bytes, bytes.length);
                terminalView.onScreenUpdated();
            }
        });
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
        readingCommands = false;
        terminalPolling = false;
        Shizuku.removeRequestPermissionResultListener(permissionListener);
        if (bound && serviceArgs != null && connection != null) try { Shizuku.unbindUserService(serviceArgs, connection, false); } catch (Throwable ignored) { }
        if (terminalSession != null) terminalSession.finishIfRunning();
        super.onDestroy();
    }
}
