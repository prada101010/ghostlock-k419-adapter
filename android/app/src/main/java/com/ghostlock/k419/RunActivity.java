package com.ghostlock.k419;

import android.content.ComponentName;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Intent;
import android.content.ServiceConnection;
import android.content.pm.PackageManager;
import android.content.res.Configuration;
import android.os.Bundle;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.RemoteException;
import android.text.SpannableStringBuilder;
import android.text.Spanned;
import android.text.style.ForegroundColorSpan;
import android.util.Log;
import android.view.View;
import android.widget.Button;
import android.widget.HorizontalScrollView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.util.concurrent.atomic.AtomicBoolean;

import rikka.shizuku.Shizuku;

/**
 * GhostLock companion app.
 *
 * Runs GhostLock and collects user-selected, separate diagnostics through
 * Shizuku. The exploit output is buffered so it can be shown live.
 */
public class RunActivity extends AppCompatActivity {

    private static final String TAG = "GhostLock";

    private static final String SHIZUKU_PKG = "moe.shizuku.privileged.api";
    private static final String SHIZUKU_ACTIVITY = "moe.shizuku.manager.MainActivity";

    private static final String ASSET_EXPLOIT = "ghostlock";
    private static final String ASSET_KO = "kernelsu-k419.ko";
    private static final String ASSET_SETUP = "ksu-setup.sh";
    private static final String STAGE_DIR = "/data/local/tmp/ghostlock-k419";

    private static final int REQ_PERMISSION = 1001;
    private static final long SERVICE_TIMEOUT_MS = 20_000L;
    private static final DiagnosticSource[] DIAGNOSTICS = {
            new DiagnosticSource("logcat", "Logcat", "logcat -b all -d -v threadtime -t 900 2>&1"),
            new DiagnosticSource("window", "Window", "dumpsys window windows 2>&1 | grep -Ei 'mCurrentFocus|mFocusedApp|Window #[0-9]+|mAttrs=|mViewVisibility|isOnScreen|mHasSurface|mPolicyVisibility' | tail -n 350"),
            new DiagnosticSource("activity", "Activity", "dumpsys activity activities 2>&1 | tail -n 300; echo; dumpsys activity services 2>&1 | grep -iE 'service|foreground|crash|ghostlock|kernelsu|oplus' | tail -n 180"),
            new DiagnosticSource("system-service", "System service", "echo '--- focused window/activity ---'; dumpsys window windows 2>&1 | grep -Ei 'mCurrentFocus|mFocusedApp|dialog|systemui|system_service|exsystem' | tail -n 120; echo '--- system/crash log ---'; logcat -b system,crash -d -v threadtime -t 600 2>&1 | grep -iE 'system.?service|dialog|fatal|crash|ANR|exception|ghostlock|kernelsu' | tail -n 300"),
            new DiagnosticSource("dmesg", "dmesg", "su -c 'id; dmesg 2>&1 | tail -n 500'"),
            new DiagnosticSource("kmsg", "Pstore / kmsg", "su -c 'found=0; for f in /sys/fs/pstore/console-ramoops* /sys/fs/pstore/dmesg-ramoops*; do [ -r \"$f\" ] || continue; found=1; echo \"--- $f ---\"; tail -n 500 \"$f\"; done; if [ -r /proc/last_kmsg ]; then found=1; echo --- /proc/last_kmsg ---; tail -n 500 /proc/last_kmsg; fi; [ $found = 1 ] || echo No readable pstore or last_kmsg file'"),
            new DiagnosticSource("device", "Device state", "echo '--- identity ---'; id; echo '--- kernel ---'; uname -a; echo '--- SELinux ---'; getenforce 2>&1; echo '--- module ---'; grep -E 'kernelsu|ksu' /proc/modules 2>&1; echo '--- relevant properties ---'; getprop | grep -iE 'boot|security|oplus|coloros|kernel' | head -n 120"),
            new DiagnosticSource("ghostlock", "GhostLock run", "tail -n 600 " + STAGE_DIR + "/last-run.log 2>&1"),
    };

    private final Handler ui = new Handler(Looper.getMainLooper());
    private final AtomicBoolean running = new AtomicBoolean(false);
    private final AtomicBoolean stopRequested = new AtomicBoolean(false);
    private final Object serviceLock = new Object();
    private final Object logLock = new Object();
    private final StringBuilder fullLog = new StringBuilder();

    private volatile GhostLockService.Proxy service;
    private boolean serviceBound;
    private boolean wantRun;

    private TextView logView;
    private ScrollView logScroll;
    private Button runButton;
    private Button stopButton;
    private Button diagnosticsButton;
    private TextView diagnosticsOutput;
    private volatile String pendingDiagnostic;
    private volatile boolean diagnosticRunning;

    // ------------------------------------------------------------------ lifecycle

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_run);

        logView = findViewById(R.id.logView);
        logScroll = findViewById(R.id.logScroll);
        runButton = findViewById(R.id.runButton);
        stopButton = findViewById(R.id.stopButton);
        diagnosticsButton = findViewById(R.id.diagnosticsButton);

        runButton.setOnClickListener(v -> requestRun());
        stopButton.setOnClickListener(v -> requestStop());
        diagnosticsButton.setOnClickListener(v -> showDiagnostics());

        appendLine("Ready. Press \"Run exploit\".");
        try {
            Shizuku.addBinderReceivedListenerSticky(onBinderReceived);
            Shizuku.addBinderDeadListener(onBinderDead);
            Shizuku.addRequestPermissionResultListener(onPermissionResult);
        } catch (Throwable t) {
            Log.e(TAG, "Shizuku initialization failed", t);
            appendLine("Shizuku initialization failed: " + t);
        }
    }

    @Override
    protected void onDestroy() {
        try {
            Shizuku.removeBinderReceivedListener(onBinderReceived);
            Shizuku.removeBinderDeadListener(onBinderDead);
            Shizuku.removeRequestPermissionResultListener(onPermissionResult);
        } catch (Throwable t) {
            Log.w(TAG, "Shizuku listener cleanup failed", t);
        }
        if (serviceBound) {
            try {
                Shizuku.unbindUserService(userServiceArgs(), connection, true);
            } catch (Throwable ignored) {
            }
            serviceBound = false;
        }
        super.onDestroy();
    }

    // ------------------------------------------------------------------ ui

    private void setRunningUi(boolean isRunning) {
        runButton.setEnabled(!isRunning);
        stopButton.setEnabled(isRunning);
    }

    private void appendLine(String msg) {
        if (msg == null || msg.isEmpty()) return;
        synchronized (logLock) {
            if (fullLog.length() > 0 && fullLog.charAt(fullLog.length() - 1) != '\n') {
                fullLog.append('\n');
            }
            fullLog.append(msg).append('\n');
        }
        Log.i(TAG, msg);
        ui.post(this::renderLog);
    }

    // Raw stream chunks must be appended verbatim: an ANSI escape or a line
    // can be split across two poll() reads.
    private void appendChunk(String chunk) {
        if (chunk == null || chunk.isEmpty()) return;
        synchronized (logLock) {
            fullLog.append(chunk);
        }
        ui.post(this::renderLog);
    }

    private void renderLog() {
        String text;
        synchronized (logLock) {
            text = fullLog.toString();
        }
        boolean dark = (getResources().getConfiguration().uiMode
                & Configuration.UI_MODE_NIGHT_MASK) == Configuration.UI_MODE_NIGHT_YES;
        logView.setText(renderAnsi(text, dark));
        logScroll.post(() -> logScroll.fullScroll(View.FOCUS_DOWN));
    }

    private static final int[] PALETTE_LIGHT = {
            0xFF343A40, // black
            0xFFC92A2A, // red
            0xFF2B8A3E, // green
            0xFFAD5F00, // yellow
            0xFF1864AB, // blue
            0xFF862E9C, // magenta
            0xFF0B7285, // cyan
            0xFF495057, // white
    };

    private static final int[] PALETTE_DARK = {
            0xFFADB5BD, // black
            0xFFFF6B6B, // red
            0xFF69DB7C, // green
            0xFFFFD43B, // yellow
            0xFF74C0FC, // blue
            0xFFDA77F2, // magenta
            0xFF66D9E8, // cyan
            0xFFF1F3F5, // white
    };

    private static CharSequence renderAnsi(String raw, boolean dark) {
        int[] palette = dark ? PALETTE_DARK : PALETTE_LIGHT;
        SpannableStringBuilder out = new SpannableStringBuilder();
        StringBuilder run = new StringBuilder();
        int color = -1;

        int i = 0;
        int n = raw.length();
        while (i < n) {
            char c = raw.charAt(i);
            if (c == 0x1b && i + 1 < n && raw.charAt(i + 1) == '[') {
                int j = i + 2;
                while (j < n && raw.charAt(j) >= 0x30 && raw.charAt(j) <= 0x3f) j++;
                while (j < n && raw.charAt(j) >= 0x20 && raw.charAt(j) <= 0x2f) j++;
                if (j >= n) break; // incomplete escape; wait for the next chunk
                char cmd = raw.charAt(j);
                if (cmd < 0x40 || cmd > 0x7e) {
                    i = j + 1;
                    continue;
                }
                if (cmd == 'm') {
                    flushRun(out, run, color);
                    color = applySgr(raw.substring(i + 2, j), color, palette);
                }
                i = j + 1;
                continue;
            }
            if (c != '\r') run.append(c);
            i++;
        }
        flushRun(out, run, color);
        return out;
    }

    private static void flushRun(SpannableStringBuilder out, StringBuilder run, int color) {
        if (run.length() == 0) return;
        int start = out.length();
        out.append(run);
        if (color != -1) {
            out.setSpan(new ForegroundColorSpan(color), start, out.length(),
                    Spanned.SPAN_EXCLUSIVE_EXCLUSIVE);
        }
        run.setLength(0);
    }

    private static int applySgr(String params, int current, int[] palette) {
        if (params.isEmpty()) return -1;
        String[] parts = params.split(";");
        int color = current;
        for (int i = 0; i < parts.length; i++) {
            int code;
            try {
                code = parts[i].isEmpty() ? 0 : Integer.parseInt(parts[i]);
            } catch (NumberFormatException e) {
                continue;
            }
            if (code == 0) {
                color = -1;
            } else if (code == 39) {
                color = -1;
            } else if (code >= 30 && code <= 37) {
                color = palette[code - 30];
            } else if (code >= 90 && code <= 97) {
                color = palette[code - 90];
            } else if (code == 38 && i + 2 < parts.length && "5".equals(parts[i + 1])) {
                // 256-colour foreground: approximate with the nearest base colour.
                try {
                    int idx = Integer.parseInt(parts[i + 2]);
                    if (idx >= 0 && idx < 8) color = palette[idx];
                    else if (idx >= 8 && idx < 16) color = palette[idx - 8];
                } catch (NumberFormatException ignored) {
                }
                i += 2;
            }
        }
        return color;
    }

    // ------------------------------------------------------------------ shizuku

    private void requestRun() {
        if (running.get()) return;
        wantRun = true;
        setRunningUi(true);
        try {
            if (!Shizuku.pingBinder()) {
                appendLine("Shizuku is not running. Opening Shizuku...");
                openShizuku();
                return;
            }
            onShizukuReady();
        } catch (Throwable t) {
            finishRun("Shizuku error: " + t);
        }
    }

    private void requestStop() {
        if (!running.get()) return;
        stopRequested.set(true);
        stopButton.setEnabled(false);
        appendLine("Stopping...");
        GhostLockService.Proxy svc = service;
        if (svc == null) {
            finishRun("Stopped.");
            return;
        }
        new Thread(() -> {
            try {
                svc.stop();
            } catch (Throwable t) {
                appendLine("Stop failed: " + t);
            }
        }, "ghostlock-stop").start();
    }

    private void openShizuku() {
        try {
            startActivity(new Intent()
                    .setComponent(new ComponentName(SHIZUKU_PKG, SHIZUKU_ACTIVITY))
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        } catch (Throwable t) {
            appendLine("Shizuku is not installed or could not be opened.");
        }
    }

    private final Shizuku.OnBinderReceivedListener onBinderReceived = () -> {
        if (wantRun && !running.get()) ui.post(this::onShizukuReady);
        else if (pendingDiagnostic != null) ui.post(this::onDiagnosticShizukuReady);
    };

    private final Shizuku.OnBinderDeadListener onBinderDead = () -> {
        appendLine("Shizuku disconnected.");
        service = null;
    };

    private final Shizuku.OnRequestPermissionResultListener onPermissionResult =
            (requestCode, grantResult) -> {
                if (requestCode != REQ_PERMISSION) return;
                ui.post(() -> {
                    if (grantResult == PackageManager.PERMISSION_GRANTED) {
                        if (wantRun) startRun();
                        else if (pendingDiagnostic != null) startDiagnostic(pendingDiagnostic);
                    } else {
                        String denied = pendingDiagnostic;
                        pendingDiagnostic = null;
                        if (denied != null) showDiagnosticText("Shizuku permission denied. Allow GhostLock in Shizuku, then retry.");
                        else finishRun("Shizuku permission denied. Allow GhostLock in Shizuku, then run again.");
                    }
                });
            };

    private void onShizukuReady() {
        if (!wantRun || running.get()) return;
        try {
            if (Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED) {
                startRun();
                return;
            }
            if (Shizuku.shouldShowRequestPermissionRationale()) {
                finishRun("GhostLock is not allowed in Shizuku. Allow it there, then run again.");
                openShizuku();
                return;
            }
            appendLine("Requesting Shizuku permission...");
            Shizuku.requestPermission(REQ_PERMISSION);
        } catch (Throwable t) {
            finishRun("Could not check Shizuku permission: " + t);
        }
    }

    private Shizuku.UserServiceArgs userServiceArgs() {
        return new Shizuku.UserServiceArgs(
                new ComponentName(getPackageName(), GhostLockService.class.getName()))
                .daemon(false)
                .processNameSuffix("shell")
                .version(2);
    }

    private final ServiceConnection connection = new ServiceConnection() {
        @Override
        public void onServiceConnected(ComponentName name, IBinder binder) {
            service = new GhostLockService.Proxy(binder);
            synchronized (serviceLock) {
                serviceLock.notifyAll();
            }
        }

        @Override
        public void onServiceDisconnected(ComponentName name) {
            service = null;
            synchronized (serviceLock) {
                serviceLock.notifyAll();
            }
        }
    };

    private boolean bindService() {
        for (int attempt = 1; attempt <= 3 && service == null; attempt++) {
            if (attempt > 1) appendLine("Retrying the shell service (attempt " + attempt + ")...");
            try {
                Shizuku.bindUserService(userServiceArgs(), connection);
                serviceBound = true;
            } catch (Throwable t) {
                Log.w(TAG, "bind threw", t);
            }
            long deadline = System.currentTimeMillis() + SERVICE_TIMEOUT_MS;
            while (service == null && System.currentTimeMillis() < deadline) {
                synchronized (serviceLock) {
                    if (service == null) {
                        try {
                            serviceLock.wait(500L);
                        } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                            return false;
                        }
                    }
                }
            }
        }
        return service != null;
    }

    private GhostLockService.Proxy requireService() throws RemoteException {
        GhostLockService.Proxy svc = service;
        if (svc == null) throw new RemoteException("Shizuku shell service is unavailable");
        return svc;
    }

    // ------------------------------------------------------------------ run

    private void startRun() {
        if (!running.compareAndSet(false, true)) return;
        wantRun = false;
        stopRequested.set(false);
        setRunningUi(true);
        new Thread(this::runExploit, "ghostlock-chain").start();
    }

    private void finishRun(String message) {
        wantRun = false;
        running.set(false);
        ui.post(() -> setRunningUi(false));
        if (message != null) appendLine(message);
    }

    private void showDiagnostics() {
        LinearLayout panel = new LinearLayout(this);
        panel.setOrientation(LinearLayout.VERTICAL);
        int pad = (int) (16 * getResources().getDisplayMetrics().density);
        panel.setPadding(pad, pad, pad, 0);

        TextView note = new TextView(this);
        note.setText("Each source is captured separately and saved under " + STAGE_DIR + "/debug. Kernel sources request existing SukiSU root access.");
        panel.addView(note);

        HorizontalScrollView sourceScroll = new HorizontalScrollView(this);
        LinearLayout sources = new LinearLayout(this);
        sources.setOrientation(LinearLayout.HORIZONTAL);
        for (DiagnosticSource source : DIAGNOSTICS) {
            Button button = new Button(this);
            button.setText(source.label);
            button.setOnClickListener(v -> requestDiagnostic(source));
            sources.addView(button);
        }
        sourceScroll.addView(sources);
        panel.addView(sourceScroll);

        diagnosticsOutput = new TextView(this);
        diagnosticsOutput.setText("Choose a source. Capturing diagnostics does not run the exploit.");
        diagnosticsOutput.setTextIsSelectable(true);
        diagnosticsOutput.setTextSize(11);
        diagnosticsOutput.setTypeface(android.graphics.Typeface.MONOSPACE);
        ScrollView outputScroll = new ScrollView(this);
        outputScroll.setFillViewport(true);
        outputScroll.addView(diagnosticsOutput);
        LinearLayout.LayoutParams outputParams = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, (int) (360 * getResources().getDisplayMetrics().density));
        panel.addView(outputScroll, outputParams);

        Button copy = new Button(this);
        copy.setText("Copy current output");
        copy.setOnClickListener(v -> {
            ClipboardManager clipboard = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
            clipboard.setPrimaryClip(ClipData.newPlainText("GhostLock diagnostics", diagnosticsOutput.getText()));
            showDiagnosticText("Copied current diagnostic output.");
        });
        panel.addView(copy);

        new AlertDialog.Builder(this)
                .setTitle("Diagnostics")
                .setView(panel)
                .setPositiveButton("Close", null)
                .show();
    }

    private void requestDiagnostic(DiagnosticSource source) {
        if (diagnosticRunning) return;
        pendingDiagnostic = source.key;
        try {
            if (!Shizuku.pingBinder()) {
                showDiagnosticText("Shizuku is not running. Open Shizuku, then retry this source.");
                openShizuku();
                return;
            }
            onDiagnosticShizukuReady();
        } catch (Throwable t) {
            pendingDiagnostic = null;
            showDiagnosticText("Shizuku error: " + t);
        }
    }

    private void onDiagnosticShizukuReady() {
        if (pendingDiagnostic == null || diagnosticRunning) return;
        try {
            if (Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED) {
                startDiagnostic(pendingDiagnostic);
            } else if (Shizuku.shouldShowRequestPermissionRationale()) {
                pendingDiagnostic = null;
                showDiagnosticText("Allow GhostLock in Shizuku, then retry this source.");
                openShizuku();
            } else {
                Shizuku.requestPermission(REQ_PERMISSION);
            }
        } catch (Throwable t) {
            pendingDiagnostic = null;
            showDiagnosticText("Could not check Shizuku permission: " + t);
        }
    }

    private void startDiagnostic(String key) {
        DiagnosticSource source = findDiagnostic(key);
        if (source == null || diagnosticRunning) return;
        pendingDiagnostic = null;
        diagnosticRunning = true;
        showDiagnosticText("Capturing " + source.label + "…");
        new Thread(() -> {
            try {
                if (!bindService()) {
                    showDiagnosticText("Could not connect to Shizuku shell service.");
                    return;
                }
                String path = STAGE_DIR + "/debug/" + source.key + "-$(date +%s).log";
                String cmd = "mkdir -p " + STAGE_DIR + "/debug; out=\"" + path + "\"; { "
                        + source.command + "\n} > \"$out\" 2>&1; "
                        + "echo '[saved] ' \"$out\"; cat \"$out\"";
                String output = requireService().run(cmd);
                showDiagnosticText(output.isEmpty() ? "No output was returned. See the saved file path above." : output);
            } catch (Throwable t) {
                showDiagnosticText("Diagnostic capture failed: " + t);
            } finally {
                diagnosticRunning = false;
            }
        }, "ghostlock-diagnostic-" + source.key).start();
    }

    private void showDiagnosticText(String text) {
        ui.post(() -> {
            if (diagnosticsOutput != null) diagnosticsOutput.setText(text);
        });
    }

    private static DiagnosticSource findDiagnostic(String key) {
        for (DiagnosticSource source : DIAGNOSTICS) {
            if (source.key.equals(key)) return source;
        }
        return null;
    }

    private static final class DiagnosticSource {
        final String key;
        final String label;
        final String command;

        DiagnosticSource(String key, String label, String command) {
            this.key = key;
            this.label = label;
            this.command = command;
        }
    }

    private void runExploit() {
        try {
            appendLine("Running GhostLock...");
            if (!bindService()) {
                finishRun("Could not connect to the Shizuku shell service.");
                return;
            }

            GhostLockService.Proxy svc = requireService();

            if (svc.run("cat /proc/modules 2>/dev/null").contains("kernelsu_k419")) {
                // The module stays loaded until reboot; run the exploit again to
                // regain root and re-run setup without reloading the module.
                appendLine("The kernelsu_k419 module is already loaded; running the exploit and setup again.");
            }

            svc.run("mkdir -p " + STAGE_DIR);
            svc.run("chmod 777 " + STAGE_DIR);
            stageFile(svc, ASSET_EXPLOIT);
            stageFile(svc, ASSET_KO);
            stageFile(svc, ASSET_SETUP);
            svc.run("chmod 755 " + STAGE_DIR + "/" + ASSET_EXPLOIT
                    + " " + STAGE_DIR + "/" + ASSET_SETUP);
            svc.run("chmod 644 " + STAGE_DIR + "/" + ASSET_KO);

            String cmd = STAGE_DIR + "/" + ASSET_EXPLOIT + " sukisu "
                    + STAGE_DIR + "/" + ASSET_KO + " "
                    + STAGE_DIR + "/" + ASSET_SETUP;

            appendLine("Running the exploit...");
            if (svc.start(cmd) != GhostLockService.OK) {
                finishRun("Could not start the run. It may already be active, or the log file "
                        + GhostLockService.LOG_PATH + " could not be created.");
                return;
            }
            appendLine("Live log file: " + GhostLockService.LOG_PATH);

            long offset = 0;
            boolean alive = true;
            while (alive) {
                GhostLockService.Poll poll = svc.poll(offset);
                if (!poll.delta.isEmpty()) {
                    offset += poll.delta.length();
                    appendChunk(poll.delta);
                }
                alive = poll.running;
                if (alive) Thread.sleep(250L);
            }

            if (stopRequested.get()) {
                finishRun("Stopped.");
                return;
            }

            boolean loaded = svc.run("cat /proc/modules 2>/dev/null").contains("kernelsu_k419");
            finishRun(loaded
                    ? "Done: the kernelsu_k419 module is loaded."
                    : "The kernelsu_k419 module is not loaded. Check the log above.");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            finishRun("Stopped.");
        } catch (Throwable t) {
            finishRun("Failed: " + t);
        }
    }

    private void stageFile(GhostLockService.Proxy svc, String name) throws Exception {
        byte[] data;
        try (InputStream in = getAssets().open(name)) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
            data = out.toByteArray();
        }
        appendLine("Writing " + name + " (" + data.length + " bytes)");
        svc.writeFile(STAGE_DIR + "/" + name, data);
    }
}
