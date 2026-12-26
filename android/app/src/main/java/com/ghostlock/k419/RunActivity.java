package com.ghostlock.k419;

import android.content.ComponentName;
import android.content.Intent;
import android.content.ServiceConnection;
import android.content.pm.PackageManager;
import android.os.Bundle;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.RemoteException;
import android.util.Log;
import android.view.View;
import android.widget.Button;
import android.widget.ScrollView;
import android.widget.TextView;

import androidx.appcompat.app.AppCompatActivity;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.util.concurrent.atomic.AtomicBoolean;

import rikka.shizuku.Shizuku;

/**
 * GhostLock companion app.
 *
 * Two actions only: run the exploit, stop it. The exploit writes its progress
 * to stdout as it goes, and the Shizuku shell service buffers that output so
 * this screen can show it live instead of after the run finishes.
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

    // ------------------------------------------------------------------ lifecycle

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_run);

        logView = findViewById(R.id.logView);
        logScroll = findViewById(R.id.logScroll);
        runButton = findViewById(R.id.runButton);
        stopButton = findViewById(R.id.stopButton);

        runButton.setOnClickListener(v -> requestRun());
        stopButton.setOnClickListener(v -> requestStop());

        Shizuku.addBinderReceivedListenerSticky(onBinderReceived);
        Shizuku.addBinderDeadListener(onBinderDead);
        Shizuku.addRequestPermissionResultListener(onPermissionResult);

        appendLog("Ready. Press \"Run exploit\".");
    }

    @Override
    protected void onDestroy() {
        Shizuku.removeBinderReceivedListener(onBinderReceived);
        Shizuku.removeBinderDeadListener(onBinderDead);
        Shizuku.removeRequestPermissionResultListener(onPermissionResult);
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

    private void appendLog(String msg) {
        if (msg == null || msg.isEmpty()) return;
        synchronized (logLock) {
            fullLog.append(msg);
            if (msg.charAt(msg.length() - 1) != '\n') fullLog.append('\n');
        }
        Log.i(TAG, msg.trim());
        ui.post(this::renderLog);
    }

    private void renderLog() {
        String text;
        synchronized (logLock) {
            text = fullLog.toString();
        }
        logView.setText(text);
        logScroll.post(() -> logScroll.fullScroll(View.FOCUS_DOWN));
    }

    // ------------------------------------------------------------------ shizuku

    private void requestRun() {
        if (running.get()) return;
        wantRun = true;
        setRunningUi(true);
        try {
            if (!Shizuku.pingBinder()) {
                appendLog("Shizuku is not running. Opening Shizuku...");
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
        appendLog("Stopping...");
        GhostLockService.Proxy svc = service;
        if (svc == null) {
            finishRun("Stopped.");
            return;
        }
        new Thread(() -> {
            try {
                svc.stop();
            } catch (Throwable t) {
                appendLog("Stop failed: " + t);
            }
        }, "ghostlock-stop").start();
    }

    private void openShizuku() {
        try {
            startActivity(new Intent()
                    .setComponent(new ComponentName(SHIZUKU_PKG, SHIZUKU_ACTIVITY))
                    .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
        } catch (Throwable t) {
            appendLog("Shizuku is not installed or could not be opened.");
        }
    }

    private final Shizuku.OnBinderReceivedListener onBinderReceived = () -> {
        if (wantRun && !running.get()) ui.post(this::onShizukuReady);
    };

    private final Shizuku.OnBinderDeadListener onBinderDead = () -> {
        appendLog("Shizuku disconnected.");
        service = null;
    };

    private final Shizuku.OnRequestPermissionResultListener onPermissionResult =
            (requestCode, grantResult) -> {
                if (requestCode != REQ_PERMISSION) return;
                ui.post(() -> {
                    if (grantResult == PackageManager.PERMISSION_GRANTED) {
                        if (wantRun) startRun();
                    } else {
                        finishRun("Shizuku permission denied. Allow GhostLock in Shizuku, then run again.");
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
            appendLog("Requesting Shizuku permission...");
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
            if (attempt > 1) appendLog("Retrying the shell service (attempt " + attempt + ")...");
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
        if (message != null) appendLog(message);
    }

    private void runExploit() {
        try {
            appendLog("Running GhostLock...");
            if (!bindService()) {
                finishRun("Could not connect to the Shizuku shell service.");
                return;
            }

            GhostLockService.Proxy svc = requireService();

            if (svc.run("cat /proc/modules 2>/dev/null").contains("kernelsu")) {
                finishRun("The kernelsu module is already loaded in this boot.");
                return;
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

            appendLog("Running the exploit...");
            if (svc.start(cmd) != GhostLockService.OK) {
                finishRun("A run is already active in the shell service.");
                return;
            }

            long offset = 0;
            boolean alive = true;
            while (alive) {
                GhostLockService.Poll poll = svc.poll(offset);
                if (!poll.delta.isEmpty()) {
                    offset += poll.delta.length();
                    appendLog(poll.delta);
                }
                alive = poll.running;
                if (alive) Thread.sleep(250L);
            }

            if (stopRequested.get()) {
                finishRun("Stopped.");
                return;
            }

            boolean loaded = svc.run("cat /proc/modules 2>/dev/null").contains("kernelsu");
            finishRun(loaded
                    ? "Done: the kernelsu module is loaded."
                    : "The kernelsu module is not loaded. Check the log above.");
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
        appendLog("Writing " + name + " (" + data.length + " bytes)");
        svc.writeFile(STAGE_DIR + "/" + name, data);
    }
}
