package com.ghostlock.k419;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.DownloadManager;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.content.pm.PackageManager;
import android.database.Cursor;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.net.Uri;
import android.os.Bundle;
import android.os.Environment;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.RemoteException;
import android.provider.Settings;
import android.util.Log;
import android.util.TypedValue;
import android.view.Gravity;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.util.concurrent.atomic.AtomicBoolean;

import rikka.shizuku.Shizuku;

/**
 * Companion app for GhostLock on 4.19.152-perf+ (k419).
 *
 * - Runs the exploit through Shizuku (shell identity via user service).
 * - Downloads the official SukiSU Nova manager APK.
 * - Shows and copies the run log.
 */
public class RunActivity extends Activity {

    private static final String TAG = "GhostLock";

    private static final String SHIZUKU_PKG = "moe.shizuku.privileged.api";
    private static final String SHIZUKU_ACTIVITY = "moe.shizuku.manager.MainActivity";

    private static final String ASSET_EXPLOIT = "ghostlock";
    private static final String ASSET_KO = "kernelsu-k419.ko";
    private static final String ASSET_SETUP = "ksu-setup.sh";

    private static final String STAGE_DIR = "/data/local/tmp/ghostlock-k419";

    private static final String SUKISU_URL =
            "https://github.com/SukiSU-Nova/SukiSU-Nova/releases/download/v3.0.0/" +
            "SukiSU_Nova_v3.0.0_35000-arm64-v8a-release.apk";
    private static final String SUKISU_FILE =
            "SukiSU_Nova_v3.0.0_35000-arm64-v8a-release.apk";
    private static final String APK_MIME = "application/vnd.android.package-archive";

    private static final int REQ_PERMISSION = 1001;
    private static final long SERVICE_TIMEOUT_S = 20;
    private static final double MAX_LOADAVG = 2.0;

    private final Handler ui = new Handler(Looper.getMainLooper());
    private final AtomicBoolean chainRunning = new AtomicBoolean(false);
    private final AtomicBoolean permissionPending = new AtomicBoolean(false);
    private final AtomicBoolean downloadRunning = new AtomicBoolean(false);
    private final AtomicBoolean pollActive = new AtomicBoolean(false);
    private final Object serviceLock = new Object();
    private final Object logLock = new Object();
    private final StringBuilder fullLog = new StringBuilder();

    private volatile boolean wantRun = false;
    private volatile GhostLockService.Proxy service;
    private boolean serviceBound = false;

    private AlertDialog dialog;
    private TextView logView;
    private ScrollView logScroll;
    private Button runBtn, downloadBtn;

    private Uri pendingApkUri;
    private int waitTicks;

    // ------------------------------------------------------------------ lifecycle

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().setBackgroundDrawable(null);
        showDialog();

        Shizuku.addBinderReceivedListenerSticky(onBinderReceived);
        Shizuku.addBinderDeadListener(onBinderDead);
        Shizuku.addRequestPermissionResultListener(onPermissionResult);

        appendLog("Siap. Tekan \"Jalankan GhostLock\".");
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (pendingApkUri != null && getPackageManager().canRequestPackageInstalls()) {
            Uri uri = pendingApkUri;
            pendingApkUri = null;
            launchInstaller(uri);
        }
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
        if (dialog != null && dialog.isShowing()) dialog.dismiss();
        super.onDestroy();
    }

    // ------------------------------------------------------------------ ui

    private void showDialog() {
        int pad = dp(18);

        logView = new TextView(this);
        logView.setTextSize(TypedValue.COMPLEX_UNIT_SP, 11);
        logView.setTypeface(Typeface.MONOSPACE);
        logView.setTextColor(0xFF333333);
        logView.setTextIsSelectable(true);
        logView.setLineSpacing(0, 1.2f);
        logView.setPadding(dp(12), dp(10), dp(12), dp(10));

        logScroll = new ScrollView(this);
        logScroll.setVerticalScrollBarEnabled(false);
        logScroll.setHorizontalScrollBarEnabled(false);
        logScroll.setMinimumHeight(dp(160));
        logScroll.addView(logView);

        GradientDrawable box = new GradientDrawable();
        box.setColor(0xFFFAFAFA);
        box.setCornerRadius(dp(10));
        box.setStroke(dp(1), 0xFFDDDDDD);
        logScroll.setBackground(box);

        runBtn = makeButton("Jalankan GhostLock");
        downloadBtn = makeButton("Download SukiSU Nova");
        Button copyBtn = makeButton("Salin Log");
        Button closeBtn = makeButton("Tutup");

        runBtn.setOnClickListener(v -> requestRun());
        downloadBtn.setOnClickListener(v -> startSukiSUDownload());
        copyBtn.setOnClickListener(v -> copyLog());
        closeBtn.setOnClickListener(v -> finish());

        LinearLayout row1 = new LinearLayout(this);
        row1.setOrientation(LinearLayout.HORIZONTAL);
        row1.addView(runBtn, weighted());
        row1.addView(downloadBtn, weighted());

        LinearLayout row2 = new LinearLayout(this);
        row2.setOrientation(LinearLayout.HORIZONTAL);
        row2.addView(copyBtn, weighted());
        row2.addView(closeBtn, weighted());

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(pad, dp(6), pad, dp(10));
        root.addView(logScroll, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, dp(300)));
        LinearLayout.LayoutParams rowLp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        rowLp.topMargin = dp(8);
        root.addView(row1, rowLp);

        LinearLayout.LayoutParams row2Lp = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT);
        row2Lp.topMargin = dp(4);
        root.addView(row2, row2Lp);

        dialog = new AlertDialog.Builder(
                this, android.R.style.Theme_DeviceDefault_Light_Dialog_Alert)
                .setTitle("GhostLock k419")
                .setView(root)
                .setCancelable(false)
                .create();
        dialog.show();

        if (dialog.getWindow() != null) {
            int w = (int) (getResources().getDisplayMetrics().widthPixels * 0.90f);
            dialog.getWindow().setLayout(w, WindowManager.LayoutParams.WRAP_CONTENT);
        }
    }

    private Button makeButton(String text) {
        Button b = new Button(this);
        b.setText(text);
        b.setAllCaps(false);
        b.setTextSize(TypedValue.COMPLEX_UNIT_SP, 12);
        b.setPadding(dp(8), 0, dp(8), 0);
        b.setMinHeight(dp(44));
        return b;
    }

    private LinearLayout.LayoutParams weighted() {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        lp.setMargins(dp(3), 0, dp(3), 0);
        return lp;
    }

    private int dp(int v) {
        return (int) TypedValue.applyDimension(
                TypedValue.COMPLEX_UNIT_DIP, v, getResources().getDisplayMetrics());
    }

    private void appendLog(String msg) {
        if (msg == null) return;
        String clean = msg.replaceAll("\u001B\\[[;\\d]*[ -/]*[@-~]", "");
        for (String line : clean.split("\n", -1)) {
            if (line.isEmpty()) continue;
            synchronized (logLock) {
                fullLog.append(line).append('\n');
            }
            Log.i(TAG, line);
            ui.post(() -> {
                if (logView == null) return;
                logView.append(line + "\n");
                logScroll.post(() -> logScroll.fullScroll(View.FOCUS_DOWN));
            });
        }
    }

    private void copyLog() {
        String text;
        synchronized (logLock) {
            text = fullLog.toString();
        }
        ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
        if (cm == null) {
            Toast.makeText(this, "Clipboard tidak tersedia", Toast.LENGTH_SHORT).show();
            return;
        }
        cm.setPrimaryClip(ClipData.newPlainText("GhostLock log", text));
        Toast.makeText(this, "Log disalin", Toast.LENGTH_SHORT).show();
    }

    // ------------------------------------------------------------------ download SukiSU Nova

    private void startSukiSUDownload() {
        if (!downloadRunning.compareAndSet(false, true)) {
            appendLog("Download SukiSU Nova masih berjalan.");
            return;
        }
        try {
            DownloadManager dm = (DownloadManager) getSystemService(Context.DOWNLOAD_SERVICE);
            if (dm == null) {
                downloadRunning.set(false);
                appendLog("DownloadManager tidak tersedia.");
                return;
            }
            File dir = getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS);
            if (dir != null) {
                File old = new File(dir, SUKISU_FILE);
                if (old.exists()) old.delete();
            }
            DownloadManager.Request req = new DownloadManager.Request(Uri.parse(SUKISU_URL));
            req.setTitle("SukiSU Nova v3.0.0");
            req.setDescription("Mengunduh APK manager SukiSU Nova");
            req.setMimeType(APK_MIME);
            req.setNotificationVisibility(
                    DownloadManager.Request.VISIBILITY_VISIBLE_NOTIFY_COMPLETED);
            req.setDestinationInExternalFilesDir(this, Environment.DIRECTORY_DOWNLOADS, SUKISU_FILE);

            long id = dm.enqueue(req);
            appendLog("Mengunduh SukiSU Nova v3.0.0...");
            new Thread(() -> pollDownload(dm, id), "sukisu-download").start();
        } catch (Throwable t) {
            downloadRunning.set(false);
            appendLog("Gagal memulai download: " + t);
        }
    }

    private void pollDownload(DownloadManager dm, long id) {
        int lastDecile = -1;
        try {
            while (true) {
                Cursor c = dm.query(new DownloadManager.Query().setFilterById(id));
                if (c == null) {
                    appendLog("Status download tidak tersedia.");
                    return;
                }
                try {
                    if (!c.moveToFirst()) continue;
                    int status = c.getInt(
                            c.getColumnIndexOrThrow(DownloadManager.COLUMN_STATUS));
                    long done = c.getLong(
                            c.getColumnIndexOrThrow(DownloadManager.COLUMN_BYTES_DOWNLOADED_SO_FAR));
                    long total = c.getLong(
                            c.getColumnIndexOrThrow(DownloadManager.COLUMN_TOTAL_SIZE_BYTES));

                    if (status == DownloadManager.STATUS_SUCCESSFUL) {
                        appendLog("Download SukiSU Nova selesai.");
                        Uri uri = dm.getUriForDownloadedFile(id);
                        if (uri == null) {
                            appendLog("File APK hasil download tidak ditemukan.");
                        } else {
                            ui.post(() -> installDownloadedApk(uri));
                        }
                        return;
                    }
                    if (status == DownloadManager.STATUS_FAILED) {
                        int reason = c.getInt(
                                c.getColumnIndexOrThrow(DownloadManager.COLUMN_REASON));
                        appendLog("Download gagal (reason=" + reason + ").");
                        return;
                    }
                    if (total > 0) {
                        int pct = (int) (done * 100 / total);
                        int decile = pct / 10;
                        if (decile != lastDecile) {
                            lastDecile = decile;
                            appendLog("Mengunduh SukiSU Nova: " + pct + "%");
                        }
                    }
                } finally {
                    c.close();
                }
                Thread.sleep(1000);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (Throwable t) {
            appendLog("Download error: " + t);
        } finally {
            downloadRunning.set(false);
        }
    }

    private void installDownloadedApk(Uri uri) {
        if (!getPackageManager().canRequestPackageInstalls()) {
            pendingApkUri = uri;
            appendLog("Izinkan pemasangan APK dari GhostLock, lalu kembali ke aplikasi ini...");
            try {
                Intent s = new Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                        Uri.parse("package:" + getPackageName()));
                startActivity(s);
            } catch (Throwable t) {
                appendLog("Buka Setelan > Izinkan install dari sumber tidak dikenal.");
            }
            return;
        }
        launchInstaller(uri);
    }

    private void launchInstaller(Uri uri) {
        try {
            Intent i = new Intent(Intent.ACTION_VIEW);
            i.setDataAndType(uri, APK_MIME);
            i.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            i.setClipData(ClipData.newRawUri("SukiSU Nova APK", uri));
            startActivity(i);
            appendLog("Membuka pemasang SukiSU Nova...");
        } catch (Throwable t) {
            appendLog("Tidak bisa membuka installer: " + t);
            appendLog("Buka notifikasi download untuk memasang manual.");
        }
    }

    // ------------------------------------------------------------------ shizuku

    private void requestRun() {
        if (chainRunning.get()) {
            appendLog("GhostLock sedang berjalan.");
            return;
        }
        wantRun = true;
        runBtn.setEnabled(false);
        try {
            if (!Shizuku.pingBinder()) {
                appendLog("Shizuku belum aktif. Membuka aplikasi Shizuku...");
                openShizuku();
                startShizukuPolling();
                return;
            }
            onShizukuReady();
        } catch (Throwable t) {
            wantRun = false;
            runBtn.setEnabled(true);
            appendLog("Shizuku error: " + t);
        }
    }

    private void openShizuku() {
        Intent i = new Intent()
                .setComponent(new ComponentName(SHIZUKU_PKG, SHIZUKU_ACTIVITY))
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        try {
            startActivity(i);
        } catch (Throwable t) {
            appendLog("Shizuku belum terpasang / tidak bisa dibuka.");
        }
    }

    private void startShizukuPolling() {
        if (!pollActive.compareAndSet(false, true)) return;
        waitTicks = 0;
        pollShizuku();
    }

    private void pollShizuku() {
        if (!wantRun || chainRunning.get()) {
            pollActive.set(false);
            return;
        }
        try {
            if (Shizuku.pingBinder()) {
                pollActive.set(false);
                onShizukuReady();
                return;
            }
        } catch (Throwable ignored) {
        }
        waitTicks++;
        if (waitTicks % 3 == 0) appendLog("Menunggu Shizuku " + waitTicks + " detik...");
        ui.postDelayed(this::pollShizuku, 1000);
    }

    private final Shizuku.OnBinderReceivedListener onBinderReceived = () -> {
        if (!wantRun || chainRunning.get()) return;
        onShizukuReady();
    };

    private final Shizuku.OnBinderDeadListener onBinderDead = () -> {
        appendLog("Shizuku terputus.");
        service = null;
    };

    private final Shizuku.OnRequestPermissionResultListener onPermissionResult =
            (requestCode, grantResult) -> {
                if (requestCode != REQ_PERMISSION) return;
                permissionPending.set(false);
                if (grantResult == PackageManager.PERMISSION_GRANTED) {
                    if (wantRun) startExploitThread();
                } else {
                    wantRun = false;
                    runBtn.setEnabled(true);
                    appendLog("Izin Shizuku ditolak. Buka Shizuku dan izinkan GhostLock.");
                }
            };

    private void onShizukuReady() {
        if (!wantRun || chainRunning.get()) return;
        try {
            if (Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED) {
                startExploitThread();
                return;
            }
            if (Shizuku.shouldShowRequestPermissionRationale()) {
                wantRun = false;
                pollActive.set(false);
                runBtn.setEnabled(true);
                appendLog("Izin GhostLock di Shizuku belum aktif. Buka Shizuku -> izinkan lalu coba lagi.");
                openShizuku();
                return;
            }
            if (permissionPending.compareAndSet(false, true)) {
                appendLog("Meminta izin Shizuku...");
                Shizuku.requestPermission(REQ_PERMISSION);
            }
        } catch (Throwable t) {
            wantRun = false;
            runBtn.setEnabled(true);
            appendLog("Gagal memeriksa izin Shizuku: " + t);
        }
    }

    private Shizuku.UserServiceArgs userServiceArgs() {
        return new Shizuku.UserServiceArgs(
                new ComponentName(getPackageName(), GhostLockService.class.getName()))
                .daemon(false)
                .processNameSuffix("shell")
                .version(1);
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
        for (int attempt = 1; attempt <= 3; attempt++) {
            if (service != null) return true;
            appendLog("Menyambung layanan shell Shizuku" +
                    (attempt > 1 ? " (percobaan " + attempt + ")" : "") + "...");
            try {
                Shizuku.bindUserService(userServiceArgs(), connection);
                serviceBound = true;
            } catch (Throwable t) {
                Log.w(TAG, "bind threw", t);
            }
            long deadline = System.currentTimeMillis() + SERVICE_TIMEOUT_S * 1000L;
            int secs = 0;
            while (service == null && System.currentTimeMillis() < deadline) {
                synchronized (serviceLock) {
                    if (service == null) {
                        try {
                            serviceLock.wait(1000L);
                        } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                            return false;
                        }
                    }
                }
                if (service == null && (++secs % 5) == 0) {
                    appendLog("Menunggu layanan shell " + secs + " detik...");
                }
            }
            if (service != null) return true;
        }
        return false;
    }

    private String shell(String command) throws RemoteException {
        GhostLockService.Proxy svc = service;
        if (svc == null) throw new RemoteException("Layanan shell Shizuku terputus");
        return svc.run(command);
    }

    // ------------------------------------------------------------------ chain

    private void startExploitThread() {
        if (!chainRunning.compareAndSet(false, true)) return;
        wantRun = false;
        pollActive.set(false);
        appendLog("Menjalankan GhostLock...");
        new Thread(() -> {
            try {
                runChain();
            } catch (Throwable t) {
                appendLog("Gagal: " + t);
            } finally {
                chainRunning.set(false);
                ui.post(() -> runBtn.setEnabled(true));
            }
        }, "ghostlock-chain").start();
    }

    private void runChain() throws Exception {
        if (!bindService()) {
            appendLog("Tidak bisa tersambung ke layanan shell Shizuku.");
            return;
        }

        if (shell("cat /proc/modules 2>/dev/null").contains("kernelsu")) {
            appendLog("Modul kernelsu sudah aktif di boot ini.");
            return;
        }

        String mgr = shell("pm path com.sukisu.nova 2>/dev/null");
        if (!mgr.contains("package:")) {
            appendLog("SukiSU Nova belum terpasang. Tekan \"Download SukiSU Nova\" lalu pasang APK-nya dulu.");
            return;
        }

        waitForIdle();
        stagePayloads();
        appendLog("Menjalankan exploit...");

        String cmd = STAGE_DIR + "/" + ASSET_EXPLOIT + " sukisu "
                + STAGE_DIR + "/" + ASSET_KO + " "
                + STAGE_DIR + "/" + ASSET_SETUP;
        String out = shell(cmd);
        appendLog(out);

        boolean ok = shell("cat /proc/modules 2>/dev/null").contains("kernelsu");
        if (ok) {
            appendLog("Selesai: modul kernelsu aktif.");
            try {
                String id = shell("su -c id 2>&1");
                if (!id.trim().isEmpty()) appendLog(id.trim());
            } catch (Throwable t) {
                appendLog("Cek su: " + t);
            }
        } else {
            appendLog("Modul kernelsu TIDAK aktif; periksa log di atas.");
        }
    }

    private double parseLoad(String loadavg) {
        try {
            return Double.parseDouble(loadavg.trim().split("\\s+")[0]);
        } catch (Throwable t) {
            return Double.NaN;
        }
    }

    private void waitForIdle() throws RemoteException {
        int secs = 0;
        double load = parseLoad(shell("cat /proc/loadavg"));
        while (Double.isNaN(load) || load > MAX_LOADAVG) {
            secs++;
            if (secs == 1 || secs % 5 == 0) {
                appendLog(String.format("Menunggu perangkat idle (load %.2f, %ds)", load, secs));
            }
            sleepQuietly(1000);
            if (secs % 3 == 0) load = parseLoad(shell("cat /proc/loadavg"));
        }
        if (secs > 0) appendLog("Perangkat idle.");
    }

    private static void sleepQuietly(long ms) throws RemoteException {
        try {
            Thread.sleep(ms);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new RemoteException("interrupted");
        }
    }

    private void stagePayloads() throws IOException, RemoteException {
        shell("mkdir -p " + STAGE_DIR);
        shell("chmod 777 " + STAGE_DIR);
        for (String name : new String[]{ASSET_EXPLOIT, ASSET_KO, ASSET_SETUP}) {
            byte[] data;
            try (InputStream in = getAssets().open(name)) {
                ByteArrayOutputStream bos = new ByteArrayOutputStream();
                byte[] buf = new byte[65536];
                int n;
                while ((n = in.read(buf)) > 0) bos.write(buf, 0, n);
                data = bos.toByteArray();
            }
            appendLog("Menyalin " + name + " (" + data.length + " byte)");
            service.writeFile(STAGE_DIR + "/" + name, data);
        }
        shell("chmod 755 " + STAGE_DIR + "/" + ASSET_EXPLOIT
                + " " + STAGE_DIR + "/" + ASSET_SETUP);
        shell("chmod 644 " + STAGE_DIR + "/" + ASSET_KO);
    }
}
