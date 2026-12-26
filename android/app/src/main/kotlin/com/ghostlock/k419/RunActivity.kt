package com.ghostlock.k419

import android.app.DownloadManager
import android.content.ClipData
import android.content.ClipboardManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Bundle
import android.os.Environment
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.RemoteException
import android.provider.Settings
import android.util.Log
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import org.json.JSONObject
import rikka.shizuku.Shizuku
import top.yukonga.miuix.kmp.basic.Button
import top.yukonga.miuix.kmp.basic.ButtonDefaults
import top.yukonga.miuix.kmp.basic.Card
import top.yukonga.miuix.kmp.basic.Scaffold
import top.yukonga.miuix.kmp.basic.SmallTitle
import top.yukonga.miuix.kmp.basic.Text
import top.yukonga.miuix.kmp.basic.TextButton
import top.yukonga.miuix.kmp.basic.TextField
import top.yukonga.miuix.kmp.basic.TopAppBar
import top.yukonga.miuix.kmp.theme.MiuixTheme
import top.yukonga.miuix.kmp.theme.darkColorScheme
import top.yukonga.miuix.kmp.theme.lightColorScheme
import java.io.File
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.util.concurrent.atomic.AtomicBoolean

private data class SukisuAsset(val name: String, val url: String)

class RunActivity : ComponentActivity() {

    private companion object {
        const val TAG = "GhostLock"
        const val SHIZUKU_PKG = "moe.shizuku.privileged.api"
        const val SHIZUKU_ACTIVITY = "moe.shizuku.manager.MainActivity"
        const val ASSET_EXPLOIT = "ghostlock"
        const val ASSET_KO = "kernelsu-k419.ko"
        const val ASSET_SETUP = "ksu-setup.sh"
        const val STAGE_DIR = "/data/local/tmp/ghostlock-k419"
        const val SUKISU_REPO = "SukiSU-Nova/SukiSU-Nova"
        const val SUKISU_URL =
            "https://github.com/SukiSU-Nova/SukiSU-Nova/releases/download/v3.0.0/" +
                "SukiSU_Nova_v3.0.0_35000-arm64-v8a-release.apk"
        const val SUKISU_FILE = "SukiSU_Nova_v3.0.0_35000-arm64-v8a-release.apk"
        const val APK_MIME = "application/vnd.android.package-archive"
        const val REQ_PERMISSION = 1001
        const val SERVICE_TIMEOUT_S = 20
        val ANSI_REGEX = Regex("\u001B\\[[;\\d]*[ -/]*[@-~]")
        val FILE_SAFE_REGEX = Regex("[^A-Za-z0-9._-]")
    }

    private val ui = Handler(Looper.getMainLooper())
    private val chainRunning = AtomicBoolean(false)
    private val permissionPending = AtomicBoolean(false)
    private val downloadRunning = AtomicBoolean(false)
    private val pollActive = AtomicBoolean(false)
    private val serviceLock = Object()
    private val logLock = Object()
    private val fullLog = StringBuilder()

    private var logText by mutableStateOf("")
    private var versionTag by mutableStateOf("")
    private var uiRunning by mutableStateOf(false)
    private var uiDownloading by mutableStateOf(false)

    @Volatile
    private var wantRun = false
    @Volatile
    private var service: GhostLockService.Proxy? = null
    private var serviceBound = false
    private var pendingApkUri: Uri? = null
    private var waitTicks = 0

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            GhostLockApp(
                versionTag = versionTag,
                onVersionTagChange = { versionTag = it },
                running = uiRunning,
                downloading = uiDownloading,
                logText = logText,
                onRun = ::requestRun,
                onDownload = ::startSukiSUDownload,
                onCopy = ::copyLog,
                onClose = { finish() },
            )
        }

        Shizuku.addBinderReceivedListenerSticky(onBinderReceived)
        Shizuku.addBinderDeadListener(onBinderDead)
        Shizuku.addRequestPermissionResultListener(onPermissionResult)

        appendLog("Ready. Press \"Run GhostLock\".")
    }

    override fun onResume() {
        super.onResume()
        val uri = pendingApkUri
        if (uri != null && packageManager.canRequestPackageInstalls()) {
            pendingApkUri = null
            launchInstaller(uri)
        }
    }

    override fun onDestroy() {
        Shizuku.removeBinderReceivedListener(onBinderReceived)
        Shizuku.removeBinderDeadListener(onBinderDead)
        Shizuku.removeRequestPermissionResultListener(onPermissionResult)
        if (serviceBound) {
            try {
                Shizuku.unbindUserService(userServiceArgs(), connection, true)
            } catch (_: Throwable) {
            }
            serviceBound = false
        }
        super.onDestroy()
    }

    private fun appendLog(message: String?) {
        if (message.isNullOrEmpty()) return
        val clean = ANSI_REGEX.replace(message, "")
        val lines = clean.split('\n').filter { it.isNotEmpty() }
        if (lines.isEmpty()) return
        synchronized(logLock) {
            for (line in lines) {
                fullLog.append(line).append('\n')
                Log.i(TAG, line)
            }
        }
        ui.post {
            synchronized(logLock) { logText = fullLog.toString() }
        }
    }

    private fun copyLog() {
        val text = synchronized(logLock) { fullLog.toString() }
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
        if (cm == null) {
            Toast.makeText(this, "Clipboard is not available.", Toast.LENGTH_SHORT).show()
            return
        }
        cm.setPrimaryClip(ClipData.newPlainText("GhostLock log", text))
        Toast.makeText(this, "Log copied.", Toast.LENGTH_SHORT).show()
    }

    // ---------------------------------------------------------------- download

    private fun startSukiSUDownload() {
        if (!downloadRunning.compareAndSet(false, true)) {
            appendLog("A SukiSU Nova download is already in progress.")
            return
        }
        val requestedTag = versionTag.trim()
        uiDownloading = true
        appendLog(
            if (requestedTag.isEmpty() || requestedTag.equals("latest", ignoreCase = true)) {
                "Looking up the latest SukiSU Nova release..."
            } else {
                "Looking up SukiSU Nova $requestedTag..."
            },
        )
        Thread({ downloadSukisu(requestedTag) }, "sukisu-download").start()
    }

    private fun downloadSukisu(requestedTag: String) {
        try {
            val asset = resolveSukisuAsset(requestedTag)
            if (asset == null) {
                appendLog("No arm64-v8a APK found for that release.")
                return
            }
            appendLog("Found ${asset.name}.")
            val dm = getSystemService(Context.DOWNLOAD_SERVICE) as? DownloadManager
            if (dm == null) {
                appendLog("DownloadManager is not available.")
                return
            }
            val dir = getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS)
            if (dir != null) {
                val old = File(dir, asset.name)
                if (old.exists()) old.delete()
            }
            val request = DownloadManager.Request(Uri.parse(asset.url))
                .setTitle("SukiSU Nova")
                .setDescription("SukiSU Nova manager APK")
                .setMimeType(APK_MIME)
                .setNotificationVisibility(
                    DownloadManager.Request.VISIBILITY_VISIBLE_NOTIFY_COMPLETED,
                )
                .setDestinationInExternalFilesDir(
                    this,
                    Environment.DIRECTORY_DOWNLOADS,
                    asset.name,
                )
            val id = dm.enqueue(request)
            appendLog("Downloading ${asset.name}...")
            pollDownload(dm, id, asset.name)
        } catch (t: Throwable) {
            appendLog("Download error: $t")
        } finally {
            downloadRunning.set(false)
            ui.post { uiDownloading = false }
        }
    }

    private fun resolveSukisuAsset(tag: String): SukisuAsset? {
        val apiUrl = if (tag.isEmpty() || tag.equals("latest", ignoreCase = true)) {
            "https://api.github.com/repos/$SUKISU_REPO/releases/latest"
        } else {
            val encoded = URLEncoder.encode(tag, StandardCharsets.UTF_8.name())
                .replace("+", "%20")
            "https://api.github.com/repos/$SUKISU_REPO/releases/tags/$encoded"
        }
        return try {
            val release = JSONObject(httpGet(apiUrl))
            val tagName = release.optString("tag_name", tag.ifEmpty { "latest" })
            val assets = release.optJSONArray("assets")
            var found: SukisuAsset? = null
            if (assets != null) {
                for (i in 0 until assets.length()) {
                    val asset = assets.optJSONObject(i) ?: continue
                    val name = asset.optString("name")
                    if (name.endsWith(".apk", ignoreCase = true) &&
                        name.contains("arm64-v8a", ignoreCase = true)
                    ) {
                        val url = asset.optString("browser_download_url")
                        if (url.isNotEmpty()) {
                            found = SukisuAsset(FILE_SAFE_REGEX.replace(name, "_"), url)
                            break
                        }
                    }
                }
            }
            if (found != null) {
                appendLog("Resolved SukiSU Nova $tagName to ${found.name}.")
                found
            } else {
                appendLog("No arm64-v8a APK asset found in SukiSU Nova $tagName.")
                null
            }
        } catch (t: Throwable) {
            appendLog("Release lookup failed: ${t.message ?: t}")
            if (tag.isEmpty() || tag.equals("latest", ignoreCase = true) || tag == "v3.0.0") {
                appendLog("Using the known v3.0.0 asset instead.")
                SukisuAsset(SUKISU_FILE, SUKISU_URL)
            } else {
                null
            }
        }
    }

    private fun httpGet(url: String): String {
        val conn = URL(url).openConnection() as HttpURLConnection
        conn.requestMethod = "GET"
        conn.connectTimeout = 15_000
        conn.readTimeout = 20_000
        conn.setRequestProperty("Accept", "application/vnd.github+json")
        conn.setRequestProperty("User-Agent", "GhostLock-k419")
        try {
            val code = conn.responseCode
            val stream = if (code in 200..299) conn.inputStream else conn.errorStream
            val body = stream?.bufferedReader(StandardCharsets.UTF_8)?.use { it.readText() } ?: ""
            if (code !in 200..299) throw IOException("HTTP $code")
            return body
        } finally {
            conn.disconnect()
        }
    }

    private fun pollDownload(dm: DownloadManager, id: Long, fileName: String) {
        var lastDecile = -1
        try {
            while (true) {
                val c = dm.query(DownloadManager.Query().setFilterById(id))
                if (c == null) {
                    appendLog("Download status is unavailable.")
                    return
                }
                try {
                    if (c.moveToFirst()) {
                        val status = c.getInt(
                            c.getColumnIndexOrThrow(DownloadManager.COLUMN_STATUS),
                        )
                        val done = c.getLong(
                            c.getColumnIndexOrThrow(
                                DownloadManager.COLUMN_BYTES_DOWNLOADED_SO_FAR,
                            ),
                        )
                        val total = c.getLong(
                            c.getColumnIndexOrThrow(DownloadManager.COLUMN_TOTAL_SIZE_BYTES),
                        )
                        if (status == DownloadManager.STATUS_SUCCESSFUL) {
                            appendLog("Download finished: $fileName.")
                            val uri = dm.getUriForDownloadedFile(id)
                            if (uri == null) {
                                appendLog("Downloaded APK could not be found.")
                            } else {
                                ui.post { installDownloadedApk(uri) }
                            }
                            return
                        }
                        if (status == DownloadManager.STATUS_FAILED) {
                            val reason = c.getInt(
                                c.getColumnIndexOrThrow(DownloadManager.COLUMN_REASON),
                            )
                            appendLog("Download failed (reason=$reason).")
                            return
                        }
                        if (total > 0) {
                            val pct = (done * 100 / total).toInt()
                            val decile = pct / 10
                            if (decile != lastDecile) {
                                lastDecile = decile
                                appendLog("Downloading SukiSU Nova: $pct%")
                            }
                        }
                    }
                } finally {
                    c.close()
                }
                Thread.sleep(1000)
            }
        } catch (e: InterruptedException) {
            Thread.currentThread().interrupt()
        } catch (t: Throwable) {
            appendLog("Download error: $t")
        }
    }

    private fun installDownloadedApk(uri: Uri) {
        if (!packageManager.canRequestPackageInstalls()) {
            pendingApkUri = uri
            appendLog("Allow installs from GhostLock, then return to this app...")
            try {
                startActivity(
                    Intent(
                        Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                        Uri.parse("package:$packageName"),
                    ),
                )
            } catch (_: Throwable) {
                appendLog("Open Settings > Allow install from unknown sources.")
            }
            return
        }
        launchInstaller(uri)
    }

    private fun launchInstaller(uri: Uri) {
        try {
            val intent = Intent(Intent.ACTION_VIEW).apply {
                setDataAndType(uri, APK_MIME)
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                clipData = ClipData.newRawUri("SukiSU Nova APK", uri)
            }
            startActivity(intent)
            appendLog("Opening the SukiSU Nova installer...")
        } catch (t: Throwable) {
            appendLog("Could not open the installer: $t")
            appendLog("Open the download notification to install it manually.")
        }
    }

    // ---------------------------------------------------------------- shizuku

    private fun requestRun() {
        if (chainRunning.get()) {
            appendLog("GhostLock is already running.")
            return
        }
        wantRun = true
        uiRunning = true
        try {
            if (!Shizuku.pingBinder()) {
                appendLog("Shizuku is not running. Opening Shizuku...")
                openShizuku()
                startShizukuPolling()
                return
            }
            onShizukuReady()
        } catch (t: Throwable) {
            wantRun = false
            uiRunning = false
            appendLog("Shizuku error: $t")
        }
    }

    private fun openShizuku() {
        val intent = Intent()
            .setComponent(ComponentName(SHIZUKU_PKG, SHIZUKU_ACTIVITY))
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        try {
            startActivity(intent)
        } catch (_: Throwable) {
            appendLog("Shizuku is not installed or could not be opened.")
        }
    }

    private fun startShizukuPolling() {
        if (!pollActive.compareAndSet(false, true)) return
        waitTicks = 0
        pollShizuku()
    }

    private fun pollShizuku() {
        if (!wantRun || chainRunning.get()) {
            pollActive.set(false)
            return
        }
        try {
            if (Shizuku.pingBinder()) {
                pollActive.set(false)
                onShizukuReady()
                return
            }
        } catch (_: Throwable) {
        }
        waitTicks++
        if (waitTicks % 3 == 0) appendLog("Waiting for Shizuku (${waitTicks}s)...")
        ui.postDelayed({ pollShizuku() }, 1000L)
    }

    private val onBinderReceived = Shizuku.OnBinderReceivedListener {
        ui.post { if (wantRun && !chainRunning.get()) onShizukuReady() }
    }

    private val onBinderDead = Shizuku.OnBinderDeadListener {
        appendLog("Shizuku disconnected.")
        service = null
    }

    private val onPermissionResult = Shizuku.OnRequestPermissionResultListener { requestCode, grantResult ->
        if (requestCode == REQ_PERMISSION) {
            ui.post {
                permissionPending.set(false)
                if (grantResult == PackageManager.PERMISSION_GRANTED) {
                    if (wantRun) startExploitThread()
                } else {
                    wantRun = false
                    uiRunning = false
                    appendLog("Shizuku permission denied. Open Shizuku and allow GhostLock.")
                }
            }
        }
    }

    private fun onShizukuReady() {
        if (!wantRun || chainRunning.get()) return
        try {
            if (Shizuku.checkSelfPermission() == PackageManager.PERMISSION_GRANTED) {
                startExploitThread()
                return
            }
            if (Shizuku.shouldShowRequestPermissionRationale()) {
                wantRun = false
                pollActive.set(false)
                uiRunning = false
                appendLog("GhostLock permission is not enabled in Shizuku. Open Shizuku, allow it, then try again.")
                openShizuku()
                return
            }
            if (permissionPending.compareAndSet(false, true)) {
                appendLog("Requesting Shizuku permission...")
                Shizuku.requestPermission(REQ_PERMISSION)
            }
        } catch (t: Throwable) {
            wantRun = false
            uiRunning = false
            appendLog("Could not check Shizuku permission: $t")
        }
    }

    private fun userServiceArgs(): Shizuku.UserServiceArgs =
        Shizuku.UserServiceArgs(ComponentName(packageName, GhostLockService::class.java.name))
            .daemon(false)
            .processNameSuffix("shell")
            .version(1)

    private val connection = object : ServiceConnection {
        override fun onServiceConnected(name: ComponentName, binder: IBinder) {
            service = GhostLockService.Proxy(binder)
            synchronized(serviceLock) { serviceLock.notifyAll() }
        }

        override fun onServiceDisconnected(name: ComponentName) {
            service = null
            synchronized(serviceLock) { serviceLock.notifyAll() }
        }
    }

    private fun bindService(): Boolean {
        for (attempt in 1..3) {
            if (service != null) return true
            val suffix = if (attempt > 1) " (attempt $attempt)" else ""
            appendLog("Connecting to the Shizuku shell service$suffix...")
            try {
                Shizuku.bindUserService(userServiceArgs(), connection)
                serviceBound = true
            } catch (t: Throwable) {
                Log.w(TAG, "bind threw", t)
            }
            val deadline = System.currentTimeMillis() + SERVICE_TIMEOUT_S * 1000L
            var secs = 0
            while (service == null && System.currentTimeMillis() < deadline) {
                synchronized(serviceLock) {
                    if (service == null) {
                        try {
                            serviceLock.wait(1000L)
                        } catch (_: InterruptedException) {
                            Thread.currentThread().interrupt()
                            return false
                        }
                    }
                }
                if (service == null) {
                    secs++
                    if (secs % 5 == 0) appendLog("Waiting for the shell service (${secs}s)...")
                }
            }
            if (service != null) return true
        }
        return false
    }

    private fun shell(command: String): String {
        val svc = service ?: throw RemoteException("Shizuku shell service is unavailable")
        return svc.run(command)
    }

    // ---------------------------------------------------------------- chain

    private fun startExploitThread() {
        if (!chainRunning.compareAndSet(false, true)) return
        wantRun = false
        pollActive.set(false)
        appendLog("Running GhostLock...")
        Thread({
            try {
                runChain()
            } catch (t: Throwable) {
                appendLog("Failed: $t")
            } finally {
                chainRunning.set(false)
                ui.post { uiRunning = false }
            }
        }, "ghostlock-chain").start()
    }

    private fun runChain() {
        if (!bindService()) {
            appendLog("Could not connect to the Shizuku shell service.")
            return
        }

        if (shell("cat /proc/modules 2>/dev/null").contains("kernelsu")) {
            appendLog("The kernelsu module is already active in this boot.")
            return
        }

        val mgr = shell("pm path com.sukisu.nova 2>/dev/null")
        if (!mgr.contains("package:")) {
            appendLog("SukiSU Nova is not installed. Press \"Download SukiSU Nova\" and install the APK first.")
            return
        }

        stagePayloads()
        appendLog("Running the exploit...")

        val cmd = "$STAGE_DIR/$ASSET_EXPLOIT sukisu $STAGE_DIR/$ASSET_KO $STAGE_DIR/$ASSET_SETUP"
        val out = shell(cmd)
        appendLog(out)

        val ok = shell("cat /proc/modules 2>/dev/null").contains("kernelsu")
        if (ok) {
            appendLog("Done: the kernelsu module is active.")
            try {
                val id = shell("su -c id 2>&1")
                if (id.trim().isNotEmpty()) appendLog(id.trim())
            } catch (t: Throwable) {
                appendLog("su check: $t")
            }
        } else {
            appendLog("The kernelsu module is not active. Check the log above.")
        }
    }

    private fun stagePayloads() {
        shell("mkdir -p $STAGE_DIR")
        shell("chmod 777 $STAGE_DIR")
        for (name in arrayOf(ASSET_EXPLOIT, ASSET_KO, ASSET_SETUP)) {
            val data = assets.open(name).use { it.readBytes() }
            appendLog("Writing $name (${data.size} bytes)")
            val svc = service ?: throw RemoteException("Shizuku shell service is unavailable")
            svc.writeFile("$STAGE_DIR/$name", data)
        }
        shell("chmod 755 $STAGE_DIR/$ASSET_EXPLOIT $STAGE_DIR/$ASSET_SETUP")
        shell("chmod 644 $STAGE_DIR/$ASSET_KO")
    }
}

@Composable
private fun GhostLockApp(
    versionTag: String,
    onVersionTagChange: (String) -> Unit,
    running: Boolean,
    downloading: Boolean,
    logText: String,
    onRun: () -> Unit,
    onDownload: () -> Unit,
    onCopy: () -> Unit,
    onClose: () -> Unit,
) {
    val dark = isSystemInDarkTheme()
    MiuixTheme(colors = if (dark) darkColorScheme() else lightColorScheme()) {
        Scaffold(
            topBar = {
                TopAppBar(
                    title = "GhostLock k419",
                    expandable = false,
                )
            },
        ) { innerPadding ->
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = 16.dp, vertical = 8.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Card(modifier = Modifier.fillMaxWidth()) {
                    Text(
                        text = "Runs GhostLock through Shizuku, downloads the official SukiSU Nova manager, and shows the full log.",
                        style = MiuixTheme.textStyles.body2,
                    )
                }

                SmallTitle("SukiSU Nova manager")
                Card(modifier = Modifier.fillMaxWidth()) {
                    TextField(
                        value = versionTag,
                        onValueChange = onVersionTagChange,
                        modifier = Modifier.fillMaxWidth(),
                        label = "Release tag (optional)",
                        useLabelAsPlaceholder = true,
                        singleLine = true,
                        enabled = !downloading && !running,
                    )
                    Spacer(Modifier.height(6.dp))
                    Text(
                        text = "Leave this empty for the latest release, or enter a tag such as v3.0.0. The app downloads the arm64-v8a APK from that release.",
                        style = MiuixTheme.textStyles.footnote2,
                        color = MiuixTheme.colorScheme.onSurfaceVariantSummary,
                    )
                    Spacer(Modifier.height(10.dp))
                    Button(
                        onClick = onDownload,
                        modifier = Modifier.fillMaxWidth(),
                        enabled = !downloading && !running,
                        colors = ButtonDefaults.buttonColors(),
                    ) {
                        Text(if (downloading) "Downloading..." else "Download SukiSU Nova")
                    }
                }

                SmallTitle("Exploit")
                Card(modifier = Modifier.fillMaxWidth()) {
                    Text(
                        text = "Make sure Shizuku is running and SukiSU Nova is already installed. The run starts immediately, regardless of device load.",
                        style = MiuixTheme.textStyles.body2,
                    )
                    Spacer(Modifier.height(10.dp))
                    Button(
                        onClick = onRun,
                        modifier = Modifier.fillMaxWidth(),
                        enabled = !running && !downloading,
                        colors = ButtonDefaults.buttonColorsPrimary(),
                    ) {
                        Text(if (running) "Running..." else "Run GhostLock")
                    }
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    TextButton(
                        text = "Copy Log",
                        onClick = onCopy,
                        modifier = Modifier.weight(1f),
                        enabled = logText.isNotEmpty(),
                        colors = ButtonDefaults.textButtonColorsPrimary(),
                    )
                    TextButton(
                        text = "Close",
                        onClick = onClose,
                        modifier = Modifier.weight(1f),
                    )
                }

                SmallTitle("Run log")
                Card(modifier = Modifier.fillMaxWidth()) {
                    SelectionContainer {
                        Text(
                            text = logText.ifEmpty { "No log yet." },
                            style = MiuixTheme.textStyles.body2,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.sp,
                            lineHeight = 16.sp,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                }
            }
        }
    }
}
