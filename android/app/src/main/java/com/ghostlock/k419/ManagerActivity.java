package com.ghostlock.k419;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.pm.ApplicationInfo;
import android.os.Bundle;
import android.view.Gravity;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import androidx.appcompat.app.AppCompatActivity;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.util.Comparator;
import java.util.List;

/** Small SukiSU manager front end and root shell. */
public class ManagerActivity extends AppCompatActivity {
    private LinearLayout appList;
    private TextView output;
    private EditText command;
    private int managerUid;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        managerUid = android.os.UserHandle.getAppId(android.os.Process.myUid());
        buildUi();
        refreshApps();
    }

    private void buildUi() {
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        int pad = dp(16);
        root.setPadding(pad, pad, pad, pad);

        TextView title = new TextView(this);
        title.setText("SukiSU Manager");
        title.setTextSize(24);
        root.addView(title);

        TextView subtitle = new TextView(this);
        subtitle.setText("First use: approve this app once in SukiSU, then tap Enable this manager.");
        root.addView(subtitle);

        LinearLayout actions = new LinearLayout(this);
        Button register = button("Enable this manager");
        register.setOnClickListener(v -> registerManager());
        Button refresh = button("Refresh apps");
        refresh.setOnClickListener(v -> refreshApps());
        actions.addView(register, weighted());
        actions.addView(refresh, weighted());
        root.addView(actions);

        TextView appTitle = new TextView(this);
        appTitle.setText("App root access");
        appTitle.setTextSize(18);
        appTitle.setPadding(0, dp(14), 0, dp(6));
        root.addView(appTitle);

        ScrollView appScroll = new ScrollView(this);
        appList = new LinearLayout(this);
        appList.setOrientation(LinearLayout.VERTICAL);
        appScroll.addView(appList);
        root.addView(appScroll, new LinearLayout.LayoutParams(-1, 0, 1.2f));

        TextView terminalTitle = new TextView(this);
        terminalTitle.setText("Root terminal");
        terminalTitle.setTextSize(18);
        terminalTitle.setPadding(0, dp(12), 0, dp(6));
        root.addView(terminalTitle);

        LinearLayout terminal = new LinearLayout(this);
        command = new EditText(this);
        command.setSingleLine(true);
        command.setHint("Command, e.g. id");
        terminal.addView(command, new LinearLayout.LayoutParams(0, -2, 1));
        Button execute = button("Run");
        execute.setOnClickListener(v -> executeCommand());
        terminal.addView(execute);
        root.addView(terminal);

        ScrollView outputScroll = new ScrollView(this);
        output = new TextView(this);
        output.setText("Root permission is requested by SukiSU when needed.");
        output.setTextIsSelectable(true);
        output.setTypeface(android.graphics.Typeface.MONOSPACE);
        output.setTextSize(12);
        outputScroll.addView(output);
        root.addView(outputScroll, new LinearLayout.LayoutParams(-1, dp(116)));

        Button copy = button("Copy output");
        copy.setOnClickListener(v -> {
            ClipboardManager clipboard = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
            clipboard.setPrimaryClip(ClipData.newPlainText("Root terminal", output.getText()));
        });
        root.addView(copy);
        setContentView(root);
    }

    private void refreshApps() {
        appList.removeAllViews();
        List<ApplicationInfo> apps = getPackageManager().getInstalledApplications(0);
        apps.sort(Comparator.comparing(a -> getPackageManager().getApplicationLabel(a).toString(),
                String.CASE_INSENSITIVE_ORDER));
        for (ApplicationInfo app : apps) {
            String pkg = app.packageName;
            if (pkg.equals(getPackageName())) continue;
            LinearLayout row = new LinearLayout(this);
            row.setGravity(Gravity.CENTER_VERTICAL);
            row.setPadding(0, dp(4), 0, dp(4));
            TextView name = new TextView(this);
            name.setText(getPackageManager().getApplicationLabel(app) + "\n" + pkg);
            name.setTextSize(12);
            row.addView(name, new LinearLayout.LayoutParams(0, -2, 1));
            Button grant = button("Grant");
            grant.setOnClickListener(v -> new androidx.appcompat.app.AlertDialog.Builder(this)
                    .setTitle("Grant root access?")
                    .setMessage(pkg + " will be allowed to request root through SukiSU.")
                    .setNegativeButton("Cancel", null)
                    .setPositiveButton("Grant", (dialog, which) -> setRoot(pkg, app.uid, true))
                    .show());
            Button deny = button("Deny");
            deny.setOnClickListener(v -> setRoot(pkg, app.uid, false));
            row.addView(grant);
            row.addView(deny);
            appList.addView(row);
        }
    }

    private void registerManager() {
        String cmd = "set -e; apk=$(pm path " + getPackageName()
                + " | head -n 1 | sed 's/^package://'); "
                + "test -n \"$apk\"; sign=$(/data/adb/ksud debug get-sign \"$apk\"); "
                + "size=$(echo \"$sign\" | sed -n 's/.*size: \\([0-9]*\\),.*/\\1/p'); "
                + "hash=$(echo \"$sign\" | sed -n 's/.*hash: \\([0-9a-fA-F]*\\).*/\\1/p'); "
                + "test -n \"$size\" && test -n \"$hash\"; "
                + "/data/adb/ksud manager add " + getPackageName() + " \"$size\" \"$hash\"; "
                + "/data/adb/ksud manager set-enabled true; echo 'Manager enabled'";
        runRoot(cmd, text -> output.setText(text));
    }

    private void setRoot(String pkg, int uid, boolean allow) {
        String json = "{\"name\":\"" + pkg + "\",\"currentUid\":" + uid
                + ",\"allowSu\":" + allow
                + ",\"rootUseDefault\":true,\"rootTemplate\":null,\"uid\":0,\"gid\":0"
                + ",\"groups\":[],\"capabilities\":[],\"context\":\"u:r:ksu:s0\""
                + ",\"namespace\":0,\"nonRootUseDefault\":true,\"umountModules\":false"
                + ",\"rules\":\"\",\"flags\":1}";
        String cmd = "set -e; /data/adb/ksud temporary-root apply " + managerUid
                + " keep false '" + json + "'; echo '" + (allow ? "Root granted: " : "Root denied: ") + pkg + "'";
        runRoot(cmd, text -> output.setText(text));
    }

    private void executeCommand() {
        String text = command.getText().toString().trim();
        if (!text.isEmpty()) runRoot(text, result -> output.setText(result));
    }

    private void runRoot(String cmd, Result result) {
        output.setText("Waiting for root permission…");
        new Thread(() -> {
            StringBuilder text = new StringBuilder();
            try {
                Process p = new ProcessBuilder("su", "-c", cmd).redirectErrorStream(true).start();
                try (BufferedReader reader = new BufferedReader(new InputStreamReader(p.getInputStream()))) {
                    String line;
                    while ((line = reader.readLine()) != null) text.append(line).append('\n');
                }
                int rc = p.waitFor();
                if (rc != 0) text.append("[exit ").append(rc).append("]\n");
            } catch (Throwable t) {
                text.append(t);
            }
            runOnUiThread(() -> result.show(text.length() == 0 ? "(no output)" : text.toString()));
        }, "root-command").start();
    }

    private Button button(String text) {
        Button button = new Button(this);
        button.setText(text);
        return button;
    }

    private LinearLayout.LayoutParams weighted() {
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(0, -2, 1);
        params.setMargins(dp(2), 0, dp(2), 0);
        return params;
    }

    private int dp(int value) {
        return (int) (value * getResources().getDisplayMetrics().density + 0.5f);
    }

    private interface Result {
        void show(String text);
    }
}
