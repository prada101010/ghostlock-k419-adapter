# GhostLock

The GhostLock APK contains the GhostLock exploit binary and is packaged with a copy of that binary in the `ghostlock-k419` GitHub Actions artifact. CI rejects the APK if it exceeds 10 MiB.

## Use

1. Start Shizuku and allow GhostLock when Shizuku asks.
2. Tap **Run GhostLock** to run the bundled exploit.
3. The terminal runs a command through `su -c` when the device has an available `su` command.

This app does not use SukiSU Manager or `ksud`, and it does not provide persistent root grants for other apps. GhostLock's exploit changes are temporary. Shizuku is required to start the exploit from the app. The APK stays below 10 MiB by CI size check.
