# GhostLock k419 companion app

An Android app that runs `ghostlock` on the `4.19.152-perf+` kernel through Shizuku, downloads the official SukiSU Nova manager APK, and copies the run log. The UI is built with [Miuix](https://github.com/miuix-kotlin-multiplatform/miuix).

## What it does

- **Run GhostLock** runs `ghostlock sukisu <kernelsu-k419.ko> <ksu-setup.sh>` in the Shizuku shell service (uid 2000, `u:r:shell:s0`, no seccomp). It starts immediately and does not wait for the device load to drop.
- **Download SukiSU Nova** downloads the arm64-v8a manager APK from a `SukiSU-Nova/SukiSU-Nova` GitHub release and opens the installer. Leave the release tag empty for the latest release, or enter a tag such as `v3.0.0`.
- **Copy Log** copies the full run log to the clipboard.
- **Close** exits the app.

## Requirements

1. Shizuku is installed and running. If the binder is not up, the app opens Shizuku. Start it there (or with wireless debugging pairing) and allow GhostLock when asked.
2. SukiSU Nova (`com.sukisu.nova`) is installed before you press **Run GhostLock**. Use **Download SukiSU Nova**, install the APK, then run GhostLock.
3. The screen is on and unlocked so `ksu-setup.sh` can start the manager activity. If the screen is locked, the script reports that and the module stays loaded until reboot.
4. Network access for the download (GitHub API and release assets).

## Flow

```
Install the APK
  -> start Shizuku and grant GhostLock access
  -> Download SukiSU Nova -> install the APK
  -> Run GhostLock
       -> copy payloads (ghostlock, kernelsu-k419.ko, ksu-setup.sh) to /data/local/tmp/ghostlock-k419
       -> W1 (SELinux permissive) + W1b (sig_enforce off) + W2 (cred -> uid 0)
       -> init_module(kernelsu-k419.ko, "kln=0x<runtime kallsyms> level=3")
       -> module switches to u:r:ksu:s0 and runs ksu-setup.sh
  -> Copy Log to share the result
```

## Notes

- GitHub Actions builds the APK (`.github/workflows/build.yml`) together with `ghostlock` and `kernelsu-k419.ko`. Download the `ghostlock-k419` artifact and install `ghostlock-k419.apk`.
- Never run `rmmod kernelsu`. Reboot to remove the module.
- Run the exploit again after every reboot. SELinux, `sig_enforce`, and the module state reset on boot.
- The download step resolves the release through the GitHub API and accepts any tag that publishes an arm64-v8a APK. Compatibility with manager builds other than v3.0.0 has not been checked on a device (`needs device verification`).
- Behaviour that has not been tested on a real device is marked `needs device verification`.
