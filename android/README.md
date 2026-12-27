# GhostLock k419 companion app

Runs `ghostlock` on the `4.19.152-perf+` kernel through Shizuku, and shows the run as it happens.

The main screen has **Run exploit**, **Stop**, and **Diagnostics**. Diagnostics has separate captures for Logcat, Window, Activity, System service/dialog, dmesg, pstore/`last_kmsg`, device state, and the GhostLock run log.

## Why the log is live

The service starts the command on a background thread and the app polls its output every 250 ms. ANSI colour codes from `ghostlock` (`[+]` green, `[*]` yellow, `[!]` red) are rendered in the log view, including sequences split across two reads.

Each run is also written as it arrives to `/data/local/tmp/ghostlock-k419/last-run.log`. The service flushes and syncs each output chunk, so it remains available after a kernel panic and reboot. Diagnostics are manual and do not start the exploit. Each capture is saved separately under `/data/local/tmp/ghostlock-k419/debug/` with a timestamped filename; the current result can be copied from the dialog. Logcat, window, activity, and service/dialog sources run through Shizuku. The dmesg and pstore/`last_kmsg` sources use `su -c` and may ask the installed root manager for permission. They report access errors when root or a previous-boot log is unavailable.

`Stop` kills the exploit process through the service. The credential write happens in a forked child, so killing it before the write is safe; after the write the phone is already rooted and stopping only ends the rest of the sequence.

## What it does

1. Binds the Shizuku shell service (uid 2000, `u:r:shell:s0`, no seccomp — `perf_event_open` needs that).
2. Writes `ghostlock`, `kernelsu-k419.ko` and `ksu-setup.sh` into `/data/local/tmp/ghostlock-k419`.
3. Runs `ghostlock sukisu <ko> <setup.sh>`: W1 turns SELinux off, W1b clears `sig_enforce`, W2 swaps the child's cred for `init_cred`, then `init_module` loads the module with `kln=<runtime kallsyms>`.
4. The module's late-load init adds its SELinux rules, moves the loading process to `u:r:ksu:s0`, crowns the manager, and `ksu-setup.sh` installs `ksud` and restarts the manager.

No load-average wait. The exploit starts the moment you press the button.

## Requirements

- Shizuku installed and running. The app opens Shizuku when the binder is down and asks for permission the first time.
- SukiSU Nova manager installed. The download step was dropped from the UI because it pulled in `REQUEST_INSTALL_PACKAGES` and a downloader for something you install once; grab the APK from the SukiSU Nova releases page instead.
- Screen on and unlocked, so `ksu-setup.sh` can start the manager activity.

## Manager opens but shows no root

That is a crowning problem, not an exploit problem. The kernel tells the manager apart by the certificate baked into the module (`EXPECTED_SIZE=0x35c`, `EXPECTED_HASH=947ae944…`). When the installed manager APK is a different release, `track_throne()` finds the APK, fails the signature check, and never marks that uid as manager. The app then opens normally and every page reports no root.

`ksu-setup.sh` now handles that case without a rebuild:

- `ksud debug get-sign` reads the certificate of the *installed* APK.
- `ksud manager add com.sukisu.nova <size> <hash>` records it in the dynamic-manager registry, which is checked by `ksu_manager_uid_authorized()` and does not depend on the compiled-in hash.
- `ksud manager set-enabled true` turns that registry on, then `track_throne()` runs again.

The script prints the certificate it read, the `manager add` result, `ksud debug info` and the last 40 `KernelSU` lines from `dmesg`, so the next log shows whether the manager was crowned and whether the syscall dispatcher and tracepoint hooks came up at all.

## Diagnostics

Open **Diagnostics** and select one source at a time. **System service** includes the focused window/activity plus filtered system and crash logs to help identify service error dialogs. Kernel sources can only return protected logs when SukiSU root is available and permission is granted. Nothing is collected automatically; files are stored separately in `/data/local/tmp/ghostlock-k419/debug/`.

## Notes

- GitHub Actions builds everything (`.github/workflows/build.yml`): `ghostlock`, `kernelsu-k419.ko`, and this APK. Artifact name `ghostlock-k419`.
- The release APK is signed with the fixed GhostLock release keystore stored in GitHub Actions Secrets. Certificate SHA-256: `BF:DB:28:51:A8:43:52:2F:36:D5:6F:3C:EC:D1:70:58:32:08:88:B7:BC:00:9F:EA:E3:46:BA:52:4E:55:7A:46`.
- Never `rmmod kernelsu`. Reboot to unload.
- SELinux, `sig_enforce` and the module all reset on reboot; run the exploit once per boot.
- Two runs in one boot do nothing useful: the kernel has already been patched.
- Anything not yet seen on a device is marked `needs device verification`.
