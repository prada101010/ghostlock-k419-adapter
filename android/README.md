# SukiSU Simple Manager

A small SukiSU Nova manager front end with an installed-app list, explicit root grant/deny actions, and a root command terminal.

## First use

1. Install and configure SukiSU Nova and its `ksud` at `/data/adb/ksud`.
2. Open this app and tap **Enable this manager**. Approve its initial root request in SukiSU Nova.
3. The app registers its package and APK signature as a dynamic SukiSU manager. After that, it can manage profiles through `ksud`.

If `ksud manager add` reports that the manager feature or extension is unavailable, this kernel/module build cannot authorize this app as a manager. Keep SukiSU Nova installed to bootstrap or recover manager access.

## Use

- **Grant** enables the app's root profile using SukiSU's default root profile.
- **Deny** disables root for that package.
- **Root terminal** runs the entered command with `su -c`; SukiSU handles the root authorization prompt.
- The command output can be copied from the screen.

The app does not run GhostLock or collect logs. It needs `QUERY_ALL_PACKAGES` to show installed apps. Commands in the terminal run as root and can change or delete anything on the device.

## Build

GitHub Actions builds the release APK and the existing GhostLock/kernel artifacts. The APK is release-signed with the configured GitHub Actions secrets.
