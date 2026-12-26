# GhostLock k419 — Companion App

Aplikasi pendamping untuk menjalankan `ghostlock` di kernel `4.19.152-perf+` lewat Shizuku, mengunduh APK resmi SukiSU Nova, dan menyalin log.

## Fitur

- **Jalankan GhostLock** — menjalankan `ghostlock sukisu <kernelsu-k419.ko> <ksu-setup.sh>` di proses shell Shizuku (uid 2000, `u:r:shell:s0`, tanpa seccomp).
- **Download SukiSU Nova** — mengunduh APK resmi `SukiSU_Nova_v3.0.0_35000-arm64-v8a-release.apk` dari GitHub release `SukiSU-Nova/SukiSU-Nova` v3.0.0 lalu membuka installer.
- **Salin Log** — menyalin seluruh log berjalan ke clipboard.

## Syarat

1. Shizuku sudah terpasang dan aktif. Jika belum aktif, aplikasi mencoba membuka aplikasi Shizuku; aktifkan dari aplikasi tersebut (atau lewat pairing wireless debugging), lalu izinkan GhostLock saat diminta.
2. SukiSU Nova sudah terpasang (`com.sukisu.nova`) sebelum menekan **Jalankan GhostLock**. Tekan **Download SukiSU Nova**, pasang APK-nya, baru jalankan GhostLock.
3. Layar dalam keadaan terbuka/unlocked agar `ksu-setup.sh` bisa menjalankan aktivitas manager. Jika masih terkunci, skrip akan melapor dan module tetap termuat sampai reboot.

## Alur

```
APK dipasang
  -> aktifkan Shizuku & beri izin ke GhostLock
  -> Download SukiSU Nova -> pasang APK
  -> Jalankan GhostLock
       -> payload (ghostlock, kernelsu-k419.ko, ksu-setup.sh) disalin ke /data/local/tmp/ghostlock-k419
       -> exploit W1 (SELinux permissive) + W1b (sig_enforce off) + W2 (cred -> uid 0)
       -> init_module(kernelsu-k419.ko, "kln=0x<runtime kallsyms> level=3")
       -> modul berpindah ke domain u:r:ksu:s0, lalu menjalankan ksu-setup.sh
  -> Salin Log untuk mengirim hasilnya
```

## Catatan

- APK dibangun otomatis oleh GitHub Actions (`.github/workflows/build.yml`) bersama `ghostlock` dan `kernelsu-k419.ko`; unduh artifact `ghostlock-k419` lalu pasang `ghostlock-k419.apk`.
- Jangan jalankan `rmmod kernelsu`; reboot untuk melepas module.
- Exploit perlu dijalankan ulang setiap boot (SELinux, `sig_enforce`, dan module kembali ke kondisi awal setelah reboot).
- Versi manager yang diunduh aplikasi saat ini dipatok ke SukiSU Nova v3.0.0 arm64-v8a (sesuai build module `kernelsu-k419.ko`). Versi manager lain belum tentu kompatibel (`perlu diverifikasi`).
- Detail yang belum diuji pada perangkat nyata ditandai `perlu diverifikasi`.
