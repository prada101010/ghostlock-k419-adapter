#!/system/bin/sh
# GhostLock device-side diagnostic runner.
#
# Usage on device:
#   sh run_diag.sh                 # full exploit
#   sh run_diag.sh --write1        # W1 only (best for intermittent W1 panic)
#   sh run_diag.sh --bootstrap     # app/bootstrap mode
#   sh run_diag.sh --post          # after reboot: collect pstore/last_kmsg/dmesg
#
# Binary lookup: $GHOSTLOCK_BIN, or ghostlock/e next to this script,
# or /data/local/tmp/a/e, or /data/local/tmp/ghostlock.
#
# To keep the log on the host even if the device kernel panics, run over adb:
#   adb shell sh /data/local/tmp/a/run_diag.sh --write1 2>&1 \
#     | tee ~/artifacts/ghostlock_diag_$(date +%Y%m%d_%H%M%S).log
#
# Normal mode streams live kernel messages (dmesg -w, falling back to
# logcat -b kernel or /dev/kmsg) to both stdout and the device log, and runs
# a periodic sync so the device-side log tail survives a hard reset.
# A panic usually resets before user-space can flush; after reboot run --post
# to collect ramoops/pstore/last_kmsg and the previous device log.

STAMP=$(date +%Y%m%d_%H%M%S 2>/dev/null || echo now)
LOG_DIR=${GHOSTLOCK_LOG_DIR:-/data/local/tmp}
LOG="$LOG_DIR/ghostlock_diag_${STAMP}.log"
if ! ( : > "$LOG" ) 2>/dev/null; then
  LOG_DIR=$(pwd)
  LOG="$LOG_DIR/ghostlock_diag_${STAMP}.log"
  if ! ( : > "$LOG" ) 2>/dev/null; then
    echo "[diag] cannot create log file in $LOG_DIR" >&2
    exit 1
  fi
fi

SCRIPT_DIR=$(cd "$(dirname "$0")" 2>/dev/null && pwd)
if [ -n "$GHOSTLOCK_BIN" ]; then
  BIN=$GHOSTLOCK_BIN
elif [ -x "$SCRIPT_DIR/ghostlock" ]; then
  BIN=$SCRIPT_DIR/ghostlock
elif [ -x "$SCRIPT_DIR/e" ]; then
  BIN=$SCRIPT_DIR/e
elif [ -x /data/local/tmp/a/e ]; then
  BIN=/data/local/tmp/a/e
elif [ -x /data/local/tmp/ghostlock ]; then
  BIN=/data/local/tmp/ghostlock
else
  BIN=$SCRIPT_DIR/ghostlock
fi

LIVE_PID=""
LIVE_SRC=""
SYNC_PID=""

stop_bg() {
  if [ -n "$LIVE_PID" ]; then
    kill "$LIVE_PID" 2>/dev/null
    wait "$LIVE_PID" 2>/dev/null
    LIVE_PID=""
    LIVE_SRC=""
  fi
  if [ -n "$SYNC_PID" ]; then
    kill "$SYNC_PID" 2>/dev/null
    wait "$SYNC_PID" 2>/dev/null
    SYNC_PID=""
  fi
}
trap 'stop_bg' 0 1 2 15

start_live_klog() {
  echo "[diag] starting live kernel log capture..."
  if command -v dmesg >/dev/null 2>&1; then
    LIVE_SRC="dmesg -w"
    dmesg -w 2>&1 &
    LIVE_PID=$!
    sleep 1
    if kill -0 "$LIVE_PID" 2>/dev/null; then
      echo "[diag] live kernel log source: $LIVE_SRC pid=$LIVE_PID"
      return 0
    fi
    wait "$LIVE_PID" 2>/dev/null
    LIVE_PID=""
    LIVE_SRC=""
  fi
  if command -v logcat >/dev/null 2>&1; then
    LIVE_SRC="logcat -b kernel"
    logcat -b kernel -v time 2>&1 &
    LIVE_PID=$!
    sleep 1
    if kill -0 "$LIVE_PID" 2>/dev/null; then
      echo "[diag] live kernel log source: $LIVE_SRC pid=$LIVE_PID"
      return 0
    fi
    wait "$LIVE_PID" 2>/dev/null
    LIVE_PID=""
    LIVE_SRC=""
  fi
  if [ -r /dev/kmsg ]; then
    LIVE_SRC="cat /dev/kmsg"
    cat /dev/kmsg 2>&1 &
    LIVE_PID=$!
    sleep 1
    if kill -0 "$LIVE_PID" 2>/dev/null; then
      echo "[diag] live kernel log source: $LIVE_SRC pid=$LIVE_PID"
      return 0
    fi
    wait "$LIVE_PID" 2>/dev/null
    LIVE_PID=""
    LIVE_SRC=""
  fi
  if [ -r /proc/kmsg ]; then
    LIVE_SRC="cat /proc/kmsg"
    cat /proc/kmsg 2>&1 &
    LIVE_PID=$!
    sleep 1
    if kill -0 "$LIVE_PID" 2>/dev/null; then
      echo "[diag] live kernel log source: $LIVE_SRC pid=$LIVE_PID"
      return 0
    fi
    wait "$LIVE_PID" 2>/dev/null
    LIVE_PID=""
    LIVE_SRC=""
  fi
  echo "[diag] no live kernel log source available (dmesg/logcat/kmsg failed)"
}

start_sync_loop() {
  ( while :; do sync 2>/dev/null; sleep 1; done ) >/dev/null 2>&1 &
  SYNC_PID=$!
}

show_state() {
  echo "===== GhostLock diagnostic state ====="
  echo "time=$(date 2>/dev/null)"
  echo "uptime=$(cat /proc/uptime 2>/dev/null)"
  echo "uname=$(uname -a 2>/dev/null)"
  echo "version=$(cat /proc/version 2>/dev/null)"
  echo "cmdline=$(cat /proc/cmdline 2>/dev/null)"
  echo "id=$(id 2>/dev/null)"
  echo "selinux_enforce=$(cat /sys/fs/selinux/enforce 2>/dev/null)"
  echo "perf_event_paranoid=$(cat /proc/sys/kernel/perf_event_paranoid 2>/dev/null)"
  echo "kptr_restrict=$(cat /proc/sys/kernel/kptr_restrict 2>/dev/null)"
  echo "dmesg_restrict=$(cat /proc/sys/kernel/dmesg_restrict 2>/dev/null)"
  echo "panic_on_oops=$(cat /proc/sys/kernel/panic_on_oops 2>/dev/null)"
  echo "panic=$(cat /proc/sys/kernel/panic 2>/dev/null)"
  echo "panic_on_warn=$(cat /proc/sys/kernel/panic_on_warn 2>/dev/null)"
  echo "printk=$(cat /proc/sys/kernel/printk 2>/dev/null)"
  echo "randomize_va_space=$(cat /proc/sys/kernel/randomize_va_space 2>/dev/null)"
  echo "ro.product.model=$(getprop ro.product.model 2>/dev/null)"
  echo "ro.build.display.id=$(getprop ro.build.display.id 2>/dev/null)"
  echo "ro.build.version.release=$(getprop ro.build.version.release 2>/dev/null)"
  echo "ro.build.version.sdk=$(getprop ro.build.version.sdk 2>/dev/null)"
  echo "--- /proc/self/status ---"
  cat /proc/self/status 2>/dev/null
  echo "--- /proc/modules ---"
  cat /proc/modules 2>/dev/null
}

show_dmesg() {
  tmp="$LOG_DIR/.ghostlock_dmesg.$$"
  if command -v dmesg >/dev/null 2>&1; then
    if dmesg >"$tmp" 2>&1; then
      echo "--- dmesg (last 1000 lines) ---"
      tail -n 1000 "$tmp" 2>&1
      rm -f "$tmp"
      return 0
    fi
    echo "--- dmesg failed ---"
    cat "$tmp" 2>&1
  else
    echo "dmesg not available"
  fi
  rm -f "$tmp"
  if command -v logcat >/dev/null 2>&1; then
    echo "--- logcat -b kernel (last 1000 lines, fallback) ---"
    logcat -b kernel -d -v time 2>&1 | tail -n 1000
  fi
}

show_pstore() {
  echo "--- pstore / last_kmsg ---"
  echo "[diag] /sys/fs/pstore listing:"
  ls -la /sys/fs/pstore 2>&1
  if [ -f /proc/last_kmsg ]; then
    if [ -r /proc/last_kmsg ]; then
      echo "--- /proc/last_kmsg (last 2000 lines) ---"
      cat /proc/last_kmsg 2>&1 | tail -n 2000
    else
      echo "--- /proc/last_kmsg unreadable (permission?) ---"
    fi
  else
    echo "[diag] /proc/last_kmsg absent"
  fi
  for f in /sys/fs/pstore/*; do
    [ -f "$f" ] || continue
    if [ -r "$f" ]; then
      echo "--- $f (last 2000 lines) ---"
      cat "$f" 2>&1 | tail -n 2000
    else
      echo "--- $f unreadable (permission?) ---"
    fi
  done
  if [ -d "$LOG_DIR/pstore" ]; then
    echo "--- $LOG_DIR/pstore (previous copies) ---"
    ls -la "$LOG_DIR/pstore" 2>&1
    for f in "$LOG_DIR/pstore"/*; do
      [ -f "$f" ] || continue
      echo "--- $f (last 1000 lines) ---"
      cat "$f" 2>&1 | tail -n 1000
    done
  fi
}

show_latest_log() {
  prev=$(ls -t "$LOG_DIR"/ghostlock_diag_*.log 2>/dev/null | while IFS= read -r f; do
    [ "$f" = "$LOG" ] || { printf '%s\n' "$f"; break; }
  done)
  if [ -n "$prev" ]; then
    echo "--- previous device log: $prev (last 1000 lines) ---"
    tail -n 1000 "$prev" 2>&1
  else
    echo "--- no previous device log found in $LOG_DIR ---"
  fi
}

show_kernel_tail() {
  show_dmesg
  show_pstore
}

main() {
  echo "[diag] device log file: $LOG"
  echo "[diag] start time=$(date 2>/dev/null)"
  show_state

  if [ "${1:-}" = "--post" ]; then
    echo "===== post-reboot collection only ====="
    show_latest_log
    show_kernel_tail
    return 0
  fi

  if [ ! -x "$BIN" ]; then
    chmod 755 "$BIN" 2>/dev/null
  fi
  if [ ! -x "$BIN" ]; then
    echo "[diag] binary not executable or missing: $BIN"
    echo "[diag] set GHOSTLOCK_BIN=/path/to/ghostlock"
    return 1
  fi

  echo "--- binary ---"
  ls -l "$BIN" 2>/dev/null
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$BIN" 2>/dev/null
  elif command -v md5sum >/dev/null 2>&1; then
    md5sum "$BIN" 2>/dev/null
  fi

  sync 2>/dev/null
  start_live_klog
  start_sync_loop

  echo "===== run: $BIN $* (time=$(date 2>/dev/null)) ====="
  "$BIN" "$@"
  rc=$?
  stop_bg
  sync 2>/dev/null
  echo "===== exploit exit=$rc (time=$(date 2>/dev/null)) ====="

  echo "selinux_enforce_after=$(cat /sys/fs/selinux/enforce 2>/dev/null)"
  show_kernel_tail
  return "$rc"
}

main "$@" 2>&1 | tee -a "$LOG"
sync 2>/dev/null
