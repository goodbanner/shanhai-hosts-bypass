#!/system/bin/sh
# KernelSU module service script. Runs as root at boot in the ksu domain.
# Starts the root DNS daemon that allow-listed apps talk to over an abstract
# AF_UNIX socket. The daemon is the only component allowed to do raw DNS.
MODDIR=/data/adb/modules/shanhai_hosts_bypass
DAEMON="$MODDIR/dnsd"
LOG="$MODDIR/dnsd.log"

# Avoid double-start on re-runs.
if [ -x /proc/$(cat "$MODDIR/dnsd.pid" 2>/dev/null)/exe ] 2>/dev/null; then
  exit 0
fi

if [ ! -x "$DAEMON" ]; then
  echo "dnsd missing or not executable" > "$LOG"
  exit 1
fi

# nohup + redirection: daemon must outlive this script and survive without a
# controlling terminal. KSU service.sh runs with a ksu-labeled shell, so the
# daemon inherits u:r:ksu:s0 — exactly the domain the existing app->ksu socket
# rule permits.
nohup "$DAEMON" >> "$LOG" 2>&1 &
echo $! > "$MODDIR/dnsd.pid"
echo "started dnsd pid=$!" >> "$LOG"
exit 0
