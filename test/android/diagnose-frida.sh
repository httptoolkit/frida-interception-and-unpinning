#!/bin/bash
set -u

# Diagnoses a frida-server that runs but doesn't answer: snapshots the hung server, retries the
# same version with different server flags, then bisects server versions, each tested with a
# matching client. Full details go to $OUT (uploaded as a CI artifact), a summary to stdout.
#
# Usage: diagnose-frida.sh <failing frida version> <frida arch>

FAILED_VERSION=$1
FRIDA_ARCH=$2
OUT=${FRIDA_DIAG_DIR:-/tmp/frida-diagnostics}
BISECT_VERSIONS=${FRIDA_BISECT_VERSIONS-"17.26.2 17.26.3 17.26.4 17.27.0 17.27.1 17.27.2 17.27.3 17.27.4 17.27.5"}
SERVER_LOG=/data/local/tmp/frida-server.log
CACHE_DIR=${FRIDA_DIAG_CACHE:-/tmp}
SUMMARY="$OUT/summary.txt"

mkdir -p "$OUT"

dsh() { timeout "${DSH_TIMEOUT:-30}" adb shell "$@" 2>&1 | tr -d '\r'; }
note() { echo "$*" | tee -a "$SUMMARY"; }

frida_pids() { dsh "pgrep -f '[f]rida-server'" | grep -E '^[0-9]+$'; }

snapshot() {
  local dir="$OUT/$1" java_traces=${2:-}
  mkdir -p "$dir"

  dsh "ps -A -o USER,PID,PPID,VSZ,RSS,WCHAN,STAT,NAME" > "$dir/ps.txt"
  dsh "ps -A -T -o USER,PID,TID,PPID,WCHAN,STAT,CMD,NAME" > "$dir/ps-threads.txt"
  dsh "cat $SERVER_LOG" > "$dir/server-output.txt"
  dsh "ls -la /data/local/tmp /data/tombstones /data/anr" > "$dir/files.txt"
  dsh "dmesg" > "$dir/dmesg.txt"

  for pid in $(frida_pids); do
    {
      echo "== status"; dsh "cat /proc/$pid/status"
      echo "== cmdline"; dsh "tr '\\0' ' ' < /proc/$pid/cmdline"
      echo "== threads (tid, comm, wchan, syscall, kernel stack)"
      dsh "for t in /proc/$pid/task/*; do
        echo \"-- \${t##*/} \$(cat \$t/comm) wchan=\$(cat \$t/wchan) syscall=\$(cat \$t/syscall)\";
        cat \$t/stack;
      done"
      echo "== fds"; dsh "ls -l /proc/$pid/fd"
      echo "== unix sockets"; dsh "cat /proc/net/unix"
    } > "$dir/proc-$pid.txt"
    dsh "cat /proc/$pid/maps" > "$dir/maps-$pid.txt"
    DSH_TIMEOUT=60 dsh "debuggerd -b $pid" > "$dir/native-stacks-$pid.txt"
  done

  if [ -n "$java_traces" ]; then
    # Risky (SIGQUIT is fatal without ART's signal catcher) so this only runs as a final step:
    for pid in $(frida_pids); do
      DSH_TIMEOUT=60 dsh "debuggerd -j $pid" > "$dir/java-stacks-debuggerd-$pid.txt"
      dsh "kill -3 $pid"
    done
    sleep 5
    dsh "for f in /data/anr/*; do echo \"== \$f\"; cat \$f; done" > "$dir/anr-traces.txt"
  fi

  dsh "for f in /data/tombstones/*; do echo \"== \$f\"; cat \$f; done" > "$dir/tombstones.txt"
  dsh "logcat -d -b all -v threadtime" > "$dir/logcat.txt"
}

summarize_threads() {
  local dir="$OUT/$1"
  {
    echo "Frida processes & threads ($1):"
    grep -E '^USER|frida' "$dir/ps-threads.txt" | sed 's/^/  /'
  } | tee -a "$SUMMARY"
}

kill_servers() {
  dsh "pkill -9 -f '[f]rida-server'" > /dev/null
  sleep 2
}

server_path() {
  local version=$1
  local local_path="$CACHE_DIR/frida-server-$version-$FRIDA_ARCH"
  if [ ! -f "$local_path" ]; then
    wget -q "https://github.com/frida/frida/releases/download/$version/frida-server-$version-android-$FRIDA_ARCH.xz" \
      -O "$local_path.xz" && unxz -f "$local_path.xz" || return 1
  fi
  adb push "$local_path" "/data/local/tmp/frida-server-$version" > /dev/null || return 1
  dsh "chmod 755 /data/local/tmp/frida-server-$version" > /dev/null
}

client_python() {
  local version=$1
  local venv="$CACHE_DIR/frida-client-$version"
  if [ ! -x "$venv/bin/python" ]; then
    python3 -m venv "$venv" && "$venv/bin/pip" install -q "frida==$version" >&2 || return 1
  fi
  echo "$venv/bin/python"
}

cat > "$OUT/probe.py" <<'EOF'
import sys, time, frida

def step(name, fn):
    start = time.monotonic()
    try:
        result = fn()
        print(f"{name}: ok in {time.monotonic() - start:.1f}s ({result})", flush=True)
        return True
    except Exception as e:
        print(f"{name}: FAILED in {time.monotonic() - start:.1f}s: {type(e).__name__}: {e}", flush=True)
        return False

device = None
def connect():
    global device
    device = frida.get_usb_device(timeout=10)
    return device.name
if not step("connect", connect):
    sys.exit(2)
ok = step("query_system_parameters", lambda: device.query_system_parameters().get("os"))
ok = step("enumerate_processes", lambda: f"{len(device.enumerate_processes())} processes") and ok
ok = step("enumerate_processes (again)", lambda: f"{len(device.enumerate_processes())} processes") and ok
# Informational only, it doesn't affect the result:
step("enumerate_applications", lambda: f"{len(device.enumerate_applications())} apps")
sys.exit(0 if ok else 1)
EOF

# Starts a server, probes it, and snapshots it on failure (or before & after, if requested).
# Every attempt is independent: all servers are killed & logs cleared first.
attempt() {
  local label=$1 version=$2 flags=$3 snapshot_idle=${4:-}
  local dir="$OUT/$label"
  mkdir -p "$dir"

  kill_servers
  if ! server_path "$version"; then note "$label: could not download/push server $version"; return; fi
  local python
  if ! python=$(client_python "$version"); then note "$label: could not install client $version"; return; fi

  dsh "logcat -b all -c" > /dev/null
  dsh "rm -f /data/tombstones/* /data/anr/*" > /dev/null
  dsh "nohup /data/local/tmp/frida-server-$version $flags > $SERVER_LOG 2>&1 &" > /dev/null
  sleep 10

  [ -n "$snapshot_idle" ] && snapshot "$label/idle"

  local start=$SECONDS
  timeout 300 "$python" "$OUT/probe.py" > "$dir/probe.txt" 2>&1
  local result=$?
  note "$label: server $version, flags '$flags': $([ $result = 0 ] && echo PASS || echo "FAIL ($result)") after $((SECONDS - start))s"
  sed 's/^/    /' "$dir/probe.txt" | tee -a "$SUMMARY"

  if [ $result != 0 ] || [ -n "$snapshot_idle" ]; then
    snapshot "$label/after-probe"
  fi
}

note "=== Frida diagnostics for server $FAILED_VERSION ($FRIDA_ARCH)"
{
  echo "== client"; frida --version; pip list 2>/dev/null | grep -i frida
  echo "== device"; dsh "getprop"; dsh "uname -a"; dsh "id"; dsh "getenforce"
  echo "== memory"; dsh "cat /proc/meminfo"
  echo "== cpu"; dsh "cat /proc/cpuinfo"
} > "$OUT/environment.txt"

note "--- State of the original hung server"
snapshot "0-original" java_traces
summarize_threads "0-original"

note "--- Variants of $FAILED_VERSION"
attempt "1-default-verbose" "$FAILED_VERSION" "-v" idle
summarize_threads "1-default-verbose/idle"
attempt "2-no-preload" "$FAILED_VERSION" "-v -P" idle
attempt "3-ignore-crashes" "$FAILED_VERSION" "-v -C" idle
attempt "4-no-preload-ignore-crashes" "$FAILED_VERSION" "-v -P -C" idle

note "--- Version bisect"
for version in $BISECT_VERSIONS; do
  attempt "bisect-$version" "$version" "-v"
done

kill_servers
note "=== Diagnostics complete, full details in $OUT"
