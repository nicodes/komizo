#!/bin/sh
# Replace komizo-box on a running host, and go back in the same way.
#
#   replace-core.sh check FILE   leave services running; say if FILE can be installed
#   replace-core.sh swap FILE    install FILE and restart what runs it
#   replace-core.sh after        compare the host with what `check` saw
#
# Every command ends with a line `result: passed` or `result: STOP, <reason>`.
# `check` keeps the installed program as `komizo-box-before` beside this script:
# give that file to `swap` for the way back. `swap` also repairs a controller
# that did not start. It continues if the SSH session ends; swap.log has its output.
set -u
umask 077
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
here=$(cd "$(dirname "$0")" && pwd)
installed=/usr/local/bin/komizo-box
state=/var/lib/komizo
groups=/sys/fs/cgroup/komizo
group=$groups/control/controller
proc=/proc

stop() { printf 'result: STOP, %s\n' "$*"; exit 1; }
passed() { printf 'result: passed\n'; exit 0; }
started() { rc-service "$1" status 2>/dev/null | grep -q 'status: started'; }
containers() { podman ps --no-trunc --format '{{.ID}} {{.Names}} {{.StartedAt}}' | sort; }
operations() { find "$state/operations" -name '*.json' ! -name '.*' -exec grep "$1" "$2" {} + | sort; }
in_flight() { operations -L '"phase":"\(ready\|prepared_stopped\|failed\|needs_reconciliation\)"'; }

services() {
  for service in komizo-dns komizo-controller komizo-proxy komizo-expiry; do
    started "$service" || stop "$service is not started"
  done
}

check_executables() {
  pids=$(cat "$groups/$2/cgroup.procs") || stop "cannot read the process list for $1"
  for pid in $pids; do
    # A process can exit after we read the list.
    executable=$(readlink "$proc/$pid/exe") || continue
    case "$executable" in
      *' (deleted)') stop "$1 runs a deleted program (PID $pid): $executable" ;;
    esac
  done
}

check() {
  chmod 755 "$1" || stop "cannot read $1"
  printf 'installed: %s\nnew: %s, sha256 %s\n' "$("$installed" version)" "$("$1" version)" "$(sha256sum "$1" | cut -d' ' -f1)"
  services
  "$1" policy check /etc/komizo/apps/*.json >/dev/null || stop 'the new version refuses a policy file'
  "$1" proxy-guard || stop 'the new version refuses the proxy'
  "$1" dns-guard || stop 'the new version refuses the DNS service'
  [ "$(df -k /usr/local/bin | awk 'END{print $4}')" -gt 204800 ] || stop 'less than 200 MiB are free'
  expires=$(grep -ho '"expires_at":[0-9]*' "$state"/instances/*.json | cut -d: -f2 | sort -n | head -n 1)
  [ -z "$expires" ] || [ "$expires" -gt $(($(date +%s) + 900)) ] || stop 'a preview expires in the next 15 minutes'
  running=$(in_flight)
  [ -z "$running" ] || stop "an operation is running: $running"
  if [ ! -e "$here/komizo-box-before" ]; then cp -p "$installed" "$here/komizo-box-before" || stop 'cannot keep the installed program'; fi
  containers > "$here/containers-before"
  [ -s "$here/containers-before" ] || stop 'no container runs'
  operations -l '"phase":"needs_reconciliation"' > "$here/waiting-before"
  printf 'containers: %s\noperations that wait for an owner: %s\n' "$(wc -l < "$here/containers-before")" "$(wc -l < "$here/waiting-before")"
  passed
}

# Runs apart from the SSH session. Restart both Core workers before the
# controller admits operations. The controller refuses DNS from another version.
exchange() {
  if started komizo-controller; then
    running=$(in_flight)
    [ -z "$running" ] || stop "an operation is running: $running"
  fi
  date -u +%Y-%m-%dT%H:%M:%S > "$here/swapped-at"
  if ! { cp "$1" "$installed.new" && chmod 755 "$installed.new" && mv "$installed.new" "$installed"; }; then
    stop 'nothing changed; the file could not be installed'
  fi
  printf '%s installed: %s\n' "$(date -u +%T)" "$("$installed" version)"
  verb=restart
  if ! started komizo-controller; then
    # OpenRC does not know a controller that is left from a failed or interrupted start.
    "$installed" infrastructure-stop controller || stop 'the rest of the old controller cannot be stopped'
    left=$(find "$group" -name cgroup.procs -exec cat {} + 2>/dev/null)
    [ -z "$left" ] || stop "a program is left in the group of the controller: $left"
    verb=start
  fi
  rc-service komizo-dns restart || stop 'komizo-dns did not restart'
  printf '%s komizo-dns restarted\n' "$(date -u +%T)"
  rc-service komizo-expiry restart || stop 'komizo-expiry did not restart'
  printf '%s komizo-expiry restarted\n' "$(date -u +%T)"
  # The service command has its own limit of 120 seconds. Never put a shorter one around it.
  rc-service komizo-controller "$verb" || stop 'komizo-controller did not start'
  printf '%s komizo-controller ready\n' "$(date -u +%T)"
  passed
}

swap() {
  [ -f "$1" ] || stop "$1 does not exist"
  : > "$here/swap.log"
  setsid sh "$0" exchange "$1" >> "$here/swap.log" 2>&1 < /dev/null &
  until grep -q '^result: ' "$here/swap.log"; do sleep 1; done
  cat "$here/swap.log"
  grep -q '^result: passed' "$here/swap.log"
}

checked_since() {
  for name in $(podman ps --format '{{.Names}}'); do
    podman inspect --format '{{if .State.Health}}{{range .State.Health.Log}}{{.End}} {{end}}{{end}}' "$name" \
      | awk -v name="$name" -v since="$1" 'NF {print ($NF > since ? "checked " : "waits ") name}'
  done
}

after() {
  printf 'installed: %s\n' "$("$installed" version)"
  services
  check_executables komizo-dns control/dns
  check_executables komizo-expiry control/watchdogs
  check_executables komizo-controller control/controller
  check_executables komizo-proxy proxy/server
  "$installed" dns-guard || stop 'the DNS service is refused'
  containers | diff "$here/containers-before" - || stop 'a container changed'
  operations -l '"phase":"needs_reconciliation"' | diff "$here/waiting-before" - || stop 'another operation waits for an owner'
  since=$(cat "$here/swapped-at") tries=0
  until checked_since "$since" > "$here/health" && ! grep -q '^waits' "$here/health" || [ $((tries += 1)) -gt 12 ]; do sleep 10; done
  printf 'services with a health check since the swap: %s\n' "$(grep -c '^checked' "$here/health")"
  # The version of today does no health check while a backup of the application waits for `recover`.
  sed -n 's/^waits /no health check since the swap: /p' "$here/health"
  grep -q '^checked' "$here/health" || stop 'the controller does no health check'
  passed
}

[ "$(id -u)" = 0 ] || stop 'this needs root'
case "${1-} $#" in
  'check 2') check "$2" ;;
  'swap 2') swap "$2" ;;
  'exchange 2') exchange "$2" ;;
  'after 1') after ;;
  *) sed -n '2,/^set/s/^# \{0,1\}//p' "$0"; exit 64 ;;
esac
