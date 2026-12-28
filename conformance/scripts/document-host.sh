#!/usr/bin/env bash
# Copyright The PDP-Connect Contributors
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
umask 077
usage() { echo "usage: bash conformance/scripts/document-host.sh start|stop STATE_DIR" >&2; exit 64; }
[[ $# == 2 && -n "$2" ]] || usage
script="$(cd -- "$(dirname -- "$0")" && pwd -P)/$(basename -- "$0")"
command="$1"
if [[ "$command" == stop && ! -d "$2" ]]; then exit 0; fi
mkdir -p -- "$2"
state="$(cd -- "$2" && pwd -P)"
pidfile="$state/supervisor.pid"
host="$state/host.json"
cloudflared="${CLOUDFLARED:-cloudflared}"
port="${PORT:-18790}"
local_url="http://127.0.0.1:$port"

# Never signal a stale or recycled PID from an earlier run.
own_pid() {
  [[ "$1" =~ ^[1-9][0-9]*$ && -r "/proc/$1/cmdline" ]] || return 1
  local -a argv=()
  mapfile -d '' -t argv < "/proc/$1/cmdline" || return 1
  [[ "${argv[1]:-}" == "$script" && "${argv[2]:-}" == supervise && "${argv[3]:-}" == "$state" ]]
}
probe() {
  curl --fail --silent --max-time 5 -H 'x-conformance-readiness-probe: 1' -- "$1/ready" >/dev/null
}
stop_child() {
  if [[ -n "$1" ]]; then kill -TERM "$1" 2>/dev/null || true; wait "$1" 2>/dev/null || true; fi
}

case "$command" in
  start)
    for dep in node curl flock setsid "$cloudflared"; do
      command -v "$dep" >/dev/null || { echo "document host needs $dep" >&2; exit 69; }
    done
    # Serialize starters without holding the supervisor's lock while waiting for readiness.
    exec 8>"$state/start.lock"
    flock -x 8
    pid=""
    [[ ! -f "$pidfile" ]] || IFS= read -r pid < "$pidfile" || true
    if ! own_pid "$pid"; then
      rm -f -- "$host" "$pidfile"
      setsid "$BASH" "$script" supervise "$state" 8>&- </dev/null >>"$state/supervisor.log" 2>&1 &
      launcher=$!
    fi
    # Many parallel runs share the quick-tunnel service, which refuses bursts; the supervisor retries with backoff,
    # so give it several attempts before giving up. The service can also take over ten minutes to publish a tunnel's name.
    deadline=$((SECONDS + ${PDPP_DOCUMENT_HOST_WAIT:-1800}))
    while (( SECONDS < deadline )); do
      pid=""
      [[ ! -f "$pidfile" ]] || IFS= read -r pid < "$pidfile" || true
      if own_pid "$pid" && [[ -s "$host" ]] &&
        node -e 'const fs=require("node:fs");const x=JSON.parse(fs.readFileSync(process.argv[1])); const age=Date.now()-Date.parse(x.checkedAt); if(!Number.isFinite(age)||age<0||age>180000) process.exit(1)' "$host" 2>/dev/null; then
        printf '%s\n' "$host"
        exit 0
      fi
      if [[ -n "${launcher:-}" ]] && ! kill -0 "$launcher" 2>/dev/null && ! own_pid "$pid"; then break; fi
      sleep 1
    done
    "$BASH" "$script" stop "$state" 8>&- || true
    echo "document host did not reach public readiness within ${PDPP_DOCUMENT_HOST_WAIT:-1800} seconds; see the private supervisor.log" >&2
    exit 70
    ;;
  stop)
    pid=""
    [[ ! -f "$pidfile" ]] || IFS= read -r pid < "$pidfile" || true
    if own_pid "$pid"; then
      kill -TERM "$pid" 2>/dev/null || true
      for ((i=0; i<15; i++)); do
        own_pid "$pid" || exit 0
        sleep 1
      done
      echo "document host supervisor did not stop" >&2
      exit 75
    fi
    rm -f -- "$host"
    ;;
  supervise)
    exec 9>"$state/supervisor.lock"
    flock -n 9 || exit 75
    printf '%s\n' "$$" > "$pidfile.tmp"
    mv -f -- "$pidfile.tmp" "$pidfile"
    server="" tunnel="" sleeper=""
    nap() { sleep "$1" & sleeper=$!; wait "$sleeper" || true; sleeper=""; }
    cleanup() { rm -f -- "$host" "$host.tmp"; stop_child "$sleeper"; stop_child "$tunnel"; stop_child "$server"; rm -f -- "$pidfile"; }
    trap cleanup EXIT
    trap 'exit 0' TERM INT
    backoff=30
    while :; do
      rm -f -- "$host"
      if [[ -z "$server" ]] || ! kill -0 "$server" 2>/dev/null; then
        node "${script%/*}/document-host-server.mjs" "$state/docs" "$port" 9>&- >>"$state/server.log" 2>&1 &
        server=$!
      fi
      local_deadline=$((SECONDS + 30))
      until probe "$local_url"; do
        kill -0 "$server" 2>/dev/null && (( SECONDS < local_deadline )) ||
          { echo "local document server did not answer /ready" >&2; exit 70; }
        sleep 1
      done
      kill -0 "$server" 2>/dev/null || { echo "local document server stopped" >&2; exit 70; }
      "$cloudflared" tunnel --url "$local_url" --no-autoupdate 9>&- >"$state/cloudflared.stdout" 2>"$state/cloudflared.log" &
      tunnel=$!
      origin=""
      limit=$((SECONDS + 60))
      while (( SECONDS < limit )) && kill -0 "$tunnel" 2>/dev/null; do
        # The name has one label (a-b.trycloudflare.com) or more (a-b.z1.trycloudflare.com).
        origin="$(grep -Eom1 'https://([a-z0-9-]+\.)+trycloudflare\.com' "$state/cloudflared.log" | head -n1 || true)"
        [[ -z "$origin" ]] || break
        sleep 1
      done
      if [[ -n "$origin" ]]; then
        # A name can be published more than ten minutes late. Keep this tunnel meanwhile: a new one can wait as long.
        limit=$((SECONDS + 1500))
        until probe "$origin"; do
          if ! kill -0 "$tunnel" 2>/dev/null || (( SECONDS >= limit )); then origin=""; break; fi
          sleep 2
        done
      fi
      if [[ -z "$origin" ]]; then
        status="$(grep -Eo 'status [0-9]{3}' "$state/cloudflared.log" | tail -n1 || true)"
        echo "public readiness failed ${status:-without HTTP status}; retry in ${backoff}s" >&2
        stop_child "$tunnel"
        tunnel=""
        nap "$backoff"
        backoff=$((backoff < 450 ? backoff * 2 : 900))
        continue
      fi
      backoff=30
      started="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
      save_host() {
        node -e 'const [origin,docroot,startedAt,pid]=process.argv.slice(1);console.log(JSON.stringify({origin,docroot,startedAt,checkedAt:new Date().toISOString(),pid:Number(pid)}))' \
          "$origin" "$state/docs" "$started" "$$" > "$host.tmp"
        mv -f -- "$host.tmp" "$host"
      }
      save_host
      misses=0
      while (( misses < 3 )); do
        nap 30
        if kill -0 "$tunnel" 2>/dev/null && probe "$origin"; then
          save_host
          misses=0
        else
          misses=$((misses + 1))
        fi
      done
      rm -f -- "$host"
      stop_child "$tunnel"
      tunnel=""
    done
    ;;
  *) usage ;;
esac
