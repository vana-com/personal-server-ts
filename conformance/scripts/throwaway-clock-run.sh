#!/usr/bin/env bash
# Copyright The PDP-Connect Contributors
# SPDX-License-Identifier: Apache-2.0
#
# Run the system-clock set-back case (Core 1558, rule 7.14-1) on one offload machine, and nowhere else.
#
#   conformance/scripts/throwaway-clock-run.sh <host> <ps-worktree> <pdpp-worktree> <out-dir>
#
# The case sets the operating system's clock back two days from outside the product, restarts the disposable server and
# checks the erased grant stays ended (src/vana-ps-system-clock.ts). A clock step moves every process on the machine, so
# the kit offers the control only where the operator placed the marker /etc/pdpp-conformance/system-clock-control, and
# the marker is placed only for this one run, here:
#
#   1. a holder on the machine takes every check slot but one, so no other check starts or runs there meanwhile;
#   2. it places the marker, the check runs in the one free slot (rcheck, so the committed kit and suite are measured);
#   3. it removes the marker, turns network time back on and the wrapper checks the clock against this machine's, and
#      sets it from this machine's if network time did not bring it back within two minutes.
#
# Needs passwordless sudo on <host> (timedatectl, date) and the offload tools (RCHECK, default below).
set -euo pipefail

host=${1:?host (an alias of the offload ssh_config)}
ps_wt=${2:?personal-server-ts worktree}
pdpp_wt=${3:?pdpp worktree}
out=${4:?out dir (new or empty)}
OFF=${OFFLOAD_DIR:-$HOME/.local/state/pdpp-conformance/offload}
RCHECK=${RCHECK:-$OFF/bin/rcheck}
CASE=${CLOCK_CASE:-legacy:AS-42/immediate-erasure-deadlines-hold-when-the-system-clock-goes-back}
ssh_() { ssh -n -F "$OFF/ssh_config" -o BatchMode=yes -o ConnectTimeout=15 "$host" "$@"; }

state='$HOME/pdpp-conf-offload/clock-hold'
ssh_ "rm -rf $state; mkdir -p $state"

# The holder: lives on the machine, so a lost ssh connection from here cannot leave the marker or the slots behind.
ssh -F "$OFF/ssh_config" -o BatchMode=yes "$host" "cat > $state/hold.sh" <<'HOLDER'
#!/usr/bin/env bash
B=$HOME/pdpp-conf-offload; . "$B/slots.conf"; S=$B/clock-hold
MARK=/etc/pdpp-conformance/system-clock-control
cleanup() {
  sudo -n rm -f "$MARK"
  sudo -n rmdir /etc/pdpp-conformance 2> /dev/null
  sudo -n timedatectl set-ntp true
  touch "$S/done"
}
trap cleanup EXIT
# Slots 1..N-1; slot 0 stays free for the check. Another run in progress is waited for, not interrupted.
for ((i = 1; i < SLOTS; i++)); do
  exec {fd}>"$B/locks/slot-$i.lock"
  flock -w 3000 "$fd" || { echo "slot $i busy for 50 min" > "$S/failed"; exit 1; }
done
sudo -n mkdir -p /etc/pdpp-conformance && sudo -n touch "$MARK" || { echo "no sudo" > "$S/failed"; exit 1; }
touch "$S/held"
# The wrapper ends the hold; a lost wrapper ends it after 90 minutes.
t=0
while [ ! -e "$S/stop" ] && [ "$t" -lt 2700 ]; do sleep 2; t=$((t + 1)); done
HOLDER
ssh_ "setsid nohup bash $state/hold.sh > $state/hold.log 2>&1 < /dev/null &"

release() {
  ssh_ "touch $state/stop" || true
  for _ in $(seq 1 60); do ssh_ "test -e $state/done" 2> /dev/null && return 0; sleep 2; done
  echo "throwaway-clock-run: the holder on $host did not finish; check $state/hold.log" >&2
  return 1
}
trap release EXIT

for _ in $(seq 1 1560); do # up to 52 min for other runs to leave
  ssh_ "test -e $state/held" 2> /dev/null && break
  if ssh_ "test -e $state/failed" 2> /dev/null; then ssh_ "cat $state/failed" >&2; exit 70; fi
  sleep 2
done
ssh_ "test -e $state/held" || { echo "throwaway-clock-run: the holder never took the slots" >&2; exit 70; }

rc=0
RCHECK_HOSTS=$host "$RCHECK" "$ps_wt" "$pdpp_wt" --cases "$CASE" --out "$out" || rc=$?

release || rc=70
# The clock must be this machine's again, within five seconds, whatever the case did.
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60; do
  remote=$(ssh_ 'date -u +%s') || remote=0
  local_=$(date -u +%s)
  d=$((remote - local_)); d=${d#-}
  (( d <= 5 )) && break
  sleep 2
done
if (( d > 5 )); then
  echo "throwaway-clock-run: $host clock is ${d}s off; setting it from this machine" >&2
  ssh_ "sudo -n date -u -s @$(date -u +%s)" >&2 || true
  rc=70
fi
echo "throwaway-clock-run: $host clock within ${d}s of this machine; marker removed" >&2
exit "$rc"
