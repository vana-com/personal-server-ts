#!/bin/bash
# usage: bash ~/.tmp/endgame/localtest.sh <command...>
# Runs a local typecheck/test command under one of 4 desktop slots, at lowest priority (desktop load must stay under 14).
L=/home/tnunamak/.tmp/endgame/locks
for s in 1 2 3 4; do
  exec 9>"$L/slot$s"
  if flock -n 9; then exec nice -n 19 ionice -c3 "$@"; fi
done
s=$(( (RANDOM % 4) + 1 )); exec 9>"$L/slot$s"; flock 9; exec nice -n 19 ionice -c3 "$@"
