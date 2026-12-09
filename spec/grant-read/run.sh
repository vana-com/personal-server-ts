#!/usr/bin/env bash
# Model-check every configuration in cfg/ and compare with the expected result.
# Usage: ./run.sh            (all)      ./run.sh 04-sigfloor-safe   (one)
# Needs Java 17+ and tla2tools.jar. Set TLA2TOOLS=/path/to/tla2tools.jar and
# JAVA=/path/to/java, or rely on the defaults below.
set -uo pipefail
cd "$(dirname "$0")"
JDK_LOCAL="$HOME/.local/share/formal-tools/jdk25/Contents/Home/bin/java"
if [[ -z "${JAVA:-}" ]]; then if [[ -x "$JDK_LOCAL" ]]; then JAVA="$JDK_LOCAL"; else JAVA="$(command -v java)"; fi; fi
TLA2TOOLS="${TLA2TOOLS:-$HOME/.local/share/formal-tools/tla2tools.jar}"
mkdir -p out
# expected outcome per config: "ok" or the invariant that must be violated
# (a case function, not an associative array: macOS ships bash 3.2)
expect() {
  case "$1" in
    01-current-forgery) echo NoForgedGrant ;;
    02-sigonly-forgery) echo ok ;;
    03-sigonly-rollback) echo NoRollback ;;
    04-sigfloor-safe) echo ok ;;
    05-sigfloor-memory-only) echo NoRollback ;;
    06-sigfloor-withholding) echo Fresh ;;
    07-sigfloor-stolen-key) echo OwnerIntent ;;
    08-sigfloor-honest-gateway) echo ok ;;
    09-current-honest-gateway) echo ok ;;
    10-mutant-rev-ge) echo NoRollback ;;
    11-mutant-no-reg-floor) echo NoRollback ;;
    12-sigfloorv1-equivocation) echo NoEquivocation ;;
    13-sigfloor-lockout-after-lie) echo HonestCompleteness ;;
    14-sigfloor-two-revocations) echo ok ;;
    15-mutant-rev-no-max) echo NoRollback ;;
    16-sigfloor-stolen-key-lockout) echo HonestCompleteness ;;
    *) echo "?" ;;
  esac
}
fail=0
for cfg in cfg/${1:-*}.cfg; do
  name=$(basename "$cfg" .cfg)
  # A run that neither completes nor finds a violation is an ERROR, never a pass.
  timeout_s="${TLC_TIMEOUT:-1200}"
  perl -e 'alarm shift; exec @ARGV' "$timeout_s" "$JAVA" -XX:+UseParallelGC -cp "$TLA2TOOLS" tlc2.TLC -workers auto -deadlock \
    -config "$cfg" GrantRead.tla > "out/$name.txt" 2>&1
  if grep -q "Model checking completed. No error has been found" "out/$name.txt"; then
    got=ok
  else
    got=$(grep -oE "Invariant [A-Za-z]+ is violated" "out/$name.txt" | awk '{print $2}' | head -1)
    if [[ -z "$got" ]] && ! grep -q "Model checking completed" "out/$name.txt"; then got=INCOMPLETE; fi
    got=${got:-ERROR}
  fi
  states=$(grep -oE "[0-9]+ distinct states found" "out/$name.txt" | tail -1)
  want=$(expect "$name")
  if [[ "$got" == "$want" ]]; then mark=PASS; else mark=FAIL; fail=1; fi
  printf '%-4s %-28s expected=%-14s got=%-14s %s\n' "$mark" "$name" "$want" "$got" "$states"
done
exit $fail
