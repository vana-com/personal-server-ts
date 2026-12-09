#!/usr/bin/env bash
# Code mutation check: each mutant weakens ONE safety check. The verifier's
# unit tests and the model-conformance test must FAIL on every mutant.
#
# Safety: the tests must be green before mutating (else every mutant would be
# "killed" for free), each mutant works on a backup that a trap restores on
# exit or interrupt, and a pattern that does not apply is an error.
# Usage (from the repo root): spec/grant-read/mutate.sh
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"
SRC=packages/core/src/grants/owner-signed-grant.ts
POL=packages/core/src/policy/data-read.ts
TESTS="packages/core/src/grants/owner-signed-grant.test.ts packages/core/src/policy/data-read.model.test.ts"
VITEST=node_modules/.bin/vitest
LOGDIR=$(mktemp -d)

restore() { for f in "$SRC" "$POL"; do [[ -f "$f.orig" ]] && mv "$f.orig" "$f"; done; }
trap restore EXIT INT TERM

if ! "$VITEST" run $TESTS >"$LOGDIR/baseline.log" 2>&1; then
  echo "BASELINE RED: fix the tests before mutating ($LOGDIR/baseline.log)"; exit 2
fi
echo "baseline green"

mutants=(
  "M1 revocation floor < instead of <=|$SRC|s/grantVersion <= merged.revokedVersion/grantVersion < merged.revokedVersion/"
  "M2 accept any recovered registration signer|$SRC|s/if (!signer || !acceptedSigner(signer, owner)) {/if (!signer) {/"
  "M3 registration floor can go down|$SRC|s/if (next.registeredVersion > cur.registeredVersion) {/if (true) {/"
  "M4 policy skips the grant signature check|$POL|s/^  await assertGrantAuthentic(grant, input, ports);$/  void assertGrantAuthentic;/"
  "M5 revocation teaches nothing|$SRC|s/revokedVersion: grantVersion,/revokedVersion: 0n,/"
  "M6 floor merge not monotonic|$SRC|s/next.revokedVersion > cur.revokedVersion/next.revokedVersion >= 0n/"
  "M7 expiry boundary <= to <|$SRC|s/Number(expiresAt) \* 1000 <= nowMs()/Number(expiresAt) * 1000 < nowMs()/"
  "M8 registration teaches nothing|$SRC|s/registeredVersion: grantVersion,/registeredVersion: 0n,/"
  "M9 accept any revocation signer|$SRC|s/if (revSigner \&\& acceptedSigner(revSigner, owner)) {/if (revSigner) {/"
  "M10 policy skips the builder signature check|$POL|s/^  await assertBuilderAuthentic(builder, input.signer, ports);$/  void assertBuilderAuthentic;/"
  "M11 revocation not bound to the grant id|$SRC|s/\.some((id) => id.toLowerCase() === grant.id.toLowerCase())/.length > 0/"
  "M12 sub-second expiry accepted|$SRC|s/if (deadline.expiryMs !== Number(deadline.unixSeconds) \* 1000) return null;/void 0;/"
  "M13 merge replaces the digest at the same version|$SRC|s/registeredDigest === undefined$/true/"
  "M14 builder not bound to the request signer|$SRC|s/!sameAddress(builder.granteeAddress, requestSigner) ||/false ||/"
  "M15 builder id not derived from signed fields|$SRC|s/derivedId.toLowerCase() !== builder.id.toLowerCase()/false/"
  "M16 decision ignores the merged digest|$SRC|s/merged.registeredDigest !== digest/false/"
)
fail=0
for m in "${mutants[@]}"; do
  IFS='|' read -r name file expr <<<"$m"
  cp "$file" "$file.orig"
  sed -i.bak "$expr" "$file" && rm -f "$file.bak"
  if cmp -s "$file" "$file.orig"; then
    echo "SKIP   $name (pattern did not apply - fix the mutant)"; fail=1
  else
    log="$LOGDIR/${name%% *}.log"
    if "$VITEST" run $TESTS >"$log" 2>&1; then
      echo "ALIVE  $name  <-- tests did not catch it"; fail=1
    else
      n=$(grep -oE "[0-9]+ failed" "$log" | tail -1)
      by=$(grep -oE "FAIL +\|[a-z-]+\| [^ ]+" "$log" | awk '{print $3}' | xargs -n1 basename 2>/dev/null | sort -u | tr '\n' ' ')
      echo "KILLED $name ($n; by: $by)"
    fi
  fi
  mv "$file.orig" "$file"
done
echo "logs: $LOGDIR"
exit $fail
