#!/usr/bin/env bash
# Code mutation check: each mutant weakens ONE safety check. The unit tests
# and the model-conformance test must FAIL on every mutant. The file is
# restored after each run (git checkout of the two source files).
# Usage (from the repo root): spec/grant-read/mutate.sh
set -uo pipefail
cd "$(git rev-parse --show-toplevel)"
SRC=packages/core/src/grants/owner-signed-grant.ts
POL=packages/core/src/policy/data-read.ts
TESTS="packages/core/src/grants/owner-signed-grant.test.ts packages/core/src/policy/data-read.model.test.ts"
VITEST=node_modules/.bin/vitest

mutants=(
  "M1 revocation floor >= instead of >|$SRC|s/grantVersion <= floor.revokedVersion/grantVersion < floor.revokedVersion/"
  "M2 accept any recovered signer|$SRC|s/if (!signer || !acceptedSigner(signer, owner)) {/if (!signer) {/"
  "M3 no registration floor|$SRC|s/grantVersion < floor.registeredVersion)$/false)/"
  "M4 policy skips the signature check|$POL|s/^  await assertGrantAuthentic(grant, input, ports);$/  void assertGrantAuthentic;/"
  "M5 revocation teaches nothing|$SRC|s/revokedVersion: grantVersion,/revokedVersion: 0n,/"
)
fail=0
for m in "${mutants[@]}"; do
  IFS='|' read -r name file expr <<<"$m"
  cp "$file" "$file.orig"
  sed -i.bak "$expr" "$file" && rm -f "$file.bak"
  if cmp -s "$file" "$file.orig"; then
    echo "SKIP  $name (pattern did not apply - fix the mutant)"; fail=1
  else
    if "$VITEST" run $TESTS >/tmp/mutant.log 2>&1; then
      echo "ALIVE $name  <-- tests did not catch it"; fail=1
    else
      n=$(grep -oE "[0-9]+ failed" /tmp/mutant.log | head -1)
      echo "KILLED $name ($n)"
    fi
  fi
  mv "$file.orig" "$file"
done
exit $fail
