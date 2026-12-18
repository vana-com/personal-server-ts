#!/usr/bin/env bash
# A release keeper trusts the AWS Nitro root and nothing else. Fails if the test
# root is in it, or if this check could not have noticed.
#
#   check-release-binary.sh <release binary> <binary built with fake-nsm>
set -euo pipefail

export LC_ALL=C
release=$1
fake=$2
here=$(cd "$(dirname "$0")" && pwd)
root="$here/../src/aws-nitro-root.pem"
published="641A0321A3E244EFE456463195D606317ED7CDCC3C1756E09893F3C68F79BB5B"

marker="KEEPER TEST ROOT"
fail() {
  echo "release binary check: $1" >&2
  exit 1
}

# The pinned image builder has Python and libssl, but no openssl CLI.
found=$(python3 - "$root" <<'PYTHON'
import hashlib, ssl, sys
from pathlib import Path
der = ssl.PEM_cert_to_DER_cert(Path(sys.argv[1]).read_text())
print(hashlib.sha256(der).hexdigest().upper())
PYTHON
)
[ "$found" = "$published" ] || fail "src/aws-nitro-root.pem is not AWS's published root"

line=$(sed -n 2p "$root")
grep -qaF "$line" "$release" || fail "the AWS root is missing"
grep -qaF "$marker" "$fake" || fail "the marker is not in the test build, so this check is blind"
grep -qaF "$line" "$fake" && fail "the test build should not trust the AWS root"
for text in "$marker" "fake-nsm" "FakeNsm" "FakeKms"; do
  if grep -qaF "$text" "$release"; then fail "found '$text'"; fi
done
marker=TrentService.GenerateDataKey
grep -qaF "$marker" "$(dirname "$release")/seed-maker" || fail "missing maker marker"
if grep -qaF "$marker" "$release"; then fail "maker code in keeper"; fi
echo "release binary check: ok"
