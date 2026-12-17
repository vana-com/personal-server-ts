#!/bin/bash
set -euo pipefail
test -f "$3"
test -f "$4"
test -s "$1"
if [ "$(sha256sum <"$1")" != "$(sha256sum <"$2")" ]; then cat "$2"; exit 1; fi
