#!/bin/bash
set -euo pipefail
test -f "$3"
test -f "$4"
test -s "$1"
diff -u "$1" "$2"
