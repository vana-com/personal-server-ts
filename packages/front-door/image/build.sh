#!/bin/bash
# Builds the front-door image. Needs docker and the network, nothing else.
#
#   packages/front-door/image/build.sh OUT_DIR
#
# OUT_DIR gets front-door.eif, pcr.json, and manifest.txt and packages.txt,
# which list every file and package in the image. If two builds ever differ,
# compare their manifests first.
set -euo pipefail
mkdir -p "$1"
out=$(cd "$1" && pwd)
cd "$(dirname "$0")"
. ./inputs.env
# The sources are mounted at the same path everywhere, because compilers write
# paths into what they build.
docker run --rm --platform linux/amd64 \
  -v "${PWD%/*}:/src:ro" -v "$out:/out" -e OWNER="$(id -u):$(id -g)" \
  "$CONTAINER" /bin/bash /src/image/build-in-container.sh
