#!/bin/bash
set -euo pipefail
root=$1 inputs=$2 node=$3
export PATH="$node/bin:$PATH"
mkdir -p /work/repo
cd /work/repo
cp /repo/{package.json,package-lock.json,tsconfig.base.json} .
# Do not import build outputs, local packages or settings from the checkout.
for dir in /repo/packages/*; do
  [ -f "$dir/package.json" ] || continue
  mkdir -p "packages/${dir##*/}"
  cp "$dir/package.json" "packages/${dir##*/}/"
done
for name in core server lite stream-sync front-door; do
  cp -r /repo/packages/$name/{src,tsconfig.json} packages/$name/
done
cp -r /src/image packages/front-door/
npm ci --ignore-scripts --no-audit --no-fund
# The guest parser preserves extra fields. A dev build must also have a guest
# that understands both the access decision and sealed credentials.
if [ "$inputs" = image/release/dev ]; then
  cat >packages/front-door/src/check-dev.ts <<'TS'
import type { FrontSettings } from "./front/service.js";
export type Access = FrontSettings["hostedMcpAccess"];
export type Sealed = NonNullable<FrontSettings["dynamo"]>["current"];
TS
fi
npm run build -w packages/front-door
bash packages/front-door/image/stage.sh "$root" "$inputs"

# Rebuild both addons from the locked sources with the image's own headers.
modules=$root/app/node_modules
mkdir "$modules"
cd node_modules
for name in better-sqlite3 secp256k1; do
  (cd "$name" && node "$node/lib/node_modules/npm/node_modules/node-gyp/bin/node-gyp.js" rebuild --nodedir="$node")
  mkdir -p "$modules/$name/build/Release"
  cp -r "$name"/{package.json,lib} "$modules/$name/"
  file=addon.node
  if [ "$name" = better-sqlite3 ]; then file=better_sqlite3.node; fi
  strip -o "$modules/$name/build/Release/$file" "$name/build/Release/$file"
done
cp secp256k1/{index,bindings}.js "$modules/secp256k1/"
mkdir "$modules/node-gyp-build"
cp node-gyp-build/{index.js,node-gyp-build.js,package.json} "$modules/node-gyp-build/"
for name in bindings file-uri-to-path; do
  mkdir "$modules/$name"
  cp "$name"/*.js "$name/package.json" "$modules/$name/"
done
cd "$root/app"
node -e 'require("secp256k1"); new (require("better-sqlite3"))(":memory:").close()'
