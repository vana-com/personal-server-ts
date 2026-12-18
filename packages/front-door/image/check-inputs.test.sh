#!/bin/bash
# Exercise the build gates without running Docker.
set -euo pipefail
cd "$(dirname "$0")"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
printf '%064d example-1.x86_64\n' 1 >"$work/expected"
cp "$work/expected" "$work/actual"
check() { bash check-inputs.sh "$work/expected" "$work/actual" "$work/tool.lock" "$work/keeper.lock"; }
touch "$work/tool.lock" "$work/keeper.lock"
check
refuse() { if "$@"; then echo "unexpected success" >&2; exit 1; fi; }
for lock in tool keeper; do
  rm "$work/$lock.lock"
  refuse check
  touch "$work/$lock.lock"
done
for mode in missing extra changed; do
  case $mode in
    missing) : >"$work/actual" ;;
    extra) cat "$work/expected" "$work/expected" >"$work/actual" ;;
    changed) sed s/1/2/ "$work/expected" >"$work/actual" ;;
  esac
  refuse check
done

# Stage the experimental dev profile without building Node or the keeper.
mkdir -p "$work/front/dist/person-bundle" "$work/front/src/host"
cp -R ../image "$work/front/"
cp ../src/host/network.ts "$work/front/src/host/"
touch "$work/front/dist/front.mjs" "$work/front/dist/person-bundle/person.mjs"
bash "$work/front/image/stage.sh" "$work/dev" image/dev
jq -e --slurpfile test test/keeper.json 'del(.hostPort) == $test[0]' "$work/dev/etc/keeper.json"
jq -e '
  .origin == "https://mcp-dev.vana.org" and .hostedMcpAccess == true and
  .approvalUrl == "https://app-dev.vana.org/mcp" and
  .gateway.chainId == 14800 and .gateway.url == "https://dp-rpc.moksha.vana.org" and
  .storageUrl == "https://storage-dev.vana.org" and
  .dynamo.tableName == "front-14800-state" and (has("testRoot") | not)
' "$work/dev/app/settings.json"
