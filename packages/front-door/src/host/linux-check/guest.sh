# Sourced by check.sh inside its private mount, network and PID namespaces.
cd "$here/../../../../.."
export GUEST
GUEST=$(mktemp -d /run/guest.XXXXXXXX)
chmod 755 "$GUEST"
fd=packages/front-door
bash "$fd/image/stage.sh" "$GUEST" image/test
cp "$fd/keeper/target/debug/keeper" "$GUEST/"
cp "$fd/keeper/target/debug/examples/fake-kms" "$GUEST/aws"
export PATH="$GUEST:$PATH"
cp "$(command -v node)" "$GUEST/node"
jq --arg root "$GUEST" '
  def guest: map(sub("^/usr/bin/node";$root+"/node") | sub("^/app/";$root+"/app/"));
  .frontCommand |= guest | .userCommand |= guest' "$GUEST/etc/keeper.json" >"$work/commands"
cp "$work/commands" "$GUEST/etc/keeper.json"
mkdir "$GUEST/app/node_modules"
cp -r node_modules/{better-sqlite3,secp256k1,node-gyp-build,bindings,file-uri-to-path} "$GUEST/app/node_modules/"
printf '127.0.0.1 localhost\n198.51.100.7 gateway.example storage.example\n203.0.113.2 mcp.example.org\n' >"$work/hosts"
mount --bind "$work/hosts" /etc/hosts
jq --arg cert "$PWD/$fd/image/test/chain.pem" '
  .tlsChainFile=$cert | .seed={ciphertext:"dGVzdA==",keyId:"test",region:"test",
    encryptionContext:{network:"14800",purpose:"seed"}}' "$work/config.json" >"$work/guest.json"
trap 'cat "$work/log" "$GUEST"/*.log; rm -rf "$work"' EXIT
node "$bundles/launcher.mjs" "$work/guest.json" >"$work/log" 2>&1 &
launcher=$!
export LAUNCHER_PID=$launcher
export NODE_EXTRA_CA_CERTS="$PWD/$fd/image/test/root.pem"
nsenter --net=/run/netns/fd-world node node_modules/vitest/vitest.mjs run --maxWorkers=1 "$fd/src/front/guest.test.ts"
wait "$launcher"
grep -q '"event":"drained","acknowledged":true' "$work/log"
