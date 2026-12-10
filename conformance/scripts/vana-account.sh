#!/usr/bin/env bash
# Copyright The PDP-Connect Contributors
# SPDX-License-Identifier: Apache-2.0
#
# Bring up Vana Account as the owner consent surface in front of a running
# Vana Personal Server (scripts/vana-target.sh), and tear it down.
# conformance/run.sh runs both; the steps below are what it does.
#
# The Vana target is the composed deployment: the Personal Server is the
# authorization server and the resource server, and Account is the owner's
# consent surface in front of it (docs/account.md, option b). Account's
# consent routes authenticate the Account owner and forward the review,
# approval and denial to the Personal Server; this script makes those routes
# and the /pdpp/authorize page reachable for one synthetic owner.
#
#   export PDPP_VANA_PS=/path/to/personal-server-ts
#   scripts/vana-target.sh up
#   export PDPP_VANA_ACCOUNT_CHECKOUT=/path/to/unity-surfaces   # installed, at ACCOUNT_COMMIT in ../suite.env
#   scripts/vana-account.sh up
#   eval "$(scripts/vana-target.sh env)"; eval "$(scripts/vana-account.sh env)"
#   PDPP_VANA_CONFIG=conformance/vana-personal-server.target.json \
#     node --import tsx <suite>/src/cli.ts --target conformance/src/vana-personal-server.ts ...
#   scripts/vana-account.sh stop
#
# What it does, and what it does not exercise:
#   - Account runs as users have it: `next dev` from a unity-surfaces commit on
#     that repository's main, under Node 24, with no Doppler and no secret. The
#     environment names it needs are listed in `account_env` below.
#   - a disposable Postgres container holds Account's database; Account's own
#     migrations create its schema. No shared database is touched.
#   - Account's sign-in (Privy) is NOT exercised. The script writes what a
#     sign-in leaves behind: one `vana_users` row, one `vana_linked_wallets`
#     row (the wallet /pdpp/authorize looks the owner's Personal Server up by)
#     and one `vana_account_sessions` row. Account keeps only the SHA-256
#     digest of the session token (`token_hash`), so the script mints a token,
#     stores its digest and exports the token as the session cookie value.
#   - a Gateway fake (scripts/vana-gateway-fake.mjs) answers the one question
#     Account asks the Gateway: which server this owner has.
#   - the owner's wallet row holds the address of the wallet the Personal
#     Server booted with (PDPP_VANA_OWNER_ADDRESS, from vana-target.sh). The
#     suite's headless browser signs for that wallet through Account's test
#     signer, so the page's own calls to the server carry a real owner
#     signature. The suite's JSON consent-route calls (the entry session, the
#     comparison, the fallback) carry a token minted from the server's boot
#     credential in x-pdpp-owner-token.
#   - `up` fails if /pdpp/authorize sends the signed-in owner to /login: a
#     session row Account does not recognise looks exactly like that, and
#     every later step would then read a login page as consent.
#
# Environment:
#   PDPP_VANA_ACCOUNT_CHECKOUT      unity-surfaces checkout with dependencies installed (required for up)
#   PDPP_VANA_ACCOUNT_PORT          Account port (default 3184)
#   PDPP_VANA_ACCOUNT_DB_PORT       loopback port for the disposable Postgres (default 55439)
#   PDPP_VANA_ACCOUNT_GATEWAY_PORT  loopback port for the Gateway fake (default 3185)
#   PDPP_VANA_ACCOUNT_OWNER_ADDRESS the wallet address written for the owner (default PDPP_VANA_OWNER_ADDRESS, the
#                                   wallet the Personal Server booted with, else a fixed placeholder)
#   PDPP_VANA_PORT                  the Personal Server port vana-target.sh uses (default 8420, as there)
#   PDPP_VANA_ACCOUNT_STATE_DIR     private state directory (default ~/.cache/pdpp-vana-account)
#   PDPP_VANA_ACCOUNT_TUNNEL        a tunnel program (cloudflared): Account is also served at a public https Quick Tunnel address;
#                                   `env` then exports it as PDPP_VANA_ACCOUNT_PUBLIC_URL. Unset: no tunnel.
#   PDPP_VANA_ACCOUNT_SLOT          set by conformance/measure-par.sh when several Accounts run from one checkout: `next dev`
#                                   then runs from apps/account-slot-<SLOT>, a copy of apps/account's files (node_modules
#                                   linked) with its own .next, so two servers do not share one `.next`
#
# Subcommands: up, env, stop, node-dir (prints the directory of a Node 24 binary, for run.sh's install step).

set -euo pipefail
umask 077

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ACCOUNT_PORT="${PDPP_VANA_ACCOUNT_PORT:-3184}"
DB_PORT="${PDPP_VANA_ACCOUNT_DB_PORT:-55439}"
GATEWAY_PORT="${PDPP_VANA_ACCOUNT_GATEWAY_PORT:-3185}"
PS_PORT="${PDPP_VANA_PORT:-8420}"
OWNER_ADDRESS="${PDPP_VANA_ACCOUNT_OWNER_ADDRESS:-${PDPP_VANA_OWNER_ADDRESS:-0x1111111111111111111111111111111111111111}}"
STATE_DIR="${PDPP_VANA_ACCOUNT_STATE_DIR:-$HOME/.cache/pdpp-vana-account}"
SLOT="${PDPP_VANA_ACCOUNT_SLOT:-}"
CONTAINER="pdpp-vana-account-db-$DB_PORT"
OWNER_ID="conformance-owner"
CLIENT_ID="http://127.0.0.1:9999/client"

log() { printf '[vana-account] %s\n' "$*" >&2; }
die() {
  log "ERROR: $*"
  exit 1
}

db_url() { printf 'postgres://postgres:%s@127.0.0.1:%s/account' "$(cat "$STATE_DIR/db-password")" "$DB_PORT"; }

psql_account() {
  docker exec -i -e PGPASSWORD="$(cat "$STATE_DIR/db-password")" "$CONTAINER" \
    psql -h 127.0.0.1 -U postgres -d account -v ON_ERROR_STOP=1 -tA "$@"
}

# unity-surfaces requires Node 24 (its engines field); the host's default Node may be newer. Print the directory of a
# Node 24 binary: the one on PATH, else mise's.
node24_dir() {
  local candidate
  if command -v node >/dev/null 2>&1 && [ "$(node -p 'process.versions.node.split(".")[0]')" = 24 ]; then
    dirname "$(command -v node)"
    return 0
  fi
  if command -v mise >/dev/null 2>&1; then
    candidate="$(mise where node@24 2>/dev/null)/bin"
    if [ -x "$candidate/node" ]; then
      printf '%s\n' "$candidate"
      return 0
    fi
  fi
  return 1
}

# The environment names Account's consent path reads on main. No value is a secret.
#   DATABASE_URL, ACCOUNT_DB_DRIVER                the disposable Postgres
#   ACCOUNT_PDPP_OWNER_AUTH_HEADER_SOURCE          forward the browser's owner token (else the page refuses)
#   NEXT_PUBLIC_ACCOUNT_E2E_OWNER_SIGNER           the test signer, off without it (and off under NODE_ENV=production)
#   ACCOUNT_PDPP_PERSONAL_SERVER_URL               the server the JSON consent routes use when none is named
#   DP_RPC_URL, ACCOUNT_OWNER_REQUEST_GATEWAY_URLS the Gateway fake, which Account asks for the owner's server
#   NEXT_TELEMETRY_DISABLED
# Hydra, Privy, feature flags and CSRF settings are not read on these paths.

# GET /pdpp/authorize for a fresh pushed request, as the signed-in owner: print "<status> <redirect or empty>".
authorize_probe() {
  local token="$1" verifier challenge par request_uri
  verifier="$(openssl rand -hex 32)"
  challenge="$(printf '%s' "$verifier" | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '=')"
  par="$(curl -s --max-time 120 -X POST "http://127.0.0.1:$ACCOUNT_PORT/api/pdpp/par" -H 'content-type: application/json' -d \
    "{\"client_id\":\"$CLIENT_ID\",\"redirect_uri\":\"http://127.0.0.1:9999/cb\",\"state\":\"s1\",\"requests\":[{\"source_id\":\"src1\",\"code_challenge\":\"$challenge\",\"code_challenge_method\":\"S256\",\"authorization_details\":[{\"type\":\"https://pdpp.dev/data-access\",\"source\":{\"id\":\"src1\"},\"streams\":[{\"name\":\"posts\"}]}]}]}")"
  request_uri="$(printf '%s' "$par" | node -e 'let s="";process.stdin.on("data",c=>s+=c).on("end",()=>{try{process.stdout.write(String(JSON.parse(s).request_uri??""))}catch{}})')"
  [ -n "$request_uri" ] || die "Account refused a pushed authorization request: ${par:0:200}"
  curl -s --max-time 120 -o "$STATE_DIR/authorize.html" -w '%{http_code} %{redirect_url}' \
    -H "cookie: vana_account_session=$token" \
    -G "http://127.0.0.1:$ACCOUNT_PORT/pdpp/authorize" \
    --data-urlencode "client_id=$CLIENT_ID" --data-urlencode "request_uri=$request_uri"
}

# The directory `next dev` runs from. With a slot: a sibling of apps/account (inside the workspace, so the package
# resolution and the workspace root stay the same) holding a real copy of apps/account's entries, with `node_modules`
# linked and `.next` its own. The source must be a copy: Turbopack finds app routes by walking real directories, and
# through a linked `src` it finds none, so every route answers 404 (seen on Next.js 16.3.4).
account_app_dir() {
  local app="$1/apps/account" slot_dir entry name
  if [ -z "$SLOT" ]; then
    printf '%s\n' "$app"
    return 0
  fi
  case "$SLOT" in *[!0-9A-Za-z_-]*) die "PDPP_VANA_ACCOUNT_SLOT must be letters, digits, _ or -." ;; esac
  slot_dir="$1/apps/account-slot-$SLOT"
  mkdir -p "$slot_dir"
  for entry in "$app"/* "$app"/.[!.]*; do
    [ -e "$entry" ] || [ -L "$entry" ] || continue
    name="$(basename "$entry")"
    [ "$name" != .next ] || continue
    if [ -e "$slot_dir/$name" ] || [ -L "$slot_dir/$name" ]; then continue; fi
    if [ "$name" = node_modules ]; then ln -s "$entry" "$slot_dir/$name"; else cp -R "$entry" "$slot_dir/$name"; fi
  done
  printf '%s\n' "$slot_dir"
}

cmd_up() {
  local checkout="${PDPP_VANA_ACCOUNT_CHECKOUT:-}" node_dir app_dir
  [ -n "$checkout" ] && [ -f "$checkout/apps/account/package.json" ] ||
    die "PDPP_VANA_ACCOUNT_CHECKOUT must point at an installed unity-surfaces checkout."
  [ -d "$checkout/apps/account/src/app/api/pdpp-consent" ] && [ -d "$checkout/apps/account/src/app/pdpp/authorize" ] ||
    die "$checkout has no apps/account PDPP consent routes and /pdpp/authorize page (use a commit on main)."
  command -v docker >/dev/null || die "docker is required for the disposable Account database."
  command -v openssl >/dev/null || die "openssl is required."
  node_dir="$(node24_dir)" || die "Node 24 is required for Account (unity-surfaces engines); none found on PATH or in mise."
  mkdir -p "$STATE_DIR"
  [ -s "$STATE_DIR/db-password" ] || openssl rand -hex 16 >"$STATE_DIR/db-password"

  if ! docker inspect "$CONTAINER" >/dev/null 2>&1; then
    log "starting the disposable Account database ($CONTAINER)"
    docker run -d --name "$CONTAINER" -e POSTGRES_PASSWORD="$(cat "$STATE_DIR/db-password")" \
      -e POSTGRES_DB=account -p "127.0.0.1:$DB_PORT:5432" postgres:18 >/dev/null
  fi
  local tries=0
  until psql_account -c 'select 1' >/dev/null 2>&1; do
    tries=$((tries + 1))
    [ "$tries" -lt 60 ] || die "the Account database did not become ready."
    sleep 1
  done
  log "applying Account's migrations"
  (cd "$checkout/apps/account" && PATH="$node_dir:$PATH" DATABASE_URL="$(db_url)" node scripts/migrate-account-db.mjs >/dev/null) ||
    die "Account's migrations failed."

  # The one Gateway answer: the server under test, for any owner.
  if [ -s "$STATE_DIR/gateway.pid" ] && kill -0 "$(cat "$STATE_DIR/gateway.pid")" 2>/dev/null; then
    log "Gateway fake already running (pid $(cat "$STATE_DIR/gateway.pid"))"
  else
    setsid node "$HERE/vana-gateway-fake.mjs" "$GATEWAY_PORT" "http://127.0.0.1:$PS_PORT" "$STATE_DIR/gateway-origins" \
      >"$STATE_DIR/gateway.log" 2>&1 </dev/null &
    echo $! >"$STATE_DIR/gateway.pid"
  fi

  if [ -s "$STATE_DIR/next.pid" ] && kill -0 "$(cat "$STATE_DIR/next.pid")" 2>/dev/null; then
    log "Account already running (pid $(cat "$STATE_DIR/next.pid"))"
  else
    app_dir="$(account_app_dir "$checkout")"
    log "starting Account on 127.0.0.1:$ACCOUNT_PORT (next dev, Node $("$node_dir/node" --version), no Doppler)"
    (
      cd "$app_dir"
      PATH="$node_dir:$PATH" DATABASE_URL="$(db_url)" ACCOUNT_DB_DRIVER=postgres \
        ACCOUNT_PDPP_OWNER_AUTH_HEADER_SOURCE=owner-session NEXT_PUBLIC_ACCOUNT_E2E_OWNER_SIGNER=true \
        ACCOUNT_PDPP_PERSONAL_SERVER_URL="http://127.0.0.1:$PS_PORT" \
        DP_RPC_URL="http://127.0.0.1:$GATEWAY_PORT" ACCOUNT_OWNER_REQUEST_GATEWAY_URLS="http://127.0.0.1:$GATEWAY_PORT" \
        NEXT_TELEMETRY_DISABLED=1 \
        setsid ./node_modules/.bin/next dev -H 127.0.0.1 -p "$ACCOUNT_PORT" >"$STATE_DIR/account.log" 2>&1 </dev/null &
      echo $! >"$STATE_DIR/next.pid"
    )
  fi
  tries=0
  # Account answers 401 on its consent route for a caller with no Account session once it is serving.
  until [ "$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$ACCOUNT_PORT/api/pdpp-consent/none/review")" = 401 ]; do
    tries=$((tries + 1))
    [ "$tries" -lt 120 ] || die "Account did not serve its consent routes; see $STATE_DIR/account.log"
    sleep 1
  done

  log "opening one Account session for the synthetic owner"
  local token digest
  token="as2_$(openssl rand 32 | openssl base64 -A | tr '+/' '-_' | tr -d '=')"
  digest="$(printf '%s' "$token" | openssl dgst -sha256 -hex | awk '{print $NF}')"
  psql_account \
    -c "INSERT INTO vana_users (id) VALUES ('$OWNER_ID') ON CONFLICT DO NOTHING" \
    -c "INSERT INTO vana_linked_wallets (id, vana_user_id, provider, chain_type, address, is_primary, verified_at)
        VALUES ('vana_wallet_conformance', '$OWNER_ID', 'privy', 'evm', '$OWNER_ADDRESS', true, now())
        ON CONFLICT DO NOTHING" \
    -c "INSERT INTO vana_account_sessions (vana_user_id, expires_at, family_id, revocation_epoch, token_hash)
        VALUES ('$OWNER_ID', now() + interval '1 day', gen_random_uuid(), 0, '$digest')" >/dev/null ||
    die "the owner, wallet and session rows were not written."
  printf '%s' "$token" >"$STATE_DIR/session-token"

  log "checking that /pdpp/authorize recognises the owner (first request compiles the page)"
  local probe
  probe="$(authorize_probe "$token")" || die "the /pdpp/authorize check could not run; see $STATE_DIR/account.log"
  case "$probe" in
  200\ *) ;;
  30[1278]\ *) die "/pdpp/authorize answered ${probe%% *} and redirected the owner to ${probe#* }: Account does not recognise the session row (a redirect to /login means the session was not accepted)." ;;
  *) die "/pdpp/authorize answered ${probe%% *}; see $STATE_DIR/account.log" ;;
  esac
  open_public_tunnel
  log "ready: http://127.0.0.1:$ACCOUNT_PORT"
}

# When PDPP_VANA_ACCOUNT_TUNNEL names a tunnel program (for example cloudflared), Account is also served at a public
# https Quick Tunnel address, written to $STATE_DIR/public-url and exported by `env` as PDPP_VANA_ACCOUNT_PUBLIC_URL.
# The address changes on every run, so it is read at boot, never pinned. Off when the variable is unset.
open_public_tunnel() {
  rm -f "$STATE_DIR/public-url"
  [ -n "${PDPP_VANA_ACCOUNT_TUNNEL:-}" ] || return 0
  if [ -s "$STATE_DIR/tunnel.pid" ] && kill -0 "$(cat "$STATE_DIR/tunnel.pid")" 2>/dev/null; then
    kill -- "-$(cat "$STATE_DIR/tunnel.pid")" 2>/dev/null || true
  fi
  setsid "$PDPP_VANA_ACCOUNT_TUNNEL" tunnel --url "http://127.0.0.1:$ACCOUNT_PORT" --no-autoupdate \
    >"$STATE_DIR/tunnel.log" 2>&1 </dev/null &
  echo $! >"$STATE_DIR/tunnel.pid"
  local tries=0 url=
  while [ -z "$url" ]; do
    url="$(grep -o 'https://[a-z0-9-]*\.trycloudflare\.com' "$STATE_DIR/tunnel.log" 2>/dev/null | head -n 1 || true)"
    tries=$((tries + 1))
    [ -n "$url" ] || [ "$tries" -lt 60 ] || die "the Account tunnel gave no address; see $STATE_DIR/tunnel.log"
    [ -n "$url" ] || sleep 1
  done
  # A Quick Tunnel's name resolves a few seconds after it is printed: wait until Account answers through it.
  tries=0
  until curl -s --max-time 10 -o /dev/null -w '%{http_code}' "$url/pdpp/authorize" 2>/dev/null | grep -qv '^000$'; do
    tries=$((tries + 1))
    [ "$tries" -lt 30 ] || die "Account does not answer through the tunnel $url; see $STATE_DIR/tunnel.log"
    sleep 2
  done
  printf '%s' "$url" >"$STATE_DIR/public-url"
  log "Account is also served at $url"
}

cmd_env() {
  [ -s "$STATE_DIR/session-token" ] || die "no Account session; run \`scripts/vana-account.sh up\` first."
  printf 'export PDPP_VANA_ACCOUNT_URL=%q\n' "http://127.0.0.1:$ACCOUNT_PORT"
  printf 'export PDPP_VANA_ACCOUNT_SESSION=%q\n' "$(cat "$STATE_DIR/session-token")"
  printf 'export PDPP_VANA_GATEWAY_ORIGINS_FILE=%q\n' "$STATE_DIR/gateway-origins"
  [ ! -s "$STATE_DIR/public-url" ] || printf 'export PDPP_VANA_ACCOUNT_PUBLIC_URL=%q\n' "$(cat "$STATE_DIR/public-url")"
}

cmd_stop() {
  # Each leads its own process group (setsid); only groups this script started are touched.
  local name
  for name in next gateway tunnel; do
    if [ -s "$STATE_DIR/$name.pid" ]; then
      kill -- "-$(cat "$STATE_DIR/$name.pid")" 2>/dev/null || true
      rm -f "$STATE_DIR/$name.pid"
    fi
  done
  # The slot's directory holds copies, one link (node_modules) and its own .next; rm -rf removes a link, not its target.
  if [ -n "$SLOT" ] && [ -n "${PDPP_VANA_ACCOUNT_CHECKOUT:-}" ] && [ -d "$PDPP_VANA_ACCOUNT_CHECKOUT/apps/account-slot-$SLOT" ]; then
    rm -rf "$PDPP_VANA_ACCOUNT_CHECKOUT/apps/account-slot-$SLOT"
  fi
  docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
  rm -f "$STATE_DIR/session-token" "$STATE_DIR/gateway-origins" "$STATE_DIR/public-url"
  log "stopped"
}

case "${1:-}" in
up) cmd_up ;;
env) cmd_env ;;
stop) cmd_stop ;;
node-dir) node24_dir || die "Node 24 is required for Account (unity-surfaces engines); none found on PATH or in mise." ;;
*) die "usage: scripts/vana-account.sh up|env|stop|node-dir" ;;
esac
