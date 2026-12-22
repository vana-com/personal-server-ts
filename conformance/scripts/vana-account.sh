#!/usr/bin/env bash
# Copyright The PDP-Connect Contributors
# SPDX-License-Identifier: Apache-2.0
#
# Bring up Vana Account as the owner consent surface in front of a running
# Vana Personal Server (scripts/vana-target.sh), and tear it down.
# conformance/v3/launch runs both; the steps below are what it does.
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
#   PDPP_VANA_ACCOUNT_SLOT          set when several Accounts run from one checkout: `next dev`
#                                   then runs from apps/account-slot-<SLOT>, a copy of apps/account's files (node_modules
#                                   linked) with its own .next, so two servers do not share one `.next`
#   PDPP_VANA_ACCOUNT_NEXT_DIR      optional, with a slot: a directory on tmpfs (for example /dev/shm). The slot's `.next`
#                                   then lives in <dir>/pdpp-account-next-<SLOT> and is linked in; `stop` removes it. Turbopack
#                                   writes about 1.6 GB per slot there (measured on the offload VMs); on a network disk that
#                                   is the largest writer of a full run. Unset: `.next` stays on the checkout's disk.
#
# Subcommands: up, env, stop, node-dir (prints the directory of a Node 24 binary), fetch (fetches and installs Account at
# suite.env's ACCOUNT_COMMIT once into ~/.cache/pdpp-conformance, or $PDPP_SUITE_CACHE, and prints the folder).
# Each fetched seed is ~7.4 GB, so the cache prunes itself: `up` holds a shared flock on <seed>.lock for the life of
# the Account process tree, and `fetch` deletes older seeds (keeping the newest two plus the current commit) whose
# lock is free, so a seed a running Account is using is never removed.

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

# shellcheck source=account-session.sh
. "$(dirname "${BASH_SOURCE[0]}")/account-session.sh"

log() { printf '[vana-account] %s %s\n' "$(date -u +%T)" "$*" >&2; }

# Name the start step that runs now, in fixed words only, for a caller that gave a file (VANA_CONFORMANCE_STAGE_FILE).
# A start that ends or runs out of time is then reported with its step, without the private log.
stage() {
  [ -z "${VANA_CONFORMANCE_STAGE_FILE:-}" ] || printf '%s %s\n' "$(date -u +%T)" "$1" >>"$VANA_CONFORMANCE_STAGE_FILE" || true
}
die() {
  log "ERROR: $*"
  exit 1
}

db_url() { printf 'postgres://postgres:%s@127.0.0.1:%s/account' "$(cat "$STATE_DIR/db-password")" "$DB_PORT"; }

psql_account() {
  timeout 30 docker exec -i -e PGPASSWORD="$(cat "$STATE_DIR/db-password")" "$CONTAINER" \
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
#   NEXT_PUBLIC_ACCOUNT_E2E_OWNER_ADDRESS          the owner address a standard injected wallet (the suite's) signs for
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
    "{\"client_id\":\"$CLIENT_ID\",\"redirect_uri\":\"http://127.0.0.1:9999/cb\",\"state\":\"s1\",\"requests\":[{\"source_id\":\"src1\",\"code_challenge\":\"$challenge\",\"code_challenge_method\":\"S256\",\"authorization_details\":[{\"type\":\"https://pdpp.dev/data-access\",\"source\":{\"id\":\"src1\"},\"purpose_code\":\"https://pdpp.dev/purpose/personalization\",\"access_mode\":\"single_use\",\"streams\":[{\"name\":\"posts\",\"fields\":[\"*\"]}]}]}]}")"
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
# The slot is rebuilt from scratch when its source is not the checkout now asked for: a directory left or copied in
# from another checkout would keep a `node_modules` link into that checkout (Turbopack then refuses it: "points out
# of the filesystem root") and stale source copies from another commit. A restart of the same instance (the suite
# crashed the product and starts it again) keeps the slot and its `.next`: the marker names the checkout and commit
# the copies came from, and the link must still point at that checkout's `node_modules`. Rebuilding the slot and
# recompiling every route on every restart made a case that crashes the product at several kill points spend its
# whole time limit on Account's cold start. One slot number has one user at a time (the host's per-slot lock), and
# the teardown in cmd_stop still removes the whole directory.
account_app_dir() {
  local app="$1/apps/account" slot_dir entry name source_id
  if [ -z "$SLOT" ]; then
    printf '%s\n' "$app"
    return 0
  fi
  case "$SLOT" in *[!0-9A-Za-z_-]*) die "PDPP_VANA_ACCOUNT_SLOT must be letters, digits, _ or -." ;; esac
  slot_dir="$1/apps/account-slot-$SLOT"
  # The commit and the checkout's local changes: a slot copied from changed files is never reused as that commit's.
  source_id="$1 $(git -C "$1" rev-parse HEAD 2>/dev/null || cksum "$app/package.json" | cut -d' ' -f1)"
  source_id="$source_id $({ git -C "$1" status --porcelain --untracked-files=no; git -C "$1" status --porcelain --untracked-files=all -- apps/account; } 2>/dev/null | cksum | cut -d' ' -f1)"
  if [ -f "$slot_dir/.pdpp-slot-source" ] && [ "$(cat -- "$slot_dir/.pdpp-slot-source")" = "$source_id" ] &&
    [ "$(readlink -- "$slot_dir/node_modules" 2>/dev/null)" = "$app/node_modules" ] && [ -f "$slot_dir/package.json" ]; then
    log "reusing Account's slot $SLOT and its compiled routes"
    printf '%s\n' "$slot_dir"
    return 0
  fi
  rm -rf "$slot_dir"
  mkdir -p "$slot_dir"
  for entry in "$app"/* "$app"/.[!.]*; do
    [ -e "$entry" ] || [ -L "$entry" ] || continue
    name="$(basename "$entry")"
    [ "$name" != .next ] || continue
    if [ "$name" = node_modules ]; then ln -s "$entry" "$slot_dir/$name"; else cp -R "$entry" "$slot_dir/$name"; fi
  done
  if [ -n "${PDPP_VANA_ACCOUNT_NEXT_DIR:-}" ] && [ ! -e "$slot_dir/.next" ] && [ ! -L "$slot_dir/.next" ]; then
    [ -d "$PDPP_VANA_ACCOUNT_NEXT_DIR" ] || die "PDPP_VANA_ACCOUNT_NEXT_DIR must be an existing directory."
    mkdir -p "$PDPP_VANA_ACCOUNT_NEXT_DIR/pdpp-account-next-$SLOT"
    ln -s "$PDPP_VANA_ACCOUNT_NEXT_DIR/pdpp-account-next-$SLOT" "$slot_dir/.next"
  fi
  # Last, so an interrupted copy is never mistaken for a complete slot.
  printf '%s' "$source_id" > "$slot_dir/.pdpp-slot-source"
  printf '%s\n' "$slot_dir"
}

# --- Seed-cache pruning -----------------------------------------------------
# `fetch` installs Account into <cache>/unity-surfaces-<ACCOUNT_COMMIT> and
# marks it complete with a sibling <seed>.ready file. Seeds are ~7.4 GB and
# nothing removed old ones, so the cache grew without bound on every host.
# The lock protocol: `up` takes a SHARED flock on <seed>.lock (below), and
# `fetch` prunes a seed only while holding that lock EXCLUSIVELY, so a seed
# in use by a running Account is kept and an unused one needs no coordination
# beyond the lock itself.

# Hold a shared lock on <seed>.lock when the checkout is a fetched seed
# (basename exactly unity-surfaces-<40 hex>); a plain dev checkout is never
# pruned and needs no lock. The fd is opened in this shell before anything
# long-lived starts, so every child inherits it -- including the setsid'd
# `next dev` tree -- and the shared lock therefore lives exactly as long as
# the Account process tree does, with no holder process to babysit. (The
# Gateway fake inherits it too; `stop` kills both, and keeping a seed while
# either lives is the safe side.)
hold_seed_lock() {
  local checkout="$1" base
  base="$(basename "$checkout")"
  [[ "$base" =~ ^unity-surfaces-[0-9a-f]{40}$ ]] || return 0
  command -v flock >/dev/null 2>&1 || { log "flock not found; seed $base runs unlocked and fetch will not prune it while in use"; return 0; }
  exec 9>"$checkout.lock"
  flock -s 9
}

# Seconds since the epoch for a file's mtime (GNU stat, then BSD/macOS stat).
mtime_epoch() { stat -c %Y "$1" 2>/dev/null || stat -f %m "$1" 2>/dev/null || printf '0\n'; }

# Delete one seed while holding its lock exclusively. $1 = seed dir (already
# matched against unity-surfaces-<40 hex> by the caller), $2 = why.
# Returns 0 when deleted, 1 when kept because the lock is held.
prune_one_seed() {
  local seed="$1" why="$2" freed_kb
  (
    flock -n -x 9 || exit 1
    freed_kb="$(du -sk "$seed" 2>/dev/null | cut -f1)"
    # .ready goes first, so no reader sees it over a half-deleted seed. The lock file stays: a fetch may already wait on
    # this inode, and a new one opened under the same name would let a second fetch install beside it.
    rm -f -- "$seed.ready"
    rm -rf -- "$seed"
    log "pruned seed $(basename "$seed") ($why), freed ${freed_kb:-?} KiB"
  ) 9>"$seed.lock"
}

# Prune the seed cache in $1, keeping the current commit $2. Keeps the newest
# two complete seeds by .ready mtime plus the current commit; deletes every
# other complete seed whose lock is free, and any incomplete seed (no .ready,
# e.g. a crashed fetch) older than 6 hours whose lock is free. Only names
# matching unity-surfaces-[0-9a-f]{40} exactly are ever touched, via literal
# quoted paths built from that match.
prune_seed_cache() {
  local cache_dir="$1" current="$2" seed base sha now
  command -v flock >/dev/null 2>&1 || { log "flock not found; skipping seed-cache prune"; return 0; }
  now="$(date +%s)"
  # Complete seeds, newest .ready first: "<mtime> <sha>" lines.
  # Kept commits as a space-padded list, not an associative array: macOS ships bash 3.2.
  local -a ready_lines=()
  local keep=" $current "
  for seed in "$cache_dir"/unity-surfaces-*; do
    [ -d "$seed" ] && [ ! -L "$seed" ] || continue
    base="$(basename "$seed")"
    [[ "$base" =~ ^unity-surfaces-([0-9a-f]{40})$ ]] || continue
    sha="${BASH_REMATCH[1]}"
    if [ -e "$seed.ready" ]; then
      ready_lines+=("$(mtime_epoch "$seed.ready") $sha")
    fi
  done
  if [ "${#ready_lines[@]}" -gt 0 ]; then
    local kept=0 line
    while IFS= read -r line; do
      [ "$kept" -lt 2 ] || break
      keep="$keep${line##* } "
      kept=$((kept + 1))
    done <<EOF
$(printf '%s\n' "${ready_lines[@]}" | sort -rn)
EOF
  fi
  for seed in "$cache_dir"/unity-surfaces-*; do
    [ -d "$seed" ] && [ ! -L "$seed" ] || continue
    base="$(basename "$seed")"
    [[ "$base" =~ ^unity-surfaces-([0-9a-f]{40})$ ]] || continue
    sha="${BASH_REMATCH[1]}"
    if [ -e "$seed.ready" ]; then
      [[ "$keep" == *" $sha "* ]] && continue
      prune_one_seed "$seed" "superseded" ||
        log "keeping seed $base: in use by a running Account (lock held)"
    elif [ "$sha" != "$current" ] && [ $((now - $(mtime_epoch "$seed"))) -gt 21600 ]; then
      prune_one_seed "$seed" "incomplete, older than 6 hours" ||
        log "keeping incomplete seed $base: lock held"
    fi
  done
}

# Start `next dev` from $1 with the Node in $2, in its own process group, and record it in next.pid.
start_account() {
  log "starting Account on 127.0.0.1:$ACCOUNT_PORT (next dev, Node $("$2/node" --version), no Doppler)"
  (
    cd "$1"
    PATH="$2:$PATH" DATABASE_URL="$(db_url)" ACCOUNT_DB_DRIVER=postgres \
      ACCOUNT_PDPP_OWNER_AUTH_HEADER_SOURCE=owner-session NEXT_PUBLIC_ACCOUNT_E2E_OWNER_SIGNER=true \
      NEXT_PUBLIC_ACCOUNT_E2E_OWNER_ADDRESS="$OWNER_ADDRESS" \
      PDPP_OWNER_GRANT_SOURCE_IDS="https://registry.pdpp.dev/connectors/conformance-notes,https://pdpp-conformance.invalid/source/seed,https://pdpp-conformance.invalid/source/selection" \
      ACCOUNT_PDPP_PERSONAL_SERVER_URL="http://127.0.0.1:$PS_PORT" \
      DP_RPC_URL="http://127.0.0.1:$GATEWAY_PORT" ACCOUNT_OWNER_REQUEST_GATEWAY_URLS="http://127.0.0.1:$GATEWAY_PORT" \
      NEXT_TELEMETRY_DISABLED=1 \
      setsid ./node_modules/.bin/next dev -H 127.0.0.1 -p "$ACCOUNT_PORT" >"$STATE_DIR/account.log" 2>&1 </dev/null &
    echo $! >"$STATE_DIR/next.pid"
  )
}

# Account answers 401 on its consent route for a caller with no Account session once it is serving. Wait at most $1
# seconds, and not at all for a process that ended. A server that answers 404 there five times in a row is up and does not
# know its own route: a hard kill damaged the kept route list, and `next dev` never repairs it. Every request has its own
# limit: a server that accepts a connection and never answers would otherwise hold the start for ever. A cold `next dev` compiles the route on its first request;
# with several shards starting on one machine at once that took over 120 s, so a first cold wait is 240 s. A server that
# has not served by then is stopped and started once more from nothing, with 420 s: a stuck first compile does not end
# by waiting. Both fit the kit's start budget (timings.startSeconds).
account_serves() {
  local until=$((SECONDS + $1)) left code missing=0
  while left=$((until - SECONDS)) && [ "$left" -gt 0 ]; do
    code="$(curl -s --max-time "$left" -o /dev/null -w '%{http_code}' "http://127.0.0.1:$ACCOUNT_PORT/api/pdpp-consent/none/review")" || true
    [ "$code" != 401 ] || return 0
    [ "$code" = 404 ] && missing=$((missing + 1)) || missing=0
    [ "$missing" -lt 5 ] || { log "Account answers, but its kept route list lost the consent routes"; return 1; }
    kill -0 "$(cat "$STATE_DIR/next.pid")" 2>/dev/null || { log "Account's process ended before it served"; return 1; }
    sleep 1
  done
  log "Account did not serve its consent routes in $1 s"
  { date -u +%T; free -m; ps -eo pid,ppid,pgid,stat,etimes,time,rss,args --sort=-time | cut -c1-150 | head -15; tail -n 25 "$STATE_DIR/account.log"; } >&2 2>&1 || true
  return 1
}

# End one process group this script started: asked first, then forced after 5 s.
stop_group() {
  local i
  kill -- "-$1" 2>/dev/null || return 0
  for ((i = 0; i < 50; i++)); do kill -0 -- "-$1" 2>/dev/null || return 0; sleep 0.1; done
  kill -KILL -- "-$1" 2>/dev/null || true
}

# Empty the kept routes in $1. `next dev` can still remove a file of its own while this runs, and `find -delete` reports
# that as an error, so a pass that met one is made again.
drop_kept_routes() {
  local i
  for ((i = 0; i < 25; i++)); do
    find "$1/" -mindepth 1 -delete 2>/dev/null || true
    [ -n "$(ls -A "$1/" 2>/dev/null)" ] || return 0
    sleep 0.2
  done
  die "could not empty Account's kept routes in $1"
}

cmd_up() {
  local checkout="${PDPP_VANA_ACCOUNT_CHECKOUT:-}" node_dir app_dir serve_limit=240
  [ -n "$checkout" ] && [ -f "$checkout/apps/account/package.json" ] ||
    die "PDPP_VANA_ACCOUNT_CHECKOUT must point at an installed unity-surfaces checkout."
  [ -d "$checkout/apps/account/src/app/api/pdpp-consent" ] && [ -d "$checkout/apps/account/src/app/pdpp/authorize" ] ||
    die "$checkout has no apps/account PDPP consent routes and /pdpp/authorize page (use a commit on main)."
  hold_seed_lock "$checkout"
  command -v docker >/dev/null || die "docker is required for the disposable Account database."
  command -v openssl >/dev/null || die "openssl is required."
  node_dir="$(node24_dir)" || die "Node 24 is required for Account (unity-surfaces engines); none found on PATH or in mise."
  mkdir -p "$STATE_DIR"
  [ -s "$STATE_DIR/db-password" ] || openssl rand -hex 16 >"$STATE_DIR/db-password"

  stage "Account database"
  if ! timeout 30 docker inspect "$CONTAINER" >/dev/null 2>&1; then
    log "starting the disposable Account database ($CONTAINER)"
    # The image comes over the network: one stalled download is dropped and made again.
    timeout 30 docker image inspect postgres:18 >/dev/null 2>&1 || timeout 120 docker pull -q postgres:18 >/dev/null ||
      timeout 120 docker pull -q postgres:18 >/dev/null || die "the Account database's image (postgres:18) could not be downloaded."
    timeout 60 docker run -d --name "$CONTAINER" -e POSTGRES_PASSWORD="$(cat "$STATE_DIR/db-password")" \
      -e POSTGRES_DB=account -p "127.0.0.1:$DB_PORT:5432" postgres:18 >/dev/null
  fi
  local tries=0
  until psql_account -c 'select 1' >/dev/null 2>&1; do
    tries=$((tries + 1))
    [ "$tries" -lt 60 ] || die "the Account database did not become ready."
    sleep 1
  done
  stage "Account migrations"
  log "applying Account's migrations"
  (cd "$checkout/apps/account" && PATH="$node_dir:$PATH" DATABASE_URL="$(db_url)" timeout 120 node scripts/migrate-account-db.mjs >/dev/null) ||
    die "Account's migrations failed."

  stage "Gateway stand-in"
  # The one Gateway answer: the server under test, for any owner.
  if [ -s "$STATE_DIR/gateway.pid" ] && kill -0 "$(cat "$STATE_DIR/gateway.pid")" 2>/dev/null; then
    log "Gateway fake already running (pid $(cat "$STATE_DIR/gateway.pid"))"
  else
    # The fake must be listening before Account starts: Account is given this port, and with no answer every owner
    # page says "Approval unavailable". A port another process took (EADDRINUSE) is replaced by a fresh one.
    local try gw_ready=""
    for try in 1 2 3; do
      setsid node "$HERE/vana-gateway-fake.mjs" "$GATEWAY_PORT" "http://127.0.0.1:$PS_PORT" "$STATE_DIR/gateway-origins" \
        >"$STATE_DIR/gateway.log" 2>&1 </dev/null &
      echo $! >"$STATE_DIR/gateway.pid"
      for _ in $(seq 1 50); do
        if curl -fsS --max-time 5 -o /dev/null "http://127.0.0.1:$GATEWAY_PORT/v1/servers?owner=0x0000000000000000000000000000000000000000" 2>/dev/null; then gw_ready=1; break; fi
        kill -0 "$(cat "$STATE_DIR/gateway.pid")" 2>/dev/null || break
        sleep 0.2
      done
      [ -n "$gw_ready" ] && break
      kill "$(cat "$STATE_DIR/gateway.pid")" 2>/dev/null || true
      log "Gateway fake did not answer on $GATEWAY_PORT (try $try): $(tail -n 1 "$STATE_DIR/gateway.log" 2>/dev/null)"
      GATEWAY_PORT="$(node -e 'const s=require("node:net").createServer();s.listen(0,"127.0.0.1",()=>{process.stdout.write(String(s.address().port));s.close()})')"
    done
    [ -n "$gw_ready" ] || die "the Gateway fake never answered; see $STATE_DIR/gateway.log"
  fi

  # Account reads the owner's wallet address and the Personal Server's address when it starts. A Personal Server started
  # again on a new store has a new owner, so an Account left running for the old one asks the page for a wallet the
  # suite's signer does not hold ("the page asked for an account that is not the signer's"): that Account is stopped
  # here and started again below (its compiled routes stay in the slot).
  if [ -s "$STATE_DIR/next.pid" ] && kill -0 "$(cat "$STATE_DIR/next.pid")" 2>/dev/null &&
    [ "$(cat "$STATE_DIR/next.owner" 2>/dev/null)" != "$OWNER_ADDRESS $PS_PORT" ]; then
    log "Account was started for another owner or Personal Server; starting it again"
    kill -- "-$(cat "$STATE_DIR/next.pid")" 2>/dev/null || true
    rm -f "$STATE_DIR/next.pid"
    sleep 2
  fi
  if [ -s "$STATE_DIR/next.pid" ] && kill -0 "$(cat "$STATE_DIR/next.pid")" 2>/dev/null; then
    log "Account already running (pid $(cat "$STATE_DIR/next.pid"))"
    app_dir="$checkout/apps/account-slot-$SLOT"
    [ -z "$SLOT" ] || serve_limit=90
  else
    printf '%s %s' "$OWNER_ADDRESS" "$PS_PORT" >"$STATE_DIR/next.owner"
    app_dir="$(account_app_dir "$checkout")"
    # A slot that kept its compiled routes serves in seconds. One the suite crashed can keep a cache or a lock that stops
    # the next start, so a start on kept routes gets a short wait and then one clean start.
    [ -z "$SLOT" ] || [ -z "$(ls -A "$app_dir/.next/" 2>/dev/null)" ] || serve_limit=90
    start_account "$app_dir" "$node_dir"
  fi
  stage "Account first page"
  if ! account_serves "$serve_limit"; then
    # Without a slot the compiled routes are the checkout's own; they are not this script's to empty.
    [ -n "$SLOT" ] || die "Account did not serve its consent routes; see $STATE_DIR/account.log"
    stage "Account first page, second start"
    log "Account did not serve in $serve_limit s; starting it once more without its compiled routes"
    stop_group "$(cat "$STATE_DIR/next.pid")"
    drop_kept_routes "$app_dir/.next"
    start_account "$app_dir" "$node_dir"
    account_serves 420 || die "Account did not serve its consent routes after a clean start; see $STATE_DIR/account.log"
  fi

  stage "Account sessions"
  log "opening one Account session for the synthetic owner"
  local token digest
  session_seed "$STATE_DIR/session-seed"
  token="$(session_token "$STATE_DIR/session-seed" 1)"
  digest="$(printf '%s' "$token" | openssl dgst -sha256 -hex | awk '{print $NF}')"
  psql_account \
    -c "INSERT INTO vana_users (id) VALUES ('$OWNER_ID') ON CONFLICT DO NOTHING" \
    -c "INSERT INTO vana_linked_wallets (id, vana_user_id, provider, chain_type, address, is_primary, verified_at)
        VALUES ('vana_wallet_conformance', '$OWNER_ID', 'privy', 'evm', '$OWNER_ADDRESS', true, now())
        ON CONFLICT (id) DO UPDATE SET address = EXCLUDED.address" \
    -c "INSERT INTO vana_account_sessions (vana_user_id, expires_at, family_id, revocation_epoch, token_hash)
        VALUES ('$OWNER_ID', now() + interval '1 day', gen_random_uuid(), 0, '$digest')
        ON CONFLICT DO NOTHING" >/dev/null ||
    die "the owner, wallet and session rows were not written."
  printf '%s' "$token" >"$STATE_DIR/session-token"

  # A second owner, signed in to the same Account: their own wallet, user row and session, written as a sign-in leaves them.
  # Account serves many owners, each with a Personal Server of their own; a case that needs a different owner (a grant of
  # someone else's) starts that owner's server beside the first and opens its grants through Account with this session.
  log "opening one Account session for a second synthetic owner"
  local key2 address2 token2 digest2
  [ -s "$STATE_DIR/owner2-key" ] || printf '0x%s' "$(openssl rand -hex 32)" >"$STATE_DIR/owner2-key"
  key2="$(cat "$STATE_DIR/owner2-key")"
  address2="$(owner_address_of "$key2")"
  [[ "$address2" =~ ^0x[0-9a-f]{40}$ ]] || die "could not derive the second owner's wallet address."
  token2="$(session_token "$STATE_DIR/session-seed" 2)"
  digest2="$(printf '%s' "$token2" | openssl dgst -sha256 -hex | awk '{print $NF}')"
  psql_account \
    -c "INSERT INTO vana_users (id) VALUES ('${OWNER_ID}-2') ON CONFLICT DO NOTHING" \
    -c "INSERT INTO vana_linked_wallets (id, vana_user_id, provider, chain_type, address, is_primary, verified_at)
        VALUES ('vana_wallet_conformance_2', '${OWNER_ID}-2', 'privy', 'evm', '$address2', true, now())
        ON CONFLICT DO NOTHING" \
    -c "INSERT INTO vana_account_sessions (vana_user_id, expires_at, family_id, revocation_epoch, token_hash)
        VALUES ('${OWNER_ID}-2', now() + interval '1 day', gen_random_uuid(), 0, '$digest2')
        ON CONFLICT DO NOTHING" >/dev/null ||
    die "the second owner, wallet and session rows were not written."
  printf '%s' "$token2" >"$STATE_DIR/session-token-2"

  stage "Account pages"
  log "checking that /pdpp/authorize recognises the owner (first request compiles the page)"
  local probe
  probe="$(authorize_probe "$token")" || die "the /pdpp/authorize check could not run; see $STATE_DIR/account.log"
  case "$probe" in
  200\ *) ;;
  30[1278]\ *) die "/pdpp/authorize answered ${probe%% *} and redirected the owner to ${probe#* }: Account does not recognise the session row (a redirect to /login means the session was not accepted)." ;;
  *) die "/pdpp/authorize answered ${probe%% *}; see $STATE_DIR/account.log" ;;
  esac
  # The owner's grants screen (also the decommission, narrowing and erasure choices: one page): the first screen a case
  # presses on. The consent review page is the /pdpp/authorize page compiled just above.
  log "warming Account's grants page (first request compiles it and its scripts)"
  warm_page /apps "$token"
  warm_routes
  log "ready: http://127.0.0.1:$ACCOUNT_PORT"
}

# Compile each Account route a press or page calls on first use (the review read, approve, deny, the pushed-request hand-off, the grants actions).
# `next dev` compiles a route on its first request, which can take longer than a page waits after a press. Each request
# carries no session, so Account refuses it (401 or 400) and nothing is stored; only the compile is wanted.
warm_routes() {
  local route started=$SECONDS pids=()
  # All at once, and never a stop: a route not yet compiled here is compiled on its first use, as before.
  for route in /api/pdpp-consent/none/approve /api/pdpp-consent/none/deny /api/pdpp/par/session /api/pdpp/par/complete \
    /api/pdpp/continue /api/pdpp-grants /api/pdpp-grants/affected /api/pdpp-grants/end /api/pdpp-grants/erasure \
    /api/pdpp-grants/decommission /api/pdpp-recovery/none/review /api/pdpp-recovery/none/approve /api/pdpp-recovery/none/deny; do
    curl -s --max-time 120 -o /dev/null -X POST -H 'content-type: application/json' -d '{}' "http://127.0.0.1:$ACCOUNT_PORT$route" &
    pids+=("$!")
  done
  # The review read is a GET: the consent page calls it as soon as it opens, within the page's own wait.
  curl -s --max-time 120 -o /dev/null "http://127.0.0.1:$ACCOUNT_PORT/api/pdpp-consent/none/review" &
  pids+=("$!")
  # Only the requests: a bare `wait` would also wait for the Gateway fake this shell started, which never exits.
  wait "${pids[@]}" || true
  log "warmed Account's routes in $((SECONDS - started)) s"
}

# Load an owner page once, as the signed-in owner, and every script and style sheet its HTML names, so `next dev` has
# compiled them before the first case opens the page. Without this the first case that opens the grants screen in a shard
# pays the compile (10 to 19 s, and 43 to 77 s with five shards compiling at once), and a press on the page's Add button
# before its script has taken over is lost. Loads pages only: it signs nothing in and changes no stored state. The limit
# is 180 s for each request; a page that does not load is a setup stop for the shard, never a case result.
warm_page() {
  local path="$1" token="$2" html="$STATE_DIR/warm-page.html" started=$SECONDS status asset count=0 assets
  status="$(curl -s --max-time 180 -o "$html" -w '%{http_code}' -H "cookie: vana_account_session=$token" \
    "http://127.0.0.1:$ACCOUNT_PORT$path")" || die "Account's $path page did not finish loading in 180 s during warm-up; see $STATE_DIR/account.log"
  [ "$status" = 200 ] || die "Account's $path page answered $status during warm-up (expected 200); see $STATE_DIR/account.log"
  assets="$(grep -oE '/_next/static/[^"\\ <>]+\.(js|css)' "$html" | sort -u || true)"
  for asset in $assets; do
    curl -s -f --max-time 180 -o /dev/null "http://127.0.0.1:$ACCOUNT_PORT$asset" ||
      die "Account's $path page did not finish loading in 180 s during warm-up (its file $asset did not load); see $STATE_DIR/account.log"
    count=$((count + 1))
  done
  log "warmed $path in $((SECONDS - started)) s ($count scripts and styles)"
}

# The address of a wallet key, from node's own secp256k1 and keccak-256, as vana-target.sh derives the first owner's.
owner_address_of() {
  (cd / && PDPP_KEY="$1" node --input-type=module -e '
    import { createECDH, createHash } from "node:crypto";
    const key = process.env.PDPP_KEY ?? "";
    if (!/^0x[0-9a-fA-F]{64}$/.test(key)) process.exit(0);
    const ecdh = createECDH("secp256k1");
    ecdh.setPrivateKey(Buffer.from(key.slice(2), "hex"));
    const publicKey = ecdh.getPublicKey(null, "uncompressed").subarray(1);
    process.stdout.write("0x" + createHash("keccak-256").update(publicKey).digest("hex").slice(-40));
  ' 2>/dev/null) || true
}

cmd_env() {
  [ -s "$STATE_DIR/session-token" ] || die "no Account session; run \`scripts/vana-account.sh up\` first."
  # Account's origin: the server's metadata, the client and the owner's page all use this one origin. The full kit
  # names it `localhost`; PDPP_VANA_ACCOUNT_HOST=127.0.0.1 names it as the slimmed kit's suite reaches it.
  printf 'export PDPP_VANA_ACCOUNT_URL=%q\n' "http://${PDPP_VANA_ACCOUNT_HOST:-localhost}:$ACCOUNT_PORT"
  printf 'export PDPP_VANA_ACCOUNT_SESSION=%q\n' "$(cat "$STATE_DIR/session-token")"
  printf 'export PDPP_VANA_GATEWAY_ORIGINS_FILE=%q\n' "$STATE_DIR/gateway-origins"
  # The second owner (see cmd_up), when this Account was started with one: their session, wallet key and the
  # wallet address derived from that key, as the first owner's address is derived in vana-target.sh.
  if [ -s "$STATE_DIR/session-token-2" ] && [ -s "$STATE_DIR/owner2-key" ]; then
    printf 'export PDPP_VANA_ACCOUNT_SESSION2=%q\n' "$(cat "$STATE_DIR/session-token-2")"
    printf 'export PDPP_VANA_OWNER2_KEY=%q\n' "$(cat "$STATE_DIR/owner2-key")"
    local address2
    address2="$(owner_address_of "$(cat "$STATE_DIR/owner2-key")")"
    if [[ "$address2" =~ ^0x[0-9a-f]{40}$ ]]; then
      printf 'export PDPP_VANA_OWNER2_ADDRESS=%q\n' "$address2"
    fi
  fi
}

# Remove a folder a stopping process may still write into (next writes .next/dev/_events_*.json as it exits): one retry,
# and a failure is reported, never fatal, so the rest of the stop still runs.
remove_dir() {
  rm -rf -- "$1" 2>/dev/null || { sleep 1; rm -rf -- "$1"; } || log "WARN: could not remove $1"
}

cmd_stop() {
  # Each leads its own process group (setsid); only groups this script started are touched.
  local name pgid groups=() i
  for name in next gateway; do
    if [ -s "$STATE_DIR/$name.pid" ]; then
      pgid="$(cat "$STATE_DIR/$name.pid")"
      kill -- "-$pgid" 2>/dev/null && groups+=("$pgid")
      rm -f "$STATE_DIR/$name.pid"
    fi
  done
  # The database goes first: it needs none of the folders below, and a run's cleanup counts its port as still bound.
  docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
  # Wait (at most 10 s) for the groups to end before removing what they write into.
  for ((i = 0; i < 100 && ${#groups[@]} > 0; i++)); do
    for pgid in "${groups[@]}"; do kill -0 -- "-$pgid" 2>/dev/null && break; pgid=""; done
    [ -n "$pgid" ] || break
    sleep 0.1
  done
  # The slot's directory holds copies, one link (node_modules) and its own .next; rm -rf removes a link, not its target.
  if [ -n "$SLOT" ] && [ -n "${PDPP_VANA_ACCOUNT_CHECKOUT:-}" ] && [ -d "$PDPP_VANA_ACCOUNT_CHECKOUT/apps/account-slot-$SLOT" ]; then
    remove_dir "$PDPP_VANA_ACCOUNT_CHECKOUT/apps/account-slot-$SLOT"
  fi
  if [ -n "$SLOT" ] && [ -n "${PDPP_VANA_ACCOUNT_NEXT_DIR:-}" ]; then
    remove_dir "${PDPP_VANA_ACCOUNT_NEXT_DIR:?}/pdpp-account-next-$SLOT"
  fi
  # In a run's own state folder (PDPP_VANA_ACCOUNT_STATE_DIR) the seed and the second owner's key stay, so a restart of the
  # product gives the browser's cookie the same session again; the folder goes with the run. Elsewhere nothing is kept.
  rm -f "$STATE_DIR/session-token" "$STATE_DIR/session-token-2" "$STATE_DIR/gateway-origins"
  [ -n "${PDPP_VANA_ACCOUNT_STATE_DIR:-}" ] || rm -f "$STATE_DIR/session-seed" "$STATE_DIR/owner2-key"
  log "stopped"
}

case "${1:-}" in
up) cmd_up ;;
env) cmd_env ;;
stop) cmd_stop ;;
fetch)
  . "$HERE/../suite.env"
  root="${PDPP_SUITE_CACHE:-$HOME/.cache/pdpp-conformance}/unity-surfaces-$ACCOUNT_COMMIT"
  # One install per seed at a time: two runs that start together on a cold cache must not delete and reinstall a seed
  # the other has just marked ready (`launch prepare` names Account only for a ready seed). A fetch that finds the seed
  # ready while it waits uses it and takes no lock, so it never waits behind a running Account's shared lock.
  fetch_locked=""
  if [ ! -e "$root.ready" ]; then
    mkdir -p "$(dirname "$root")"
    if command -v flock >/dev/null 2>&1; then
      exec 8>"$root.lock"
      while [ ! -e "$root.ready" ]; do
        if flock -x -w 5 8; then fetch_locked=1; break; fi
      done
    else
      fetch_locked=1
    fi
  fi
  if [ -n "$fetch_locked" ] && [ ! -e "$root.ready" ]; then
    rm -rf "$root"
    git init -q "$root"
    git -C "$root" fetch -q --depth 1 "$ACCOUNT_REPO" "$ACCOUNT_COMMIT"
    git -C "$root" -c advice.detachedHead=false checkout -q FETCH_HEAD
    [ "$(git -C "$root" rev-parse HEAD)" = "$ACCOUNT_COMMIT" ] || die "fetched the wrong commit"
    # Account and the workspace packages it builds on; not the other apps.
    (cd "$root" && PATH="$(node24_dir || die "Node 24 is required for Account"):$PATH" corepack pnpm install --frozen-lockfile --prefer-offline --filter '@opendatalabs/account...' >&2)
    : > "$root.ready"
  fi
  [ -z "$fetch_locked" ] || exec 8>&-
  prune_seed_cache "$(dirname "$root")" "$ACCOUNT_COMMIT"
  printf '%s\n' "$root"
  ;;
node-dir) node24_dir || die "Node 24 is required for Account (unity-surfaces engines); none found on PATH or in mise." ;;
*) die "usage: scripts/vana-account.sh up|env|stop|node-dir|fetch" ;;
esac
