# Hosted front door

The guest calls `runFrontDoor(settings, ports)`
in `https.ts` once. It takes over console output, serves HTTPS on port 443 and
exits after drain. `startFrontDoor` exposes the same listener without the
process hooks. `createFrontDoor` serves Fetch requests for route tests.

## Inputs

Keep these settings in the measured image. No caller or launcher chooses a
network, trusted root or upstream URL.

| Setting                                     | Value                                                                                                           |
| ------------------------------------------- | --------------------------------------------------------------------------------------------------------------- |
| `origin`                                    | Public HTTPS origin, without a trailing slash. Its DNS name selects the keeper's TLS key.                       |
| `approvalUrl`, `allowedRedirectUris`        | HTTPS approval page and exact HTTPS client callbacks.                                                           |
| `connectionOrigins`                         | Optional. Exact HTTPS origins of other pages that may only list and revoke connections.                         |
| `gatewayUrl`, `gatewayConfig`, `storageUrl` | HTTPS upstream origins and the matching chain ID and contracts.                                                 |
| `tokenSha256`                               | Lowercase SHA-256 hex digest of the Gateway's agent bearer.                                                     |
| `dynamo`                                    | Required in releases. Supply `region`, `tableName`, sealed `current` and optional sealed `next`.                |
| `hostedMcpAccess`                           | Optional. Only `true` on `https://mcp-dev.vana.org` with chain ID `14800` enables the Account check.            |
| `minimumEra`                                | Lowest accepted sign-in era (positive integer). Refresh grace is off.                                           |
| `spare`                                     | Waiting sandboxes to keep while space permits. Use 2 for 10 places or 3 for 22. The launcher supplies capacity. |

Only `https://mcp-dev.vana.org` on chain 14800 also accepts a single native
callback at dynamic client registration. Claude Code uses
`http://localhost:<port>/callback` and Codex uses
`http://127.0.0.1:<port>/callback/<12 URL-safe characters>`. The listener may
choose a different port (1 through 65535) for each authorization. The host
(`localhost`, `127.0.0.1` or `[::1]`) and full callback path must match the
registration. PKCE redemption requires the exact URI used at authorization,
including its port. Legacy clients without a registered callback list can
only use the measured HTTPS allowlist.

Unused registrations expire after 24 hours. Token issue and refresh extend
the registration for 90 days. This leaves token lifetimes unchanged. When
the registration expires, the token endpoint returns HTTP 400 with
`invalid_client` so clients can register again. If a client returns to
authorization with an expired registration, the browser shows instructions
for reconnecting without redirecting to the callback.

Omit `hostedMcpAccess` to run without plan checks. When enabled, the front
door needs HTTPS access to `https://account-dev.vana.org/api/v1/hosted/mcp-access`.
It signs the owner address, chain ID, current epoch and timestamp with the
enclave wallet. Account receives no tool arguments or records.

The front door checks each approval, scope increase and tool call before
it commits access or charges quota. A plan denial preserves the connection.
The owner can still list or disconnect it. After renewal the same valid
token works again. If Account fails to return a decision, the front door
returns a retryable HTTP 503.

The required ports are `FrontKeeper` and `HostControl`. Tests use
`createFakeFrontKeeper` and `createFakeHost`. The image runs `front.mjs` with the
measured settings file. It uses the shared keeper socket client and the
launcher HTTP client. Only the keeper handles the NSM,
seed and attested channel. Front Node can request keys for any identity and
for tokens, state, TLS and DynamoDB. It is trusted for all of them and for selecting the
connection. The person verifies its own grants again.

## Operation

On launcher drain, stop accepting new work, finish admitted reads and stop
the person sandboxes. The launcher client must close a pending start on
abort and expose definite refusals as error codes (`full`, `launch-failed`,
`draining`). After a lost reply the pool stops unidentified slots and lists
again before releasing the reservation. Drain requires an empty list before
`POST /v1/drained`. A refusal restarts that check. The listener's `drained`
promise resolves to false at timeout and the guest exits unsuccessfully.
Local shutdown skips the launcher acknowledgement.

The front publishes the public certificate signing request and its Nitro
proof over the launcher control link before fetching the chain. Follow the
[host runbook](../host/README.md#certificate-issuance-and-renewal) to retrieve
and verify it. Configure DNS-only issuance, CAA tied to the issuer account, no
wildcards, and certificate monitoring before using a public name. Return the
leaf followed by its intermediates through `tlsChain()`. The listener waits
for a verified chain, then checks hourly for renewal. A bad replacement leaves
the previous chain in place. Renew before expiry.

Only a successful envelope lookup for the current identity and epoch counts
as ready. Only version 1 is accepted. Ciphertext is cached for ten minutes.
Identity and grants are checked on each data request and again on a cold
retry. Revoking a connection stops its active calls and refresh. The grant
itself is managed separately. Storage may cache registration for up to
60 seconds. In experimental images and tests, omitting DynamoDB disables
daily limits and restarting the front door loses all sign-ins.

A tool call has 55 seconds including placement and at most one cold retry.
The pool accepts 8 open calls per person and 200 total. The HTTPS body limit
is 256 KiB for MCP and 64 KiB for agent requests. The person link allows
512 KiB including grants and 64 MiB of streamed answer. Both ends should
use the HTTP/2 session memory setting in `person-link.ts`. Keep core dumps
disabled in the guest.

## Shared state

Set `dynamo` on each front door to use the same existing table. String keys
are `pk` (partition) and `sk` (sort), and `ttl` is in Unix seconds. The table
name authenticates each encrypted record, so keep it stable across restores.
[Seal and rotate IAM keys](../../README.md) offline. Never put plaintext keys
in settings. The keeper opens the selected blob at startup. The SDK signs
with only those credentials and runs TLS to the regional endpoint through
the launcher on 10.9.1.1 port 443. Startup requires a readable
era at or above `minimumEra` and never initializes a shared table.
For a new empty table, run the [separate guest initializer](../../README.md#initialize-a-new-table-once)
before starting any serving image.

A whole old record can still authenticate. Before serving a restored table,
choose an era above every previously issued era and deploy that minimum on
every front door. Raise an existing row offline with `raiseSignInEra`.
If the restore lost the era row, reinitialize it at that higher minimum in
a new, separately approved initializer run. The serving image can never do this.
Raising the era ends all pending approvals, codes and token pairs. Revocation
blocks subsequent requests across hosts. Cancellation of an already streaming
response is local to the revoking host.

Roll out front and person images as matched pairs. The keeper requires
identical PCR0 measurements and refuses mixed-image callback exchange.

### Source checkpoints

The handoff keeps its empty `positions` array. A sandbox pages through saved
source IDs under a live grant, then loads each checkpoint on first use.
Overlapping reads share that lookup. A failed lookup refuses the read and
the next read retries. The reader rejects a missing source, a lower position
or a different hash wherever the log still allows comparison.

Each identity and epoch has room for 4,096 encrypted checkpoints of up to
2 KiB each. A transaction reserves a slot on first insert. Later advances
use one conditional write. The visible rank orders control version first
and log position second, so a deletion or reconnection outranks every
earlier log. Equal ranks preserve the original hash. Without DynamoDB,
the front door keeps this state in memory until it exits.

After release, the sandbox saves with a write-only permit issued during
the lookup and bound to that source and sandbox. A save returns only a
status. A higher stored position triggers a reload on the next read.
A conflicting hash also discards the local copy.

Saves are advisory. A crash before a write lands can lose the newest
position. Two hosts may briefly differ in freshness (PLAN §6.4). The
reader trusts a snapshot that covers a saved position, so a fork inside
the compacted range can go undetected.

Calls that name only ungranted scopes and calls refused for revoked scopes
return before quota or sandbox placement. A search with granted and ungranted
scopes can still read the granted ones. Asking for access counts as a call.

In shared mode the first charged call records trial start. Each owner has
200 calls per UTC day. A retry uses the same charge. Refunds after a server
failure are best effort. A timed-out counter update may have committed, and
a front-door crash before a refund can cost the owner one daily call.
Unsupported JSON-RPC batches return HTTP 400 with code `-32600` without
using quota or dispatching, even at the daily limit. Malformed JSON returns
HTTP 400 with code `-32700` and uses a call. Other client errors and
cancellations stay charged. The first event to end a call decides the
charge. A server deadline or sandbox loss qualifies for one refund even
if the client disconnects afterward.

Anonymous limits use a separate bounded key space, with one total and 10,000
address slots per route. A hash collision shares a budget. Buckets expire
when fully refilled, independently of eventual TTL cleanup.

Owner-signed `GET /v1/mcp/connections` returns up to 100 connections.
Approved connections come first. Revoked connections fill any remaining
space. Within each group, the highest connection IDs are selected and
returned in creation order. Links are read in pages of 32, with up to eight
concurrent connection lookups, and at most 1,024 links per listing. If those
1,024 links (highest IDs first) hold fewer than 100 connections in total, an
older active connection beyond them is left out and the list is truncated.

Clients should treat `X-Vana-Connections-Truncated: true` as “list incomplete”.
Owners with more than 100 active connections cannot see all of them yet.
Follow-up work will add a pagination cursor and teach Unity to consume it.

Owner-signed `GET /v1/mcp/activity` returns `{ activity: [...] }` with the
latest 100 entries from the last 90 days, newest first. Only time, connection
ID, app name, tool, source names, outcome and count are retained. Activity
write failures emit `activity-failed` and leave the answer available.

## Local verification

From the repository root with dependencies installed and OpenSSL on PATH,
run the following commands.

```sh
npx tsc --build packages/front-door
npx vitest run --maxWorkers=1 --no-file-parallelism packages/front-door/src/front/
```

The TLS test uses the OAuth and MCP SDKs with a temporary test authority and
a person stand-in. The encrypted stream test also runs when the built person
entry exists. To use a separate built person checkout, set `PERSON_TEST_ROOT`
to its repository root. That checkout needs its native SQLite dependency.
The test exercises both sides of the keeper sockets with fake keepers.
