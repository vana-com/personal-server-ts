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
| `gatewayUrl`, `gatewayConfig`, `storageUrl` | HTTPS upstream origins and the matching chain ID and contracts.                                                 |
| `tokenSha256`                               | Lowercase SHA-256 hex digest of the Gateway's agent bearer.                                                     |
| `dynamo`                                    | Optional object with `region` and `tableName`. Omit for in-memory operation.                                    |
| `minimumEra`                                | Lowest accepted sign-in era (positive integer). Refresh grace is off.                                           |
| `spare`                                     | Waiting sandboxes to keep while space permits. Use 2 for 10 places or 3 for 22. The launcher supplies capacity. |

The required ports are `FrontKeeper` and `HostControl`. Tests use
`createFakeFrontKeeper` and `createFakeHost`. The image runs `front.mjs` with the
measured settings file. It uses the shared keeper socket client and the
launcher HTTP client. Only the keeper handles the NSM,
seed and attested channel. Front Node can request keys for any identity and
for tokens, state and TLS. It is trusted for all of them and for selecting the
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

The only free-form output at startup is the public certificate signing
request. Configure DNS-only issuance, CAA tied to the issuer account, no
wildcards, and certificate monitoring before using a public name. Return the
leaf followed by its intermediates through `tlsChain()`. The listener waits
for a verified chain, then checks hourly for renewal. A bad replacement leaves
the previous chain in place. Renew before expiry.

Only a successful envelope lookup for the current identity and epoch counts
as ready. Only version 1 is accepted. Ciphertext is cached for ten minutes.
Identity and grants are checked on each data request and again on a cold
retry. Revoking a connection stops its active calls and refresh. The grant
itself is managed separately. Storage may cache registration for up to
60 seconds. In memory, restarting loses all sign-ins and source positions.

The in-memory position store refuses new sources beyond 500 per identity and
epoch and new pairs beyond 10,000. Existing positions can still advance.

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
Provisioning, connectivity and the SDK credential provider belong to the
deployment. Never put credentials in settings. Startup requires a readable
era at or above `minimumEra` and never initializes a shared table.

A whole old record can still authenticate. Before serving a restored table,
raise its era offline above every previously issued era with `raiseSignInEra`
and deploy that minimum on every front door. This ends all pending approvals,
codes and token pairs. Revocation blocks subsequent requests across hosts.
Cancellation of an already streaming response is local to the revoking host.

Roll out front and person images as matched pairs. The keeper requires
identical PCR0 measurements and refuses mixed-image callback exchange.

The handoff carries an empty position list. On first use of a source, the
sandbox loads its high-water mark through the callbacks socket using a live
request granted that connector. A failed or timed-out lookup refuses the
read and can be retried. The reader checks the log and its references
against what it has loaded and seen. It refuses omitted sources, lower
positions and conflicting hashes. A snapshot covering the saved position
is accepted because forks inside the compacted range are no longer visible.

Shared state keeps one encrypted checkpoint per identity, epoch, connector
and namespace, without expiry or eviction. Only the control version and
log position are also visible as a fixed-width sort value. The JSON stays
under 2 KiB. A conditional transaction creates a source and charges one of
4,096 slots atomically. Existing sources advance with one conditional update
even at capacity. The store compares the control version first, then the log
position. It checks no ancestry.

The hosted design accepts a gap when two hosts serve the same person
(§6.4). One sandbox may serve older data until it reloads. A successful
advance or an identical retry releases the answer. If another host is ahead,
the sandbox releases this answer and reloads the checkpoint before its next
read of that source. A different hash at equal height refuses the answer and
resets the source. Errors, timeouts and a full store also withhold the answer.

The sandbox keeps the newest pending checkpoint per source. An answer waits
only for its own sources. Foreground work has priority among eight callback
slots. At most two slots retry other sources under a live grant, rotating
the starting source so a slow retry cannot starve the others.

In shared mode the first verified call records trial start. Each owner has
200 calls per UTC day. A retry uses the same charge. Refunds after a server
failure are best effort. A timed-out counter update may have committed, and
a front-door crash before a refund can cost the owner one daily call.
Unsupported JSON-RPC batches are rejected before metering. Other client
errors and cancellations stay charged. A server deadline or sandbox
loss during a response qualifies for one refund.
Anonymous limits use a separate bounded key space, with one total and 10,000
address slots per route. A hash collision shares a budget. Buckets expire
when fully refilled, independently of eventual TTL cleanup.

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
