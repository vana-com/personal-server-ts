# Person sandbox

Build from the repository root with `npm run build`. The private front-door
workspace emits `dist/person-bundle/person.mjs` and `modules.txt`. The SQLite
worker is embedded. The image must also provide the native packages
`better-sqlite3` and `secp256k1` for its Node version and architecture.

Set `KEEPER_SOCKET` in the keeper and launch the sandbox with
`node --max-old-space-size=160 /path/to/person.mjs /path/to/person-settings.json`.
The flag limits V8 old space. Native memory and buffers also count toward
the sandbox's memory budget. The process admits one stream load and one
body at a time. A queued request that reaches its deadline gets HTTP 504
with a one-second retry delay.

Put the settings in the measured image. They contain
`gateway` (origin as `url`, numeric `chainId` and all six `contracts` from
the server configuration) and `storageUrl` (an origin). An optional
`gatewayReceiptSigner` is the address whose signature the Gateway puts on a
move to record replication. With it the sandbox follows a source that moved,
and the front door signs each of those reads by name. Without it a read of a
moved source fails. No owner or keys are configured at boot. The first `ready` log means the program has loaded and
asked for its only assignment. The keeper's separate `ready(sessionId)` is
sent after signature recovery, construction and connection to both sockets.
Only a version 1 master signature is accepted. Session loss ends the process.

The front door is trusted to identify the calling connection. It sends one
`PersonMcpRequest` per HTTP/2 POST to `/v1/mcp`, with a fresh request ID
(a UUID works) and remaining milliseconds. The sandbox checks signed grants
and builder registration on the configured Gateway. No app private key is
sent. The caller resets a stream to cancel. A deadline returns 504 before
headers and resets the stream after them. Tool errors travel in JSON-RPC
responses with HTTP 200. A JSON-RPC array gets a single invalid-request
error because each call needs its own release checks.
`x-vana-activity` contains base64url-encoded JSON, separate from process logs.
It is limited to 8 KiB and omits source details if necessary.

The sandbox reserves at most 32 MiB for serialized response bodies waiting
for HTTP/2 flow control. This allows four 8 MiB answers and leaves 480 MiB
of the 512 MiB budget for Node, SQLite, source data and temporary copies
during encoding. Process memory can exceed the queue limit.
A single answer over 32 MiB gets 413. A full queue returns 503 with a
one-second retry delay. Completion or a reset releases the space.

Keep the request live for signing callbacks until completion or cancellation.
Check the request's current access again before returning a signature.
Storage may cache the server registration for up to 60 seconds.

The reader checks the Gateway against [source checkpoints](../front/README.md#source-checkpoints).
The reader keeps the highest position and its hash for each source. It
budgets 24 MiB for history, charging 384 bytes per entry including estimated
overhead, and keeps at most 256 unverified hashes per source. When space
runs out, it evicts older entries from unread sources first, then from the
least recently read sources. Eviction gives up direct fork detection below
the retained entries. A verified head still authenticates its earlier
segments. If an unverified hash was lost, the reader refuses that source
until a snapshot covers the gap or the control version advances.

After releasing an answer, the sandbox runs up to four saves concurrently.
The queue holds the newest position for each of at most 4,096 sources.
Transient failures back off and retry at the end of the queue. At capacity,
a new source can go unsaved. On shutdown the front door sends a final POST
to `/v1/positions/drain` and keeps the callback socket open while the sandbox
flushes queued saves under the same limit of four. The front door reserves
half the remaining time, up to one second, for stopping sandboxes and
acknowledging shutdown. A crash, a lost session or expiry of the flush
deadline can lose any saves that have not landed. Two hosts may briefly
differ in freshness (PLAN §6.4), and snapshots can hide forks inside
compacted history. No save result changes a released answer.

The build checks contributing workspace modules and dependency packages
against a reviewed list, and rejects known mutation calls in the output.
Review changes to shared modules too. The module list alone cannot verify
the behavior of arbitrary code inside an approved module. The runtime fetch
guard permits only live, scoped reads with redirects disabled.
