/**
 * Which code may be in the program of a person sandbox. It reads for a person,
 * so a module that writes, publishes, deletes or saves for that person has no
 * place in it, and neither has a server or a package nobody looked at.
 */

// The reader materializes remote history (including deletions) into a
// disposable in-memory database. Review additions against the bytes emitted:
// shared modules also define functions that must be tree-shaken away.
const ALLOWED = new Set([
  "@modelcontextprotocol/sdk",
  "@noble/ciphers",
  "@noble/curves",
  "@noble/hashes",
  "@noble/secp256k1",
  "@opendatalabs/vana-sdk",
  "abitype",
  "ajv",
  "ajv-formats",
  "core/additions/budget.js",
  "core/additions/first-added.js",
  "core/additions/ledger-store.js",
  "core/additions/record-rules.js",
  "core/additions/scope-lock.js",
  "core/additions/summary.js",
  "core/api/account-storage-mode.js",
  "core/api/held-read-records.js",
  "core/api/index.js",
  "core/api/legacy-write-gate.js",
  "core/auth/request.js",
  "core/contracts/binary.js",
  "core/contracts/data.js",
  "core/encoding/base64url.js",
  "core/errors/catalog.js",
  "core/grants/gateway-grant.js",
  "core/grants/pdpp-binding.js",
  "core/keys/owner-keyring.js",
  "core/keys/owner-master-key.js",
  "core/keys/public-only-account.js",
  "core/legacy-projection/bindings.js",
  "core/legacy-projection/declared-text.js",
  "core/legacy-projection/github-browser-bindings.js",
  "core/legacy-projection/github-legacy-fields.js",
  "core/legacy-projection/index.js",
  "core/legacy-projection/meta-040-bindings.js",
  "core/legacy-projection/oura-browser-bindings.js",
  "core/legacy-projection/strava-browser-bindings.js",
  "core/lineage/lineage.js",
  "core/localdb/alias-projection.js",
  "core/localdb/alias-sized.js",
  "core/localdb/alias-view.js",
  "core/localdb/alias-window.js",
  "core/localdb/apply-meter.js",
  "core/localdb/apply-progress.js",
  "core/localdb/apply.js",
  "core/localdb/bootstrap-copy.js",
  "core/localdb/bootstrap-keys.js",
  "core/localdb/bootstrap-swap.js",
  "core/localdb/bootstrap.js",
  "core/localdb/complete-read.js",
  "core/localdb/connection-link.js",
  "core/localdb/cursor.js",
  "core/localdb/delete-epoch.js",
  "core/localdb/driver.js",
  "core/localdb/granted-sources.js",
  "core/localdb/history.js",
  "core/localdb/hosted-reader.js",
  "core/localdb/hosted-reads.js",
  "core/localdb/import-fingerprint.js",
  "core/localdb/import-ledger.js",
  "core/localdb/lifetime.js",
  "core/localdb/listing.js",
  "core/localdb/log-apply-journal.js",
  "core/localdb/log-apply.js",
  "core/localdb/log-batch.js",
  "core/localdb/log-bodies.js",
  "core/localdb/log-bootstrap.js",
  "core/localdb/log-declaration-chain.js",
  "core/localdb/log-keyed.js",
  "core/localdb/log-observation.js",
  "core/localdb/log-progressive.js",
  "core/localdb/log-scratch.js",
  "core/localdb/log-spool.js",
  "core/localdb/log-state.js",
  "core/localdb/log-superseded.js",
  "core/localdb/merge.js",
  "core/localdb/migrate.js",
  "core/localdb/open.js",
  "core/localdb/part-readahead.js",
  "core/localdb/partial-load.js",
  "core/localdb/partial-read.js",
  "core/localdb/publication-work.js",
  "core/localdb/purge.js",
  "core/localdb/query.js",
  "core/localdb/queue.js",
  "core/localdb/read-selection.js",
  "core/localdb/registered-read.js",
  "core/localdb/resolve.js",
  "core/localdb/run-record-evidence.js",
  "core/localdb/save-work-admission.js",
  "core/localdb/schema.js",
  "core/localdb/slot.js",
  "core/localdb/source-delete-admission.js",
  "core/localdb/stream-digest.js",
  "core/localdb/transfer-memory.js",
  "core/localdb/update-required.js",
  "core/localdb/uploaded-blobs.js",
  "core/mcp/approval-url.js",
  "core/mcp/connection-api.js",
  "core/mcp/grantee.js",
  "core/mcp/read-client.js",
  "core/mcp/resources.js",
  "core/mcp/scope-loads.js",
  "core/mcp/search/index.js",
  "core/mcp/server.js",
  "core/mcp/tools.js",
  "core/mcp/types.js",
  "core/payment/own-app.js",
  "core/pdpp/time.js",
  "core/policy/data-read.js",
  "core/policy/data-write.js",
  "core/policy/hosted-read-access.js",
  "core/policy/reserved-scopes.js",
  "core/policy/signed-artifacts.js",
  "core/replication/namespace.js",
  "core/schemas/server-config.js",
  "core/storage/adapters/interface.js",
  "core/storage/adapters/rate-limit-policy.js",
  "core/storage/adapters/sdk.js",
  "core/storage/adapters/throttle.js",
  "core/storage/adapters/vana-audience.js",
  "core/storage/adapters/vana-read-claims.js",
  "core/storage/adapters/vana.js",
  "core/storage/blocks/build.js",
  "core/storage/blocks/cursor.js",
  "core/storage/blocks/errors.js",
  "core/storage/blocks/page.js",
  "core/storage/blocks/select.js",
  "core/storage/legacy-projection.js",
  "core/storage/legacy-scope-view.js",
  "core/storage/pdpp-records/cursor.js",
  "core/storage/pdpp-records/list-page.js",
  "core/storage/pdpp-records/record-key.js",
  "core/storage/pdpp-records/types.js",
  "core/storage/preview.js",
  "core/stream-sync-read/declarations/source-streams.generated.js",
  "core/stream-sync-read/routing.js",
  "core/stream-sync-read/scope-resolution.js",
  "core/stream-sync/blobs.js",
  "core/stream-sync/crypto-port.js",
  "core/stream-sync/crypto.js",
  "core/stream-sync/log-metadata.js",
  "core/stream-sync/ports.js",
  "core/stream-sync/registry-observation.js",
  "core/stream-sync/registry.js",
  "core/stream-sync/scope-routing.js",
  "core/stream-sync/send-gate.js",
  "core/stream-sync/storage-retry.js",
  "core/stream-sync/stream-aead.js",
  "core/sync/account-mode/authority.js",
  "core/sync/account-mode/cutover-read.js",
  "core/sync/account-mode/cutover-signature.js",
  "core/sync/account-mode/hosted-authority.js",
  "core/sync/account-mode/port.js",
  "core/sync/account-mode/record.js",
  "core/sync/account-mode/rw-lock.js",
  "core/sync/data-point-feed.js",
  "core/sync/data-point-id.js",
  "core/sync/issues.js",
  "core/sync/loaded-storage.js",
  "core/sync/pdpp-import.js",
  "core/sync/retry-memory.js",
  "core/sync/scope-deletions.js",
  "core/sync/scope-load.js",
  "core/sync/tombstone.js",
  "core/sync/workers/download.js",
  "core/sync/workers/file-room.js",
  "core/sync/workers/requested-scopes.js",
  "core/test-utils/memory-storage.js",
  "core/write/attribution.js",
  "fast-deep-equal",
  "fast-uri",
  "front-door/contracts/keeper.js",
  "front-door/contracts/person.js",
  "front-door/keys/identity/paths.js",
  "front-door/person/activity.js",
  "front-door/person/callbacks.js",
  "front-door/person/keeper-client.js",
  "front-door/person/live-requests.js",
  "front-door/person/log.js",
  "front-door/person/main.js",
  "front-door/person/old-files.js",
  "front-door/person/person-server.js",
  "front-door/person/read-only-fetch.js",
  "front-door/person/requests-server.js",
  "front-door/person/run.js",
  "front-door/person/settings.js",
  "json-schema-traverse",
  "minisearch",
  "openpgp",
  "server/access-lookups.js",
  "server/hosted-stream-reads.js",
  "server/localdb/better-sqlite3-driver.js",
  "packages/server/src/localdb/better-sqlite3-worker.cjs",
  "packages/server/src/localdb/statement-cache.cjs",
  "server/mcp/execute.js",
  "server/mcp/grants.js",
  "server/mcp/hosted-execute.js",
  "server/mcp/person-access.js",
  "server/stream-sync/node-stream-crypto.js",
  "stream-sync/bytes.js",
  "stream-sync/control.js",
  "stream-sync/errors.js",
  "stream-sync/head.js",
  "stream-sync/json.js",
  "stream-sync/log.js",
  "stream-sync/master-key.js",
  "stream-sync/names.js",
  "stream-sync/namespace.js",
  "stream-sync/records.js",
  "unpdf",
  "viem",
  "zod",
  "zod-to-json-schema",
]);

/** Loaded beside the bundle, as they hold native code. */
export const RUNTIME_PACKAGES = ["better-sqlite3", "secp256k1"];

const OURS =
  /(?:^|\/)packages\/(core|server|stream-sync|front-door)\/dist\/(.+)$/;
// npm can nest one dependency inside another. Check the innermost package.
const THEIRS = /^(?:.*\/)?node_modules\/((?:@[^/]+\/)?[^/]+)\//;

/** A module by the name this file uses: `core/mcp/server.js`, `viem`. */
export function moduleName(input: string): string {
  // esbuild resolves native file paths but reports slash-separated inputs.
  const path = input.replaceAll("\\", "/");
  const dependency = THEIRS.exec(path);
  if (dependency) return dependency[1]!;
  const ours = OURS.exec(path);
  if (ours) return `${ours[1]}/${ours[2]}`;
  return path;
}

/** Throws with every module of a bundle that must not be in it. */
export function assertOnlyReads(bundle: {
  readonly modules: readonly string[];
  readonly code?: string;
  readonly imports: readonly string[];
}): void {
  const found = [
    ...bundle.modules.map(moduleName).filter((name) => !ALLOWED.has(name)),
    ...bundle.imports.filter(
      (name) => !name.startsWith("node:") && !RUNTIME_PACKAGES.includes(name),
    ),
  ];
  // The one POST is the Web Request passed directly to MCP. Callbacks use
  // HTTP/2 pseudo-headers. Reject writers hidden inside an allowed module.
  if (bundle.code !== undefined) {
    const methods = bundle.code.match(/method:"(?:POST|PUT|PATCH|DELETE)"/g);
    if (
      methods?.join() !== 'method:"POST"' ||
      /registerDataPoint\(|revokeGrant\(|postBatch\(|\.upload\(/.test(
        bundle.code,
      )
    )
      found.push("unexpected mutation in emitted code");
  }
  if (found.length > 0)
    throw new Error(
      `The person program may only read. Not allowed in it:\n  ${[...new Set(found)].join("\n  ")}`,
    );
}
