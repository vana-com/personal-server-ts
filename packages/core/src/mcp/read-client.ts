/**
 * In-process MCP read client.
 *
 * The MCP route accepts a tool call from an MCP client, then needs to read scoped data
 * from the user's Personal Server *as the per-connection grantee*. We do NOT
 * round-trip through the public HTTP origin for this — the relay/tunnel is only
 * for inbound MCP traffic. Instead we:
 *
 *  1. Build a Web Request signed by the connection's grantee, with the
 *     existing grantId in the Web3Signed payload.
 *  2. Use the same auth and access-log ports as `/v1/data`, then read bounded
 *     block sidecars from storage. MCP tools must not fall back to full envelope
 *     reads when sidecars are unavailable.
 *
 * This guarantees parity: the MCP read goes through the same policy check
 * (`verifyDataReadPolicy`) and access-log path as an external builder read.
 * No special owner-mode code path; no shared global grantee; logs record the
 * per-connection grantee address.
 */

import type { ServerAccount } from "../keys/server-account.js";
import type { ScopeSummary } from "../storage/index/types.js";
import type {
  DataBlockManifest,
  DataScopeBlock,
  ReadScopeBlocksResponse,
} from "../storage/blocks/types.js";
import type { McpScopeUnavailableError } from "./scope-loads.js";
import type { SearchHit } from "./search/index.js";
import { decodeDataBlockCursor } from "../storage/blocks/index.js";
import { buildDataBlocksAsync } from "../storage/blocks/build.js";
import { readBuiltScopeBlocks } from "../storage/blocks/page.js";
import { DataBlockStorageError } from "../storage/blocks/errors.js";
import { incompleteNotice } from "../sync/scope-load.js";
import {
  bytesToBase64,
  isBinaryEnvelope,
  parseMetadataHeader,
} from "../contracts/binary.js";
import { LINEAGE_KEY } from "../lineage/lineage.js";
import type { FileSearchCheck } from "./file-search-check.js";
import { signMcpGranteeRequest } from "./grantee.js";
import {
  assertScopeNotDeleted,
  handlePersonalServerDataRead,
  handlePersonalServerDataRequest,
  isOwnerView,
  listOwnerVisibleScopes,
  type OwnerScopeSummary,
  reportPersonalServerReadFulfillment,
  resolveReadDeletion,
  type PersonalServerDataApiDeps,
  type PersonalServerInProcessRead,
  type PersonalServerServedRead,
  type ReadDeletionEntry,
} from "../api/index.js";
import { ProtocolError } from "../errors/catalog.js";
import { filenameFromContentDisposition } from "../contracts/binary.js";

/**
 * Block sidecars are built from the FULL stored envelope, so they carry the
 * server-stamped `$writtenBy` / `$lineage` keys and the consumed caller
 * lineage field that grantee reads of the record itself never see. The same
 * redaction applies here at serve time: dedicated blocks under those paths
 * are dropped, data-level object payloads (`$.data`, grouped-key blocks,
 * `$.data.metadata`) have the keys stripped, and group labels naming a
 * redacted key are rewritten. The caller lineage field follows the envelope
 * path's contract — dropped from the location the write path consumed
 * (top-level `lineage` for JSON, `metadata.lineage` for binary) only when
 * `$lineage` is stamped — which is why redaction reads the envelope for
 * stamped-ness; if that read fails, both locations are dropped (fail
 * closed).
 */
interface BlockRedactionContext {
  dropTopLevelLineage: boolean;
  dropMetadataLineage: boolean;
}

const FAIL_CLOSED_CONTEXT: BlockRedactionContext = {
  dropTopLevelLineage: true,
  dropMetadataLineage: true,
};

function pathUnder(path: string, prefix: string): boolean {
  return (
    path === prefix ||
    (path.startsWith(prefix) && /[.[{]/.test(path.charAt(prefix.length)))
  );
}

// Record keys can hold line breaks, so every label pattern needs the `s` flag.
function groupLabelSegments(path: string): string[] {
  const match = /^\$\.data(?:\.metadata)?\.\{(.+):(.+)\}$/s.exec(path);
  return match ? [match[1]!, match[2]!] : [];
}

/**
 * Whether the served blocks carry anything the caller-lineage rule could
 * apply to. When they don't (the overwhelmingly common case — ordinary
 * content blocks), no stamped-ness decision is needed and the envelope is
 * never read, keeping bounded reads bounded.
 */
function servedLineageShaped(
  blocks: readonly { path: string; value?: unknown }[],
): boolean {
  return blocks.some((block) => {
    if (
      pathUnder(block.path, "$.data.lineage") ||
      pathUnder(block.path, "$.data.metadata.lineage")
    ) {
      return true;
    }
    if (
      groupLabelSegments(block.path).some(
        (segment) => segment === "lineage" || segment === LINEAGE_KEY,
      )
    ) {
      return true;
    }
    if (!("value" in block) || !isPlainObject(block.value)) return false;
    const data =
      block.path === "$" ? (block.value["data"] ?? null) : block.value;
    return (
      isPlainObject(data) &&
      ("lineage" in data ||
        (isPlainObject(data["metadata"]) && "lineage" in data["metadata"]))
    );
  });
}

/**
 * Stamped-ness evidence visible in the served blocks themselves: a
 * `$.data.$lineage` path (dedicated block or manifest ref) or a `$lineage`
 * key inside a data-level payload. Both occur only on JSON records — the
 * binary block emitter never serializes the stamped keys — so visible
 * evidence always means "JSON record, drop the top-level field".
 */
function visibleStampEvidence(
  blocks: readonly { path: string; value?: unknown }[],
): BlockRedactionContext | null {
  for (const block of blocks) {
    if (
      pathUnder(block.path, `$.data.${LINEAGE_KEY}`) ||
      groupLabelSegments(block.path).includes(LINEAGE_KEY)
    ) {
      return { dropTopLevelLineage: true, dropMetadataLineage: false };
    }
    if ("value" in block && isPlainObject(block.value)) {
      const data =
        block.path === "$" ? (block.value["data"] ?? null) : block.value;
      if (isPlainObject(data) && LINEAGE_KEY in data) {
        return { dropTopLevelLineage: true, dropMetadataLineage: false };
      }
    }
  }
  return null;
}

/**
 * The caller-lineage decision for a set of served blocks or manifest refs.
 * Decided from the blocks themselves when possible; the stored envelope is
 * read only when lineage-shaped content is present without visible
 * stamped-ness evidence (a pagination or blockIds slice), and an unreadable
 * envelope redacts both locations rather than serving them.
 */
async function resolveBlockRedactionContext(
  storage: Pick<PersonalServerDataApiDeps["storage"], "readEnvelope">,
  scope: string,
  collectedAt: string,
  blocks: readonly { path: string; value?: unknown }[],
): Promise<BlockRedactionContext> {
  if (!servedLineageShaped(blocks)) {
    return { dropTopLevelLineage: false, dropMetadataLineage: false };
  }
  const visible = visibleStampEvidence(blocks);
  if (visible) return visible;
  try {
    const envelope = await storage.readEnvelope(scope, collectedAt);
    if (!(LINEAGE_KEY in envelope.data)) {
      return { dropTopLevelLineage: false, dropMetadataLineage: false };
    }
    return isBinaryEnvelope(envelope)
      ? { dropTopLevelLineage: false, dropMetadataLineage: true }
      : { dropTopLevelLineage: true, dropMetadataLineage: false };
  } catch {
    return FAIL_CLOSED_CONTEXT;
  }
}

function redactedBlockPathPrefixes(ctx: BlockRedactionContext): string[] {
  return [
    "$.data.$writtenBy",
    "$.data.$lineage",
    ...(ctx.dropTopLevelLineage ? ["$.data.lineage"] : []),
    ...(ctx.dropMetadataLineage ? ["$.data.metadata.lineage"] : []),
  ];
}

function isRedactedBlockPath(
  path: string,
  ctx: BlockRedactionContext,
): boolean {
  return redactedBlockPathPrefixes(ctx).some(
    (prefix) =>
      path === prefix ||
      (path.startsWith(prefix) && /[.[{]/.test(path.charAt(prefix.length))),
  );
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isRedactedKeyName(
  parent: "data" | "metadata",
  key: string,
  ctx: BlockRedactionContext,
): boolean {
  if (parent === "data") {
    return (
      key === "$writtenBy" ||
      key === "$lineage" ||
      (ctx.dropTopLevelLineage && key === "lineage")
    );
  }
  return ctx.dropMetadataLineage && key === "lineage";
}

/**
 * Group blocks are labeled `<parent>.{first:last}` after the first and last
 * key they pack; a redacted key name in the label is rewritten so not even
 * the key's existence is served.
 */
function sanitizeGroupLabel(path: string, ctx: BlockRedactionContext): string {
  const match = /^(\$\.data(?:\.metadata)?)\.\{(.+):(.+)\}$/s.exec(path);
  if (!match) return path;
  const parent = match[1] === "$.data" ? "data" : "metadata";
  const first = isRedactedKeyName(parent, match[2]!, ctx) ? "…" : match[2]!;
  const last = isRedactedKeyName(parent, match[3]!, ctx) ? "…" : match[3]!;
  return `${match[1]}.{${first}:${last}}`;
}

function stripMetadataLineage(
  value: Record<string, unknown>,
  ctx: BlockRedactionContext,
): Record<string, unknown> {
  if (!ctx.dropMetadataLineage || !isPlainObject(value["metadata"])) {
    return value;
  }
  const { lineage: _metadataLineage, ...metadataRest } = value["metadata"];
  if (Object.keys(metadataRest).length === 0) {
    const { metadata: _emptied, ...rest } = value;
    return rest;
  }
  return { ...value, metadata: metadataRest };
}

function stripDataLevelKeys(
  value: Record<string, unknown>,
  ctx: BlockRedactionContext,
): Record<string, unknown> {
  const { $writtenBy: _writtenBy, $lineage: _lineage, ...rest } = value;
  let data: Record<string, unknown> = rest;
  if (ctx.dropTopLevelLineage) {
    const { lineage: _callerLineage, ...dataRest } = data;
    data = dataRest;
  }
  return stripMetadataLineage(data, ctx);
}

function redactBlockValue(
  path: string,
  value: unknown,
  ctx: BlockRedactionContext,
): unknown {
  if (!isPlainObject(value)) return value;
  if (path === "$.data" || /^\$\.data\.\{.*\}$/s.test(path)) {
    return stripDataLevelKeys(value, ctx);
  }
  if (
    path === "$.data.metadata" ||
    /^\$\.data\.metadata\.\{.*\}$/s.test(path)
  ) {
    if (!ctx.dropMetadataLineage) return value;
    const { lineage: _metadataLineage, ...rest } = value;
    return rest;
  }
  if (path === "$" && isPlainObject(value["data"])) {
    return { ...value, data: stripDataLevelKeys(value["data"], ctx) };
  }
  return value;
}

function redactBlockRefsForGrantee<T extends { path: string }>(
  blocks: T[],
  ctx: BlockRedactionContext,
): T[] {
  return blocks
    .filter((block) => !isRedactedBlockPath(block.path, ctx))
    .map((block) => ({ ...block, path: sanitizeGroupLabel(block.path, ctx) }));
}

function redactBlockPayloadsForGrantee<
  T extends { path: string; value: unknown },
>(blocks: T[], ctx: BlockRedactionContext): T[] {
  return blocks
    .filter((block) => !isRedactedBlockPath(block.path, ctx))
    .flatMap((block) => {
      const value = redactBlockValue(block.path, block.value, ctx);
      // A group emptied by the strip carried only redacted keys.
      if (
        isPlainObject(block.value) &&
        Object.keys(block.value).length > 0 &&
        isPlainObject(value) &&
        Object.keys(value).length === 0
      ) {
        return [];
      }
      return [{ ...block, path: sanitizeGroupLabel(block.path, ctx), value }];
    });
}

/** The pagers mark a block served in byte slices by this path suffix. */
const BYTE_SLICE_SUFFIX = /\[bytes (\d+):(\d+)\]$/;

/** The blocks `redactBlockValue` and `sanitizeGroupLabel` can change. */
const CONTAINER_BLOCK_PATH = /^\$(?:\.data(?:\.metadata)?(?:\.\{.*\})?)?$/s;

/**
 * One block, whole. Storage may page a record whose blocks it never saved, by
 * building them from the envelope; such a block cannot be looked up by id, so
 * it is built the same way here.
 */
async function loadWholeBlock(
  storage: Pick<
    PersonalServerDataApiDeps["storage"],
    "readEnvelope" | "readScopeBlocks"
  >,
  scope: string,
  collectedAt: string,
  blockId: string,
): Promise<DataScopeBlock> {
  const stored = await storage.readScopeBlocks?.(scope, collectedAt, {
    blockIds: [blockId],
    maxBytes: Number.MAX_SAFE_INTEGER,
  });
  const byId = (block: DataScopeBlock) => block.id === blockId;
  const found =
    stored?.blocks.find(byId) ??
    (
      await buildDataBlocksAsync({
        scope,
        collectedAt,
        content: await storage.readEnvelope(scope, collectedAt),
      })
    ).blocks.find(byId);
  if (!found) {
    throw new Error(`Block "${blockId}" could not be loaded to redact it`);
  }
  return found;
}

/**
 * Redact one page of stored blocks. A container block too large for the page
 * arrives as a slice of its JSON text, where the keys to strip cannot be found.
 * It is loaded whole, redacted, and sliced again at the same offsets. The
 * redacted text is never longer, so the caller's cursor still walks all of it.
 */
async function redactServedBlocksForGrantee(
  storage: Pick<
    PersonalServerDataApiDeps["storage"],
    "readEnvelope" | "readScopeBlocks"
  >,
  scope: string,
  collectedAt: string,
  served: DataScopeBlock[],
): Promise<DataScopeBlock[]> {
  const slices = new Map<string, { start: number; end: number }>();
  const blocks: DataScopeBlock[] = [];
  for (const block of served) {
    const slice = BYTE_SLICE_SUFFIX.exec(block.path);
    if (
      !slice ||
      !CONTAINER_BLOCK_PATH.test(block.path.slice(0, slice.index))
    ) {
      blocks.push(block);
      continue;
    }
    slices.set(block.id, { start: Number(slice[1]), end: Number(slice[2]) });
    blocks.push(await loadWholeBlock(storage, scope, collectedAt, block.id));
  }
  const redacted = redactBlockPayloadsForGrantee(
    blocks,
    await resolveBlockRedactionContext(storage, scope, collectedAt, blocks),
  );
  return redacted.flatMap((block) => {
    const slice = slices.get(block.id);
    if (!slice) return [block];
    const text =
      typeof block.value === "string"
        ? block.value
        : JSON.stringify(block.value);
    const bytes = new TextEncoder().encode(text);
    const end = Math.min(slice.end, bytes.length);
    if (slice.start >= end) return [];
    return [
      {
        ...block,
        path: `${block.path}[bytes ${slice.start}:${end}]`,
        mediaType: block.mediaType.startsWith("text/")
          ? block.mediaType
          : "text/plain; charset=utf-8",
        value: new TextDecoder().decode(bytes.slice(slice.start, end)),
        sizeBytes: end - slice.start,
        truncated: end < bytes.length,
      },
    ];
  });
}

export interface McpScopeMetadata {
  scope: string;
  /** Omitted when no body-free version metadata is available. */
  collectedAt?: string;
  /** Exact serialized bytes, if known without reading the scope body. */
  sizeBytes?: number;
  /** Omitted when availability has not been established without a body read. */
  hasBlocks?: boolean;
  /** The host looked for this call and holds no data for the scope. */
  absent?: true;
  /** The host could not look without loading the scope by itself. */
  unchecked?: true;
  /** As `McpDataReadBlocksResult.incomplete`. */
  incomplete?: true;
}

export interface McpDataReadClient {
  /**
   * True when reads through this client are x402-payment-enforced (a paid
   * self-signing session). Payment-bypassing shortcuts — notably the optional
   * `searchScopeIndex` preview path, which does not route through the data API
   * auth port — MUST NOT be used when this is set.
   */
  enforcesPayment?: boolean;

  /**
   * The page a search should read, where it is not the caller's to choose. A
   * server that holds sources in memory builds a scope's blocks again for
   * every page, so small pages of a large scope cost its square. The page is
   * searched in this process and not sent.
   */
  searchPageBytes?: number;

  /**
   * Set where every call loads its own scopes: the next page of a search may
   * meet another list of them, so the search keeps its place by scope name.
   */
  scopesChangePerCall?: boolean;

  /** When the wait of the request this client serves is over, as epoch ms. */
  deadlineAt?: number;

  /**
   * On a server that loads scopes per request: the scopes it found under a
   * grant pattern, and those it could not load. See `withScopeLoads`.
   */
  scopesUnder?(pattern: string): string[];

  /**
   * On the same server: what a search of at most `maxScopes` scopes reads of
   * the granted entries asked for (`takePlaces`). Their loads already chose, so
   * a search must not choose again.
   */
  loadedForSearch?(
    asked: readonly string[],
    maxScopes: number,
  ): {
    readonly scopes: string[];
    /** Left out for the limit alone. */
    readonly skipped: string[];
    readonly unavailable: McpScopeUnavailableError[];
  };

  /**
   * Perform `GET /v1/data?scopePrefix=…` as the connection grantee. This is
   * used only for discovery/expanding wildcard grants before a grant-gated
   * read; it does not return scope contents. The listing only shows scopes
   * the signed `grantId` covers (absent: the owner's grants to the grantee).
   */
  listScopes(params?: {
    scopePrefix?: string;
    limit?: number;
    offset?: number;
    grantId?: string;
  }): Promise<McpDataListResult>;

  /**
   * Every scope this server holds data for, owner-wide and in process (no
   * grantee signature, no grant filter): tombstoned and system scopes are
   * left out, as in the data listing. Only `list_granted_scopes` calls it,
   * and only when the host turned on `mcpExposeUnsharedScopes`. Optional:
   * a client without it yields an empty `notShared`.
   */
  listOwnerScopes?(): Promise<OwnerScopeSummary[]>;

  /**
   * Return body-free planning metadata. Legacy scopes use their local index;
   * stream-backed scopes authorize free metadata discovery but leave unavailable
   * size, version and readiness facts unknown rather than materializing data.
   * Returns null for a known missing legacy entry or absent stream grant.
   */
  getScopeMetadata(
    scope: string,
    grantId?: string,
  ): Promise<McpScopeMetadata | null>;

  /**
   * Perform a grant-gated bounded block read for MCP. This is the path used by
   * MCP tools that need pagination and must not fall back to full envelope
   * reads when the bounded storage path is unavailable.
   *
   * `blockIds` switches the read to block-addressed mode: only those blocks are
   * returned, `cursor` is ignored, and no `nextCursor` is produced. `maxBytes`
   * still bounds the response.
   */
  readScopeBlocks(params: {
    scope: string;
    grantId: string;
    cursor?: string;
    maxBytes?: number;
    /**
     * Optional base64 `X-PAYMENT` proof (x402). Forwarded as a header on the
     * in-process read request so a payment-enforcing auth port (self-signing
     * MCP sessions) can settle it. The owner/OAuth path never sets this.
     */
    payment?: string;
    blockIds?: readonly string[];
    /** MCP tool the read came from, stamped onto the served access record. */
    tool?: string;
    /** Aborted when the caller gave up, so the read does not hold others up. */
    signal?: AbortSignal;
    /**
     * Passes the page, and each one after it while the answer is true, so that
     * a scope that is built for every read is built once. It runs before the
     * read is settled: drop what it made if the read rejects. The result is the
     * first page. A client that does not know this passes nothing.
     */
    onPage?: (
      page: Pick<McpDataReadBlocksResult, "blocks" | "nextCursor">,
    ) => boolean;
  }): Promise<McpDataReadBlocksResult>;

  /**
   * Read a scope's block manifest (ids, paths, sizes) as a table of contents.
   * Grant-gated like `readScopeBlocks`, but returns no block values. Resolves
   * null when the scope has no manifest — older scopes and scopes that are
   * still indexing must degrade, not fail.
   */
  readBlockManifest?(params: {
    scope: string;
    grantId: string;
    signal?: AbortSignal;
  }): Promise<DataBlockManifest | null>;

  /**
   * Perform a grant-gated raw binary read for an approved binary scope. This
   * reuses `/v1/data/{scope}?content=raw` so policy checks and access logs stay
   * identical to normal builder reads.
   */
  readRawScopeFile(params: {
    scope: string;
    grantId: string;
    at?: string;
    fileId?: string;
    /**
     * Optional base64 `X-PAYMENT` proof (x402), forwarded like
     * `readScopeBlocks` so a paid self-signing session can settle raw reads.
     */
    payment?: string;
  }): Promise<McpDataReadRawFileResult>;

  /**
   * Optional indexed search path. Implementations may return `missing` while
   * an index is absent/stale; callers must keep the bounded block read path as
   * fallback so full data remains accessible.
   */
  searchScopeIndex?(params: {
    scope: string;
    grantId: string;
    query: string;
    maxResults: number;
  }): Promise<
    | {
        status: "hit";
        hits: SearchHit[];
      }
    | {
        status: "missing";
      }
  >;
}

const OWNER_SCOPE_PAGE_SIZE = 200;
/** Safety bound on one owner-wide enumeration. */
const OWNER_SCOPE_LISTING_CAP = 5000;

export interface McpDataListResult {
  status: number;
  scopes: ScopeSummary[];
  total: number;
  limit: number;
  offset: number;
}

export interface McpDataReadBlocksResult extends ReadScopeBlocksResponse {
  status: number;
  /** The version of the stream view read. Only where scopes load on demand. */
  version?: number;
  /**
   * The last import of the scope did not finish, so some of it may be missing.
   * Only where scopes load on demand.
   */
  incomplete?: true;
}

export interface McpDataReadRawFileResult {
  status: number;
  scope: string;
  collectedAt?: string;
  fileId?: string;
  mimeType: string;
  filename?: string;
  sizeBytes: number;
  contentBase64: string;
  metadata?: unknown;
}

export class McpDataReadError extends Error {
  constructor(
    public status: number,
    public body: unknown,
  ) {
    super(
      typeof body === "object" && body !== null && "error" in body
        ? String(
            (body as { error?: { message?: string } }).error?.message ??
              `mcp data read failed (status ${status})`,
          )
        : `mcp data read failed (status ${status})`,
    );
  }
}

const incompleteWarning = (scope: string) => ({
  code: "incomplete_collection" as const,
  message: incompleteNotice([scope]),
});

export const LOADED_SEARCH_PAGE_BYTES = 4 * 1024 * 1024;

export interface CreateMcpDataReadClientOptions {
  /**
   * Origin the Web3Signed payload's `aud` claim is bound to. This MUST match
   * the `serverOrigin` configured on the data API auth port — otherwise the
   * signature audience check will fail.
   */
  serverOrigin: string;
  granteeAccount: ServerAccount;
  /**
   * The data API deps used to mount `/v1/data` for external traffic. We reuse
   * the exact same handler + ports so policy and access-logging are identical.
   */
  dataApiDeps: PersonalServerDataApiDeps;
  /**
   * Base path the data API was mounted under externally — required so the
   * Web3Signed signature URI matches what `handlePersonalServerDataRequest`
   * expects after strip-base-path. Defaults to `/v1/data`.
   */
  basePath?: string;
  /**
   * Marks reads through this client as x402-enforced (paid self-signing
   * session). Surfaced as `McpDataReadClient.enforcesPayment`.
   */
  enforcesPayment?: boolean;
  /** One answer of an always-on server, which makes this check before it leaves. */
  fileSearch?: FileSearchCheck;
}

type BuilderReadAuthorization = Awaited<
  ReturnType<
    CreateMcpDataReadClientOptions["dataApiDeps"]["auth"]["authorizeBuilderRead"]
  >
>;

/**
 * Set by `/v1/data/:scope` when a stream view, not a legacy file, answered.
 * Its value is the only signal MCP reads use to tell the two apart.
 */
const STREAM_SYNC_SOURCE_HEADER = "x-vana-data-source";
const STREAM_SYNC_SOURCE = "stream-sync";
/** Binds block cursors minted from a stream view; a legacy cursor is refused there. */
const STREAM_VIEW_CURSOR_VIEW = "stream-sync";

/**
 * The collection time of a body the handler is about to serve. The read is
 * refused before it is charged when the body has none.
 */
function readCollectedAt(scope: string, body: unknown): string {
  if (isPlainObject(body) && typeof body.collectedAt === "string") {
    return body.collectedAt;
  }
  throw new ProtocolError(
    502,
    "BOUNDED_DATA_UNAVAILABLE",
    `Scope "${scope}" was served without a collection time.`,
  );
}

interface WholeScopeRead {
  scope: string;
  collectedAt: string;
  /** The body as `/v1/data/:scope` served it, already grantee-redacted. */
  body: unknown;
  fromStreamView: boolean;
  /** The view says that the collection behind it did not finish. */
  incomplete: boolean;
  /** The handler's served-read facts, present when the read was attributed to a grant. */
  served?: PersonalServerServedRead;
}

export function createMcpDataReadClient(
  given: CreateMcpDataReadClientOptions,
): McpDataReadClient {
  return buildReadClient(given, handlePersonalServerDataRequest);
}

/** The sandbox has neither a payment channel nor data mutations. */
export function createHostedDataReadClient(
  given: CreateMcpDataReadClientOptions,
): McpDataReadClient {
  return buildReadClient(given, handlePersonalServerDataRead);
}

function buildReadClient(
  given: CreateMcpDataReadClientOptions,
  dispatch: typeof handlePersonalServerDataRead,
): McpDataReadClient {
  const { streamSyncRead } = given.dataApiDeps;
  // One client serves one request. The host loaded the sources before it made
  // this client, as a part of the same request, so one deadline covers both.
  const onDemand = streamSyncRead?.onDemand?.forRequest();
  const options: CreateMcpDataReadClientOptions =
    streamSyncRead && onDemand
      ? {
          ...given,
          dataApiDeps: {
            ...given.dataApiDeps,
            streamSyncRead: { ...streamSyncRead, onDemand },
          },
        }
      : given;
  const basePath = options.basePath ?? "/v1/data";

  /**
   * One signed grantee request for `scope` through the `/v1/data` handler, the
   * same entry `listScopes` uses. The handler owns the stream-sync decision,
   * grant checks, x402 settlement and access logs; nothing here repeats them.
   */
  async function signedScopeRequest(params: {
    scope: string;
    grantId: string;
    query?: URLSearchParams;
    payment?: string;
    inProcess: PersonalServerInProcessRead;
    signal?: AbortSignal;
  }): Promise<Response> {
    const signingUri = `${basePath}/${encodeURIComponent(params.scope)}`;
    const authorization = await signMcpGranteeRequest({
      account: options.granteeAccount,
      aud: options.serverOrigin,
      method: "GET",
      uri: signingUri,
      grantId: params.grantId,
    });
    const search = params.query?.toString();
    const url = new URL(
      search ? `${signingUri}?${search}` : signingUri,
      options.serverOrigin,
    ).toString();
    const request = new Request(url, {
      method: "GET",
      headers: {
        Authorization: authorization,
        ...(params.payment ? { "X-PAYMENT": params.payment } : {}),
      },
      signal: params.signal,
    });
    return dispatch(request, options.dataApiDeps, {
      basePath,
      inProcess: params.inProcess,
      includeIncomplete: true,
    });
  }

  /**
   * The whole latest body the handler serves for `scope`, as an HTTP read
   * would return it. Refusals, unavailable answers and payment challenges
   * surface as the handler's status and body. `read` picks how the handler
   * treats this read: a metadata read is never charged, and whether it is
   * logged or reported as fulfilment is the caller's choice.
   */
  async function readWholeScope(params: {
    scope: string;
    grantId: string;
    payment?: string;
    read: Pick<
      PersonalServerInProcessRead,
      "metadataOnly" | "logAccess" | "validateBody" | "beforeBody"
    >;
    signal?: AbortSignal;
  }): Promise<WholeScopeRead> {
    let served: PersonalServerServedRead | undefined;
    const { validateBody } = params.read;
    /** The body the handler parsed and had checked: the one it then serves. */
    let checked: { readonly body: unknown } | undefined;
    const response = await signedScopeRequest({
      scope: params.scope,
      grantId: params.grantId,
      payment: params.payment,
      signal: params.signal,
      inProcess: {
        ...params.read,
        ...(validateBody && {
          validateBody: async (body, view) => {
            await validateBody(body, view);
            checked = { body };
          },
        }),
        onServed: (read) => {
          served = read;
        },
      },
    });
    if (!response.ok) {
      throw new McpDataReadError(
        response.status,
        await parseJsonOrText(response),
      );
    }
    const fromStreamView =
      response.headers.get(STREAM_SYNC_SOURCE_HEADER) === STREAM_SYNC_SOURCE;
    let body: unknown;
    if (checked) {
      ({ body } = checked);
      await response.body?.cancel();
    } else {
      try {
        body = JSON.parse(await response.text());
      } catch {
        throw new McpDataReadError(422, {
          error: "NOT_BLOCK_READABLE",
          message: `Scope "${params.scope}" has no JSON body to read as blocks.`,
          scope: params.scope,
        });
      }
    }
    if (!isPlainObject(body) || typeof body.collectedAt !== "string") {
      throw new McpDataReadError(502, {
        error: "BOUNDED_DATA_UNAVAILABLE",
        message: `Scope "${params.scope}" was served without a collection time.`,
        scope: params.scope,
      });
    }
    return {
      scope: params.scope,
      collectedAt: body.collectedAt,
      body,
      fromStreamView,
      incomplete: response.headers.get("X-Stream-Sync-Complete") === "false",
      served,
    };
  }

  /**
   * Same deletion gate as GET /v1/data/:scope, surfaced as the MCP error
   * shape. Runs before `authorizeScopeRead`, which may settle payment.
   */
  async function assertScopeReadable(
    scope: string,
    entry: ReadDeletionEntry,
  ): Promise<void> {
    try {
      await assertScopeNotDeleted(options.dataApiDeps, scope, entry);
    } catch (err) {
      if (err instanceof ProtocolError) {
        throw new McpDataReadError(err.code, err.toJSON());
      }
      throw err;
    }
  }

  /**
   * Sign a grantee request for `scope` and run the same policy check
   * `/v1/data/:scope` runs. Shared by every grant-gated read below so none of
   * them can drift away from the external read path's authorization.
   */
  async function authorizeScopeRead(params: {
    scope: string;
    grantId: string;
    fileId?: string;
    /**
     * The exact version this read serves (cursor-pinned or latest). A
     * payment-enforcing auth port (self-signing MCP sessions) binds the x402
     * settlement to it; the owner/OAuth path ignores it.
     */
    at?: string;
    /**
     * Optional base64 `X-PAYMENT` proof (x402), forwarded as a header on the
     * in-process read request so a payment-enforcing auth port can settle it.
     * The owner/OAuth path never sets this.
     */
    payment?: string;
    /** A block manifest read: no values, so never charged. */
    metadataOnly?: boolean;
  }): Promise<{ request: Request; authResult?: BuilderReadAuthorization }> {
    const safeScope = encodeURIComponent(params.scope);
    const signingUri = `${basePath}/${safeScope}`;
    const authorization = await signMcpGranteeRequest({
      account: options.granteeAccount,
      aud: options.serverOrigin,
      method: "GET",
      uri: signingUri,
      grantId: params.grantId,
    });
    const url = new URL(signingUri, options.serverOrigin).toString();
    const request = new Request(url, {
      method: "GET",
      headers: {
        Authorization: authorization,
        ...(params.payment ? { "X-PAYMENT": params.payment } : {}),
      },
    });

    try {
      const authResult = await options.dataApiDeps.auth.authorizeBuilderRead({
        request,
        scope: params.scope,
        grantId: params.grantId,
        fileId: params.fileId,
        ...(params.at ? { at: params.at } : {}),
        ...(params.metadataOnly ? { metadataOnly: true } : {}),
      });
      return { request, authResult };
    } catch (err) {
      if (err instanceof ProtocolError) {
        throw new McpDataReadError(err.code, err.toJSON());
      }
      throw err;
    }
  }

  async function writeReadAccessLog(
    request: Request,
    params: {
      scope: string;
      grantId: string;
      authResult?: BuilderReadAuthorization;
    },
  ): Promise<{
    logId: string;
    timestamp: string;
    ipAddress: string;
    userAgent: string;
  }> {
    const logId = options.dataApiDeps.createLogId?.() ?? crypto.randomUUID();
    const timestamp = (
      options.dataApiDeps.now ?? (() => new Date())
    )().toISOString();
    const ipAddress =
      request.headers.get("x-forwarded-for") ??
      request.headers.get("x-real-ip") ??
      "unknown";
    const userAgent = request.headers.get("user-agent") ?? "unknown";
    const write = async () =>
      options.dataApiDeps.accessLogWriter.write({
        logId,
        grantId: params.authResult?.grantId ?? params.grantId,
        builder: params.authResult?.builder ?? options.granteeAccount.address,
        action: "read",
        scope: params.scope,
        timestamp,
        ipAddress,
        userAgent,
      });
    const written = write();
    options.fileSearch?.logging(written);
    await written;
    return { logId, timestamp, ipAddress, userAgent };
  }

  /**
   * A whole scope and its blocks are in memory until `work` ends. `work` passes
   * `turn` to its read, which waits for a turn once the grant is checked.
   */
  async function holdingBody<T>(
    given: AbortSignal | undefined,
    work: (turn: {
      signal?: AbortSignal;
      beforeBody?: () => Promise<void>;
    }) => Promise<T>,
  ): Promise<T> {
    if (!onDemand) return work({});
    let giveBack: (() => void) | undefined;
    try {
      return await work({
        signal: given,
        beforeBody: async () => {
          giveBack = await onDemand.takeTurn(given);
        },
      });
    } finally {
      giveBack?.();
    }
  }

  // Only the immediate continuation of this exact file can use its first
  // page's authorization. Deletion, redaction and logging still run per page.
  let continuation:
    | {
        scope: string;
        grantId: string;
        fileId?: string;
        at: string;
        cursor: string;
        authorization: Awaited<ReturnType<typeof authorizeScopeRead>>;
      }
    | undefined;

  return {
    enforcesPayment: options.enforcesPayment ?? false,
    ...(onDemand &&
      options.dataApiDeps.accountStorageMode?.read() === "switched" && {
        searchPageBytes: LOADED_SEARCH_PAGE_BYTES,
        deadlineAt: onDemand.deadlineAt,
      }),
    async listScopes({ scopePrefix, limit, offset, grantId } = {}) {
      const params = new URLSearchParams();
      if (scopePrefix) params.set("scopePrefix", scopePrefix);
      if (limit !== undefined) params.set("limit", String(limit));
      if (offset !== undefined) params.set("offset", String(offset));
      const query = params.toString();
      const pathWithQuery = query ? `${basePath}?${query}` : basePath;

      const authorization = await signMcpGranteeRequest({
        account: options.granteeAccount,
        aud: options.serverOrigin,
        method: "GET",
        uri: basePath,
        grantId,
      });

      const url = new URL(pathWithQuery, options.serverOrigin).toString();
      const request = new Request(url, {
        method: "GET",
        headers: { Authorization: authorization },
      });

      const response = await dispatch(request, options.dataApiDeps, {
        basePath,
        includeIncomplete: true,
      });

      const body = await parseJsonOrText(response);

      if (!response.ok) {
        throw new McpDataReadError(response.status, body);
      }

      return { status: response.status, ...normalizeListScopesPayload(body) };
    },

    async listOwnerScopes() {
      const all: OwnerScopeSummary[] = [];
      for (let offset = 0; all.length < OWNER_SCOPE_LISTING_CAP;) {
        const page = await listOwnerVisibleScopes(options.dataApiDeps, {
          limit: OWNER_SCOPE_PAGE_SIZE,
          offset,
        });
        all.push(...page.scopes);
        offset += OWNER_SCOPE_PAGE_SIZE;
        if (offset >= page.total || page.scopes.length === 0) break;
      }
      return all;
    },

    async getScopeMetadata(
      scope: string,
      grantId?: string,
    ): Promise<McpScopeMetadata | null> {
      if (options.dataApiDeps.streamSyncRead) {
        if (!grantId) return null;
        // Discovery still checks the signed grantee and scope, but never settles
        // payment, logs a read or asks a resolver to construct a response body.
        await authorizeScopeRead({ scope, grantId, metadataOnly: true });
        // Use the host's local listing selection, never resolve() or a legacy
        // index entry. A record count is not a byte size or block readiness.
        const listInput = {
          canRead: (candidate: string) => candidate === scope,
          // As MCP reads do: a live installed incomplete head is readable.
          includeIncomplete: true,
        };
        const listed = onDemand
          ? (await onDemand.forGrant([scope]).list(listInput)).scopes
          : await options.dataApiDeps.streamSyncRead.listScopes?.(listInput);
        const entry = listed?.find((candidate) => candidate.scope === scope);
        return {
          scope,
          ...(entry?.latestCollectedAt !== undefined
            ? { collectedAt: entry.latestCollectedAt }
            : {}),
        };
      }
      const storage = options.dataApiDeps.storage;
      const entry = storage.findEntry({ scope });
      if (!entry) return null;
      // A tombstoned scope is absent for discovery purposes, exactly like a
      // scope with no local copy; the same gate the HTTP read applies.
      if (await resolveReadDeletion(options.dataApiDeps, scope, entry)) {
        return null;
      }
      const hasBlocks =
        typeof storage.hasScopeBlocks === "function"
          ? await storage.hasScopeBlocks(scope, entry.collectedAt)
          : false;
      return {
        scope,
        collectedAt: entry.collectedAt,
        sizeBytes: entry.sizeBytes,
        hasBlocks,
      };
    },

    async readScopeBlocks({
      scope,
      grantId,
      cursor,
      maxBytes,
      payment,
      blockIds,
      tool,
      signal: given,
      onPage,
    }) {
      if (options.dataApiDeps.streamSyncRead) {
        // The handler answers the read (decision, grant, charge, access log);
        // blocks are paged from the body it served, so a view never pages
        // legacy bytes. Cursors are not pinned to a version: a cursor from an
        // older version fails validation here instead of reading history.
        // The page is built from the body the handler checks and then serves,
        // before it charges or logs. A cursor refused there costs nothing.
        let checkedPage:
          Awaited<ReturnType<typeof readBuiltScopeBlocks>> | undefined;
        let cursorRefused = false;
        let version: number | undefined;
        try {
          const read = await holdingBody(given, ({ signal, beforeBody }) =>
            readWholeScope({
              scope,
              grantId,
              payment,
              signal,
              read: {
                beforeBody,
                validateBody: async (body, served) => {
                  version = served.version;
                  const built = await buildDataBlocksAsync({
                    scope,
                    collectedAt: readCollectedAt(scope, body),
                    content: body,
                  });
                  const paging = {
                    maxBytes: maxBytes ?? 16_384,
                    cursorView: served.fromStreamView
                      ? STREAM_VIEW_CURSOR_VIEW
                      : undefined,
                  };
                  try {
                    checkedPage = await readBuiltScopeBlocks(built, {
                      ...paging,
                      cursor,
                      ...(blockIds?.length ? { blockIds } : {}),
                    });
                  } catch (err) {
                    if (
                      err instanceof DataBlockStorageError &&
                      err.code === "cursor_invalid"
                    ) {
                      cursorRefused = true;
                      throw new ProtocolError(
                        400,
                        "INVALID_CURSOR",
                        "The bounded read cursor is invalid for this scope.",
                        { scope, reason: err.code },
                      );
                    }
                    throw err;
                  }
                  for (
                    let page = checkedPage;
                    onPage?.(page) && page.nextCursor;
                  ) {
                    // Lets others run, and the caller's timer too.
                    await new Promise((resolve) => setTimeout(resolve, 0));
                    given?.throwIfAborted();
                    page = await readBuiltScopeBlocks(built, {
                      ...paging,
                      cursor: page.nextCursor,
                    });
                  }
                },
              },
            }),
          );
          if (!checkedPage) {
            throw new Error(
              "the served page was not checked before settlement",
            );
          }
          const result = checkedPage;
          // One page of a scope completes it only when it is the uncursored,
          // unaddressed read that returned no further page. Each page is
          // charged where the handler charges it; only the completing read is
          // reported as fulfilment, the same as before this path existed.
          if (
            read.served &&
            !cursor &&
            !blockIds?.length &&
            !result.nextCursor
          ) {
            reportPersonalServerReadFulfillment(options.dataApiDeps, {
              builder: read.served.builder,
              fileId: read.served.fileId,
              grantId: read.served.grantId,
              ipAddress: read.served.ipAddress,
              logId: read.served.logId,
              outcome: "served",
              scope,
              servedAt: read.served.servedAt,
              source: "mcp",
              ...(tool ? { tool } : {}),
              userAgent: read.served.userAgent,
            });
          }
          return {
            status: 200,
            ...result,
            ...(onDemand && version !== undefined && { version }),
            ...(onDemand &&
              read.incomplete && {
                incomplete: true as const,
                warnings: [...result.warnings, incompleteWarning(scope)],
              }),
          };
        } catch (err) {
          if (
            cursorRefused ||
            (err instanceof DataBlockStorageError &&
              err.code === "cursor_invalid")
          ) {
            throw new McpDataReadError(400, {
              error: "INVALID_CURSOR",
              message: "The bounded read cursor is invalid for this scope.",
              scope,
              reason: "cursor_invalid",
            });
          }
          throw err;
        }
      }
      const storage = options.dataApiDeps.storage;
      if (!storage.readScopeBlocks) {
        throw new McpDataReadError(503, {
          error: "BOUNDED_DATA_UNAVAILABLE",
          message:
            "Bounded scope data is unavailable while the storage sidecar is missing or still indexing.",
          scope,
        });
      }

      const pinnedCollectedAt = collectedAtFromCursor(scope, cursor);
      const selectedEntry = storage.findEntry({
        scope,
        ...(pinnedCollectedAt ? { at: pinnedCollectedAt } : {}),
      });
      if (!selectedEntry) {
        throw new McpDataReadError(404, {
          error: "NOT_FOUND",
          message: `No data found for scope "${scope}"`,
        });
      }
      // Before authorizeScopeRead: a payment-enforcing auth port settles
      // x402 there, and deleted data must never be charged for.
      await assertScopeReadable(scope, selectedEntry);

      const fileId = selectedEntry.fileId ?? undefined;
      const at = selectedEntry.collectedAt;
      const search =
        !options.enforcesPayment &&
        !options.dataApiDeps.paymentEnabled &&
        payment === undefined &&
        !blockIds?.length &&
        tool === "search_personal_context"
          ? options.fileSearch
          : undefined;
      search?.signal.throwIfAborted();
      const authorize = () =>
        authorizeScopeRead({ scope, grantId, fileId, at, payment });
      const previous = continuation;
      continuation = undefined;
      const reused =
        search &&
        previous &&
        previous.cursor === cursor &&
        previous.scope === scope &&
        previous.grantId === grantId &&
        previous.fileId === fileId &&
        previous.at === at
          ? previous.authorization
          : undefined;
      const authorization = reused ?? (await authorize());
      if (!reused) search?.passed(authorize);
      const { request, authResult } = authorization;

      try {
        const result = await storage.readScopeBlocks(
          scope,
          selectedEntry.collectedAt,
          {
            cursor,
            maxBytes: maxBytes ?? 16_384,
            ...(blockIds?.length ? { blockIds } : {}),
          },
        );
        // A search that ran out of time goes on without this page. Then it is
        // neither logged nor reported: the answer may have left already.
        if (search) given?.throwIfAborted();
        if (search && result.nextCursor)
          continuation = {
            scope,
            grantId,
            fileId,
            at,
            cursor: result.nextCursor,
            authorization,
          };
        const { logId, timestamp, ipAddress, userAgent } =
          await writeReadAccessLog(request, { scope, grantId, authResult });
        const answer = isOwnerView(authResult)
          ? { status: 200, ...result }
          : {
              status: 200,
              ...result,
              blocks: await redactServedBlocksForGrantee(
                storage,
                scope,
                selectedEntry.collectedAt,
                result.blocks,
              ),
            };
        if (search) given?.throwIfAborted();
        // A block-addressed read serves a hand-picked subset, so it never
        // completes the scope the way an uncursored full read does; reporting
        // fulfillment for it would settle the read on partial data.
        if (
          authResult?.grantId &&
          authResult.builder &&
          !cursor &&
          !blockIds?.length &&
          !result.nextCursor
        ) {
          reportPersonalServerReadFulfillment(options.dataApiDeps, {
            builder: authResult.builder,
            fileId: selectedEntry.fileId ?? undefined,
            grantId: authResult.grantId,
            ipAddress,
            logId,
            outcome: "served",
            scope,
            servedAt: timestamp,
            source: "mcp",
            ...(tool ? { tool } : {}),
            userAgent,
          });
        }
        return answer;
      } catch (err) {
        if (err instanceof ProtocolError) {
          throw new McpDataReadError(err.code, err.toJSON());
        }
        if (err instanceof Error) {
          const code = dataBlockStorageErrorCode(err);
          const status = code === "cursor_invalid" ? 400 : 503;
          throw new McpDataReadError(status, {
            error:
              code === "cursor_invalid"
                ? "INVALID_CURSOR"
                : "BOUNDED_DATA_UNAVAILABLE",
            message:
              code === "cursor_invalid"
                ? "The bounded read cursor is invalid for this scope."
                : "Bounded scope data is unavailable while the storage sidecar is missing or still indexing.",
            scope,
            ...(code ? { reason: code } : {}),
          });
        }
        throw err;
      }
    },

    async readBlockManifest({ scope, grantId, signal: given }) {
      if (options.dataApiDeps.streamSyncRead) {
        try {
          // A table of contents carries no values: grant-gated and logged,
          // never charged, never reported as fulfilment.
          return await holdingBody(given, async ({ signal, beforeBody }) => {
            let manifest: DataBlockManifest | null = null;
            const build = async (collectedAt: string, content: unknown) => {
              ({ manifest } = await buildDataBlocksAsync({
                scope,
                collectedAt,
                content,
              }));
            };
            const read = await readWholeScope({
              scope,
              grantId,
              signal,
              read: {
                metadataOnly: true,
                beforeBody,
                // Built here, so that the handler checks the grant after it.
                ...(onDemand && {
                  validateBody: (body: unknown) =>
                    build(readCollectedAt(scope, body), body),
                }),
              },
            });
            if (!onDemand) await build(read.collectedAt, read.body);
            const built = manifest as DataBlockManifest | null;
            return built && onDemand && read.incomplete
              ? {
                  ...built,
                  warnings: [...built.warnings, incompleteWarning(scope)],
                }
              : built;
          });
        } catch (err) {
          if (err instanceof McpDataReadError && err.status === 404)
            return null;
          throw err;
        }
      }
      const storage = options.dataApiDeps.storage;
      if (!storage.readBlockManifest) return null;

      const selectedEntry = storage.findEntry({ scope });
      if (!selectedEntry) {
        throw new McpDataReadError(404, {
          error: "NOT_FOUND",
          message: `No data found for scope "${scope}"`,
        });
      }
      await assertScopeReadable(scope, selectedEntry);

      const { request, authResult } = await authorizeScopeRead({
        scope,
        grantId,
        fileId: selectedEntry.fileId ?? undefined,
        metadataOnly: true,
      });
      let manifest;
      try {
        manifest = await storage.readBlockManifest(
          scope,
          selectedEntry.collectedAt,
        );
      } catch (err) {
        if (err instanceof ProtocolError) {
          throw new McpDataReadError(err.code, err.toJSON());
        }
        throw err;
      }
      // Logged like any other grant-gated read, but never reported as a read
      // fulfillment: a table of contents carries no block values.
      await writeReadAccessLog(request, { scope, grantId, authResult });
      if (manifest && !isOwnerView(authResult)) {
        return {
          ...manifest,
          blocks: redactBlockRefsForGrantee(
            manifest.blocks,
            await resolveBlockRedactionContext(
              storage,
              scope,
              selectedEntry.collectedAt,
              manifest.blocks,
            ),
          ),
        };
      }
      return manifest;
    },

    async readRawScopeFile({ scope, grantId, at, fileId, payment }) {
      const streamSync = Boolean(options.dataApiDeps.streamSyncRead);
      if (!streamSync) {
        const storage = options.dataApiDeps.storage;
        const selectedEntry = storage.findEntry({
          scope,
          ...(fileId ? { fileId } : {}),
          ...(at ? { at } : {}),
        });
        if (!selectedEntry) {
          throw new McpDataReadError(404, {
            error: "NOT_FOUND",
            message: `No data found for scope "${scope}"`,
          });
        }
      }

      const safeScope = encodeURIComponent(scope);
      const signingUri = `${basePath}/${safeScope}`;
      const query = new URLSearchParams({ content: "raw" });
      if (fileId) query.set("fileId", fileId);
      if (at) query.set("at", at);
      query.set("grantId", grantId);

      const authorization = await signMcpGranteeRequest({
        account: options.granteeAccount,
        aud: options.serverOrigin,
        method: "GET",
        uri: signingUri,
        grantId,
      });
      const url = new URL(
        `${signingUri}?${query.toString()}`,
        options.serverOrigin,
      ).toString();
      const request = new Request(url, {
        method: "GET",
        headers: {
          Authorization: authorization,
          ...(payment ? { "X-PAYMENT": payment } : {}),
        },
      });

      // A raw read is never fulfilment, so the served-read callback is inert.
      // The handler refuses a view-served name (409 STREAM_VIEW_NOT_RAW)
      // before it charges, logs or serves anything. The file it selected is
      // the file whose bytes it serves, and that is the identity reported.
      let selected: { fileId?: string; collectedAt: string } | undefined;
      const response = await dispatch(request, options.dataApiDeps, {
        basePath,
        includeIncomplete: true,
        inProcess: {
          onServed: () => {},
          onRawSelected: (file) => {
            selected = file;
          },
        },
      });
      if (!response.ok) {
        throw new McpDataReadError(
          response.status,
          await parseJsonOrText(response),
        );
      }

      const mimeType =
        response.headers.get("content-type") ?? "application/octet-stream";
      if (mimeType.includes("application/json")) {
        throw new McpDataReadError(400, {
          error: "NOT_BINARY_SCOPE",
          message: `Scope "${scope}" does not expose raw binary content.`,
        });
      }

      const bytes = new Uint8Array(await response.arrayBuffer());
      const contentDisposition = response.headers.get("content-disposition");
      const metadataHeader = response.headers.get("x-vana-metadata");
      return {
        status: response.status,
        scope,
        collectedAt: selected?.collectedAt ?? "",
        fileId: selected?.fileId,
        mimeType,
        filename: filenameFromContentDisposition(contentDisposition),
        sizeBytes: bytes.byteLength,
        contentBase64: bytesToBase64(bytes),
        metadata: parseMetadataHeader(metadataHeader),
      };
    },
  };
}

async function parseJsonOrText(response: Response): Promise<unknown> {
  const text = await response.text();
  try {
    return text ? JSON.parse(text) : null;
  } catch {
    return text;
  }
}

function collectedAtFromCursor(
  scope: string,
  cursor: string | undefined,
): string | undefined {
  if (!cursor) return undefined;
  const decoded = decodeDataBlockCursor(cursor);
  if (!decoded.ok || decoded.cursor.scope !== scope) return undefined;
  return decoded.cursor.collectedAt;
}

function dataBlockStorageErrorCode(err: Error): string | undefined {
  if (!("code" in err)) return undefined;
  const code = (err as { code?: unknown }).code;
  return typeof code === "string" ? code : undefined;
}

function normalizeListScopesPayload(
  body: unknown,
): Omit<McpDataListResult, "status"> {
  if (typeof body !== "object" || body === null) {
    return { scopes: [], total: 0, limit: 0, offset: 0 };
  }
  const payload = body as {
    scopes?: unknown;
    total?: unknown;
    limit?: unknown;
    offset?: unknown;
  };
  const scopes = Array.isArray(payload.scopes)
    ? payload.scopes.filter(isScopeSummary)
    : [];
  return {
    scopes,
    total: typeof payload.total === "number" ? payload.total : scopes.length,
    limit: typeof payload.limit === "number" ? payload.limit : scopes.length,
    offset: typeof payload.offset === "number" ? payload.offset : 0,
  };
}

function isScopeSummary(value: unknown): value is ScopeSummary {
  if (typeof value !== "object" || value === null) {
    return false;
  }
  const summary = value as {
    scope?: unknown;
    latestCollectedAt?: unknown;
    versionCount?: unknown;
  };
  return (
    typeof summary.scope === "string" &&
    typeof summary.latestCollectedAt === "string" &&
    typeof summary.versionCount === "number"
  );
}
