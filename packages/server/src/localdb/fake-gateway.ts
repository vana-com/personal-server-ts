// A fake registry gateway over `fetch`, for tests of the batch commit. It
// implements the wire contract of POST /v1/data/batch and of `requires` on
// POST /v1/data, in memory, so the real gateway adapter and the real publish
// driver run against it. Signatures are not checked.
import {
  TOMBSTONE_DATA_HASH,
  TOMBSTONE_METADATA_HASH,
  computeDataPointId,
} from "@opendatalabs/personal-server-ts-core/sync";

import {
  countFencedLogScopes,
  fencingLogScope,
} from "@opendatalabs/personal-server-ts-stream-sync";

/** `signature` is the signer's; a row a test writes directly has none. */
type Version = {
  dataHash: string;
  metadataHash: string;
  signature?: string;
  exclusive?: boolean;
};

type BatchRow = {
  scope: string;
  expectedVersion: string;
  dataHash: string;
  metadataHash: string;
  signature?: string;
  expectedHeadDataHash?: string;
  expectedHeadAbsent?: boolean;
};

type Requirement = {
  scope: string;
  expectedVersion: string;
  notDeleted: boolean;
  expectedDataHash?: string;
};

type FailedRequirement = {
  scope: string;
  reason: "absent" | "deleted" | "version-mismatch" | "data-hash-mismatch";
  expectedVersion: string;
};

export type GatewayCall =
  /** OPTIONS /v1/data/batch: a read of the batch policy. */
  | { readonly kind: "policy" }
  | { readonly kind: "read"; readonly scope: string }
  | { readonly kind: "list" }
  | {
      readonly kind: "delete";
      readonly scope: string;
      readonly body: Record<string, unknown>;
    }
  | {
      readonly kind: "post";
      readonly scope: string;
      readonly body: Record<string, unknown>;
    }
  | {
      readonly kind: "batch";
      readonly body: {
        rows: BatchRow[];
        requires: Requirement[];
      };
      readonly raw: string;
    };

export interface FakeGatewayOptions {
  readonly owner: string;
  /** A row is a tombstone (its `deletedAt` is set) when this says so. */
  readonly isTombstone: (version: Version) => boolean;
  /** Status of the batch route: 404 or 405 stand for a gateway without it. */
  readonly batchRoute?: "present" | 404 | 405;
  /** How the gateway answers a batch row it already holds. */
  readonly replay?: "stale" | "created";
  /**
   * The body of a failed condition: the final contract's (with a reason), the
   * batch prototype's, the single write's, or none.
   */
  readonly failureBody?: "final" | "batch" | "single" | "none";
  /**
   * A row that names the head's own version overwrites the head, as the real
   * gateway refreshes a pending row, unless the row's head fence refuses it.
   */
  readonly refresh?: boolean;
  /**
   * The bounds the gateway advertises in `Batch-Policy` on every answer of the
   * batch route (a preflight included) and enforces with a 400. Absent: 16
   * rows, 16 conditions, 64 KiB.
   */
  readonly policy?: {
    rows: number;
    requires: number;
    bytes: number;
    /**
     * Advertised as `lockedScopes` and enforced with a 422, as the registry
     * does: a batch whose written rows fence at least one log row it does not
     * write holds at most this many rows plus distinct such log rows.
     */
    lockedScopes?: number;
  };
  /** `false`: the batch route sends no `Batch-Policy` (it still enforces it). */
  readonly advertisePolicy?: boolean;
  /**
   * The registry's connection-log fence: a write that is not a tombstone, to a
   * stream row of a connection whose log row exists, loses with a 409. So does
   * one whose log row the same batch names, whatever becomes of that log row
   * (it is no committed log write). Every write the registry would apply is
   * fenced, an append and a refresh of a pending row alike; a replay and a
   * sequence conflict are answered as before. The
   * scope grammar is the registry's own, shared with the client's lock-budget
   * counting rather than the more permissive legacy read parser.
   */
  readonly connectionLogFence?: boolean;
}

export function createFakeGateway(options: FakeGatewayOptions) {
  const versions = new Map<string, Version[]>();
  const scopeOfId = new Map<string, string>();
  const calls: GatewayCall[] = [];
  const spurious = new Set<string>();
  const failFences = new Set<string>();
  const stickyFences = new Set<string>();
  let batchRoute = options.batchRoute;
  const policy = {
    rows: 16,
    requires: 16,
    bytes: 65_536,
    ...options.policy,
  };
  const policyHeader = `rows=${policy.rows};bytes=${policy.bytes};requires=${policy.requires}${
    options.policy?.lockedScopes === undefined
      ? ""
      : `;lockedScopes=${options.policy.lockedScopes}`
  }`;
  const gateway = {
    calls,
    versions,
    /** Runs in every batch request, before the gateway looks at it. */
    beforeBatch: undefined as
      | undefined
      | ((body: GatewayCall & { kind: "batch" }) => Promise<void> | void),
    /** The gateway applies the next batch, then the reply is lost. */
    dropNextBatchReply: false,
    /** The next batch answers this scope's row as a conflict without writing. */
    refuseOnce(scope: string) {
      spurious.add(scope);
    },
    /** The next batch that names this scope as a condition fails it (version-mismatch). */
    failFenceOnce(scope: string) {
      failFences.add(scope);
    },
    /** The gateway loses or gains the batch route (a rollback, a deploy). */
    setBatchRoute(route: "present" | 404 | 405) {
      batchRoute = route;
    },
    /** Every batch that names this scope as a condition fails it. */
    failFenceAlways(scope: string) {
      stickyFences.add(scope);
    },
    /** The head of a scope changes content without a new version (a refresh). */
    replaceHead(scope: string, version: Version) {
      const rows = versions.get(scope)!;
      rows[rows.length - 1] = version;
    },
    write(scope: string, version: Version) {
      const rows = versions.get(scope) ?? [];
      rows.push(version);
      versions.set(scope, rows);
      scopeOfId.set(computeDataPointId(options.owner, scope), scope);
    },
    rowsOf: (scope: string) => versions.get(scope)?.length ?? 0,
    batches: () =>
      calls.filter(
        (call): call is GatewayCall & { kind: "batch" } =>
          call.kind === "batch",
      ),
    fetch: (async (input: string, init?: RequestInit) => {
      const url = new URL(input);
      const method = init?.method ?? "GET";
      const json = (status: number, body: unknown) =>
        new Response(JSON.stringify(body), {
          status,
          headers:
            url.pathname === "/v1/data/batch" &&
            batchRoute !== 404 &&
            batchRoute !== 405 &&
            options.advertisePolicy !== false
              ? { "batch-policy": policyHeader }
              : {},
        });
      // A preflight: the batch route answers it with its policy; a gateway
      // without the route answers it from another route, with none.
      if (method === "OPTIONS") {
        calls.push({ kind: "policy" });
        return new Response(null, {
          status: 204,
          headers:
            batchRoute !== 404 &&
            batchRoute !== 405 &&
            options.advertisePolicy !== false
              ? { "batch-policy": policyHeader }
              : {},
        });
      }
      const rowJson = (scope: string) => {
        const rows = versions.get(scope)!;
        const head = rows[rows.length - 1]!;
        return {
          scope,
          expectedVersion: String(rows.length),
          dataHash: head.dataHash,
          metadataHash: head.metadataHash,
          ...(options.isTombstone(head) && { deletedAt: "2026-01-01" }),
        };
      };
      /**
       * The log row that makes this write lose, when the fence is on: the log
       * row exists, or the request names it (`named`), whatever the request
       * makes of it.
       */
      const fencedBy = (
        scope: string,
        version: Version,
        named: ReadonlySet<string>,
      ): string | null => {
        if (!options.connectionLogFence || options.isTombstone(version))
          return null;
        const log = fencingLogScope(scope);
        return log !== null && (named.has(log) || versions.has(log))
          ? log
          : null;
      };
      const failure = (failed: FailedRequirement) => {
        const { scope, reason, expectedVersion } = failed;
        const rows = versions.get(scope);
        const deleted = rows
          ? options.isTombstone(rows[rows.length - 1]!)
          : false;
        const latest = rows ? String(rows.length) : null;
        if (options.failureBody === "none") return { success: false };
        if (options.failureBody === "batch") {
          return {
            success: false,
            requires: { ok: false, scope, version: latest, deleted },
          };
        }
        return {
          error: "precondition_failed",
          requires: {
            ...(options.failureBody !== "single" && { reason }),
            scope,
            expectedVersion,
            latestVersion: latest,
            deleted,
          },
        };
      };
      /** The first condition that fails, in request order, and why. */
      const requirementFails = (
        requires: Requirement[],
      ): FailedRequirement | undefined => {
        for (const req of requires) {
          const rows = versions.get(req.scope);
          const fail = (reason: FailedRequirement["reason"]) => ({
            scope: req.scope,
            reason,
            expectedVersion: req.expectedVersion,
          });
          if (failFences.delete(req.scope) || stickyFences.has(req.scope)) {
            return fail("version-mismatch");
          }
          if (!rows) return fail("absent");
          const head = rows[rows.length - 1]!;
          if (req.notDeleted && options.isTombstone(head)) {
            return fail("deleted");
          }
          if (String(rows.length) !== req.expectedVersion) {
            return fail("version-mismatch");
          }
          if (
            req.expectedDataHash !== undefined &&
            req.expectedDataHash.toLowerCase() !== head.dataHash.toLowerCase()
          ) {
            return fail("data-hash-mismatch");
          }
        }
        return undefined;
      };

      if (method === "GET" && url.pathname === "/v1/data") {
        calls.push({ kind: "list" });
        return json(200, {
          data: { dataPoints: [...versions.keys()].map(rowJson) },
          pagination: { hasMore: false, nextCursor: null },
        });
      }
      if (method === "GET") {
        const scope = scopeOfId.get(url.pathname.split("/").pop()!);
        calls.push({ kind: "read", scope: scope ?? url.pathname });
        return scope && versions.has(scope)
          ? json(200, rowJson(scope))
          : json(404, {});
      }
      const raw = String(init?.body);
      const body = JSON.parse(raw);

      if (method === "DELETE") {
        const scope = scopeOfId.get(url.pathname.split("/").pop()!);
        calls.push({ kind: "delete", scope: body.scope, body });
        if (!scope) return json(404, {});
        const rows = versions.get(scope)!;
        const head = rows.at(-1)!;
        if (options.isTombstone(head))
          return json(410, { data: rowJson(scope) });
        const version = Number(body.expectedVersion);
        // Refresh is permitted only when neither the request nor the slot is exclusive.
        if (
          version !== rows.length + 1 &&
          !(
            options.refresh &&
            body.exclusive !== true &&
            head.exclusive !== true &&
            version === rows.length
          )
        )
          return json(409, { currentExpectedVersion: String(rows.length) });
        const tombstone = {
          dataHash: TOMBSTONE_DATA_HASH,
          metadataHash: TOMBSTONE_METADATA_HASH,
          signature: body.signature,
          ...(body.exclusive === true && { exclusive: true }),
        };
        if (version === rows.length) gateway.replaceHead(scope, tombstone);
        else gateway.write(scope, tombstone);
        return json(200, { data: rowJson(scope) });
      }

      if (url.pathname === "/v1/data") {
        calls.push({ kind: "post", scope: body.scope, body });
        const rows = versions.get(body.scope) ?? [];
        if (Array.isArray(body.requires)) {
          const bad = requirementFails(body.requires);
          if (bad) {
            return json(409, failure(bad));
          }
        }
        if (Number(body.expectedVersion) !== rows.length + 1) {
          return json(409, { latestVersion: String(rows.length) });
        }
        const log = fencedBy(body.scope, body, new Set());
        if (log !== null) {
          return json(409, {
            success: false,
            code: "connection-log-exists",
            logScope: log,
            latestVersion: String(rows.length),
          });
        }
        gateway.write(body.scope, {
          dataHash: body.dataHash,
          metadataHash: body.metadataHash,
          signature: body.signature,
          ...(body.exclusive === true && { exclusive: true }),
        });
        return json(201, { success: true });
      }

      // POST /v1/data/batch
      const call = { kind: "batch" as const, body, raw };
      calls.push(call);
      if (batchRoute === 404 || batchRoute === 405) {
        return json(batchRoute, { error: "not here" });
      }
      await gateway.beforeBatch?.(call);
      // As the gateway: 1 to `maxRows` rows, or none when `requires` names
      // something, and at most `maxRequires` conditions.
      const maxRows = policy.rows;
      const maxRequires = policy.requires;
      const hasRequires =
        Array.isArray(body.requires) && body.requires.length > 0;
      if (
        !Array.isArray(body.rows) ||
        (body.rows.length === 0 && !hasRequires) ||
        body.rows.length > maxRows
      ) {
        return json(400, {
          success: false,
          error: `rows must be an array of 1 to ${maxRows} entries (0 when requires is not empty)`,
        });
      }
      if (hasRequires && body.requires.length > maxRequires) {
        return json(400, {
          success: false,
          error: `requires has at most ${maxRequires} entries`,
        });
      }
      const lockedScopes = options.policy?.lockedScopes;
      if (lockedScopes !== undefined) {
        const fences = countFencedLogScopes(
          body.rows as BatchRow[],
          options.isTombstone,
        );
        if (fences > 0 && body.rows.length + fences > lockedScopes) {
          return json(422, {
            success: false,
            error: `rows plus the connection log rows they fence lock ${body.rows.length + fences} scopes; the limit is ${lockedScopes}`,
          });
        }
      }
      const requestScopes = new Set<string>(
        body.rows.map((row: BatchRow) => row.scope),
      );
      const requires: Requirement[] = body.requires ?? [];
      // One all-or-nothing transaction. Conditions on rows the request does
      // not write are judged first; those on rows it writes, on the state it
      // would commit.
      const bad = requirementFails(
        requires.filter((req) => !requestScopes.has(req.scope)),
      );
      if (bad) return json(409, failure(bad));
      const before = new Map(
        [...requestScopes].map((scope) => [
          scope,
          versions.has(scope) ? [...versions.get(scope)!] : undefined,
        ]),
      );
      const results = body.rows.map((row: BatchRow) => {
        const rows = versions.get(row.scope) ?? [];
        const head = rows[rows.length - 1];
        if (spurious.delete(row.scope)) {
          return {
            scope: row.scope,
            status: 409,
            reason: "stale",
            latestVersion: String(rows.length),
            latestDataHash: head?.dataHash ?? null,
          };
        }
        // A replay is the same data hash and the same signature, as the
        // registry judges one (`replaysStoredRow`; a batch is never
        // `exclusive`): another signer's row at that version is a conflict.
        const isReplay =
          Number(row.expectedVersion) === rows.length &&
          head?.dataHash === row.dataHash &&
          head.signature?.toLowerCase() === row.signature?.toLowerCase();
        if (isReplay && options.replay === "created") {
          return {
            scope: row.scope,
            status: 201,
            version: row.expectedVersion,
          };
        }
        // What the registry would apply (an append, or a refresh of the
        // pending head) is judged by the connection-log fence first.
        const applies =
          !isReplay &&
          (Number(row.expectedVersion) === rows.length + 1 ||
            (options.refresh &&
              head?.exclusive !== true &&
              Number(row.expectedVersion) === rows.length));
        if (applies && fencedBy(row.scope, row, requestScopes) !== null) {
          return {
            scope: row.scope,
            status: 409,
            reason: "log-exists",
            latestVersion: String(rows.length),
            latestDataHash: null,
          };
        }
        if (
          !isReplay &&
          row.expectedHeadAbsent === true &&
          head !== undefined
        ) {
          return {
            scope: row.scope,
            status: 409,
            reason: "stale",
            latestVersion: String(rows.length),
            latestDataHash: head.dataHash,
          };
        }
        const fence = row.expectedHeadDataHash;
        if (
          !isReplay &&
          fence !== undefined &&
          (head === undefined ||
            head.dataHash.toLowerCase() !== fence.toLowerCase())
        ) {
          return {
            scope: row.scope,
            status: 409,
            reason: "head-mismatch",
            latestVersion: String(rows.length),
            latestDataHash: head?.dataHash ?? null,
          };
        }
        if (Number(row.expectedVersion) === rows.length + 1) {
          gateway.write(row.scope, {
            dataHash: row.dataHash,
            metadataHash: row.metadataHash,
            signature: row.signature,
          });
          return {
            scope: row.scope,
            status: 201,
            version: row.expectedVersion,
            written: true,
          };
        }
        if (
          options.refresh &&
          head?.exclusive !== true &&
          !isReplay &&
          Number(row.expectedVersion) === rows.length
        ) {
          gateway.replaceHead(row.scope, {
            dataHash: row.dataHash,
            metadataHash: row.metadataHash,
            signature: row.signature,
          });
          return {
            scope: row.scope,
            status: 201,
            version: row.expectedVersion,
            written: true,
          };
        }
        return {
          scope: row.scope,
          status: 409,
          reason:
            Number(row.expectedVersion) > rows.length + 1 ? "gap" : "stale",
          latestVersion: String(rows.length),
          latestDataHash: head?.dataHash ?? null,
        };
      });
      // The transaction rolls back: nothing of the request is written.
      const rollBack = () => {
        for (const [scope, rows] of before) {
          if (rows === undefined) versions.delete(scope);
          else versions.set(scope, rows);
        }
      };
      if (results.some((r: { status: number }) => r.status === 409)) {
        rollBack();
        // A lost reply is lost whatever the gateway answered: a resend of a
        // request the gateway already holds is answered, and that answer lost.
        if (gateway.dropNextBatchReply) {
          gateway.dropNextBatchReply = false;
          throw new TypeError("fetch failed");
        }
        // The row that lost keeps its reason; a replay stays stored (201);
        // every row this request wrote is rolled back (424).
        return json(409, {
          success: false,
          error: "conflict",
          results: results.map(
            ({ written, ...r }: { written?: boolean; scope: string }) =>
              written ? { scope: r.scope, status: 424 } : r,
          ),
        });
      }
      const after = requirementFails(
        requires.filter((req) => requestScopes.has(req.scope)),
      );
      if (after) {
        rollBack();
        return json(409, failure(after));
      }
      if (gateway.dropNextBatchReply) {
        gateway.dropNextBatchReply = false;
        throw new TypeError("fetch failed");
      }
      return json(200, {
        success: true,
        results: results.map(
          ({ written: _, ...r }: { written?: boolean }) => r,
        ),
        requires: { ok: true },
      });
    }) as unknown as typeof fetch,
  };
  return gateway;
}
