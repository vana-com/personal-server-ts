import { checkMinimumEra } from "./settings.js";
import { ownerPk } from "./lookup.js";
import { setTimeout as sleep } from "node:timers/promises";
import {
  approveMcpConnection,
  buildMcpOAuthAuthorization,
  denyMcpScopeAccessRequest,
  includesMcpGrants,
  isDynamicMcpClientId,
  isMcpApprovalOutdated,
  isMcpApprovalRepeated,
  MCP_REFRESH_TTL_MS,
  MCP_TOKEN_TTL_MS,
  McpOAuthAuthorizationError,
  McpOAuthConflictError,
  nextMcpConnectionRevision,
  requestMcpScopeAccess,
  verifyPkceS256,
  type McpConnectionBinding,
  type McpConnectionRecord,
  type McpConnectionStore,
  type McpOAuthAuthorizationRecord,
  type McpOAuthClientRecord,
  type McpOAuthTokenOutput,
  type McpOAuthTransactions,
} from "@opendatalabs/personal-server-ts-core/mcp";
import { createRecordCodec } from "./record-codec.js";
import {
  createMemoryStateTable,
  type MemoryTableLimits,
} from "./memory-state-table.js";
import {
  raiseSignInEra,
  readSignInEra,
  SignInUnavailableError,
} from "./sign-in-era.js";
import { copyKey, type SignInKeys } from "./sign-in-keys.js";
import { createSignInTokens } from "./sign-in-tokens.js";
import {
  ConditionFailed,
  type Key,
  type StateTable,
  type WriteOp,
} from "./state-table.js";

const HOUR_MS = 60 * 60 * 1000;
const DAY_MS = 24 * HOUR_MS;
/** How long records stay after they stop working. */
const KEEP_SIGN_IN_MS = HOUR_MS;
const KEEP_REVOKED_MS = 30 * DAY_MS;
// Keep abandoned DCR requests within the anonymous table budget.
const UNUSED_CLIENT_MS = DAY_MS;
const ACTIVE_CLIENT_MS = 90 * DAY_MS;

const MAX_REFRESH_GRACE_SECONDS = 60;
const MAX_ATTEMPTS = 25;
const MAX_OWNER_CONNECTIONS = 100;
const LINKS_PER_PAGE = 32;
// At most this many links are read per listing, whatever their status.
const MAX_SCANNED_LINKS = 1_024;
const CONNECTION_LOOKUPS = 8;
const UUID = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;

export interface HostedSignInOptions {
  table: StateTable;
  /** Part of what a record is bound to. Another name cannot read the records. */
  tableName: string;
  keys: SignInKeys;
  /** From the image. A table with a lower sign-in era is not served. */
  minimumEra: number;
  /**
   * For this long after a refresh, repeating it returns the same pair again and
   * the previous access token still works, so one lost reply does not sign the
   * client out. Meanwhile a stolen old token works too. 0 is off, the default.
   */
  refreshGraceSeconds?: number;
  now?: () => Date;
}

export interface HostedSignIn extends McpOAuthTransactions {
  ownerConnections(
    owner: McpConnectionBinding["owner"],
    onTruncated?: () => void,
  ): Promise<McpConnectionRecord[]>;
  /** Throws `SignInUnavailableError` while this table must not be served. */
  assertServable(): Promise<void>;
  /** Only an authentic token from the current era can name a revoked connection. */
  wasRevoked(accessToken: string): Promise<boolean>;
}

/** The current token pair. Times are Unix milliseconds. */
interface TokenState {
  /** 1 for the pair the sign-in code gave, one more for each refresh. */
  generation: number;
  rotatedAt: number;
  accessExpiresAt: number;
  previousAccessExpiresAt: number;
  refreshExpiresAt: number;
  /** An old refresh token came back, so none may work any more. */
  refreshCancelled: boolean;
}

interface StoredConnection {
  /** The pending connection ends with its authorization, before TTL cleanup. */
  pendingUntil?: string;
  connection: McpConnectionRecord;
  binding: McpConnectionBinding | null;
  /** Null until the code is redeemed, and again once revoked. */
  tokens: TokenState | null;
}

interface StoredSignIn {
  era: number;
  authorization: McpOAuthAuthorizationRecord;
}

interface Loaded<T> {
  value: T;
  rev: number;
}

/**
 * Sign-in state that any number of front doors share. Each change reads the
 * records, decides, and writes all of them on condition that none changed
 * since; whoever loses that race reads again and decides again.
 */
export function createHostedSignIn(options: HostedSignInOptions): HostedSignIn {
  const { table, minimumEra } = options;
  const graceMs = (options.refreshGraceSeconds ?? 0) * 1000;
  if (!(graceMs >= 0 && graceMs <= MAX_REFRESH_GRACE_SECONDS * 1000))
    throw new Error(`Refresh grace is 0 to ${MAX_REFRESH_GRACE_SECONDS} s`);
  checkMinimumEra(minimumEra);
  const codec = createRecordCodec({
    key: options.keys.state,
    table: options.tableName,
  });
  const credentials = createSignInTokens(options.keys.tokens);
  const lookupKey = copyKey(options.keys.lookup);
  const clock = () => options.now?.() ?? new Date();
  const nowMs = () => clock().getTime();
  const currentEra = () => readSignInEra({ table, codec }, minimumEra);

  const connectionKey = (id: string): Key => ({ pk: `C#${id}`, sk: "conn" });
  const signInKey = (id: string): Key => ({ pk: `A#${id}`, sk: "auth" });
  const clientKey = (id: string): Key => ({ pk: `N#${id}`, sk: "client" });
  const linkKey = (binding: McpConnectionBinding, id: string): Key => ({
    pk: ownerPk(lookupKey, binding.owner),
    sk: `C#${id}`,
  });

  async function load<T>(key: Key): Promise<Loaded<T> | null> {
    const item = await table.get(key);
    return item && { value: codec.open(item) as T, rev: item.rev };
  }
  async function loadConnection(id: string) {
    if (!UUID.test(id)) return null;
    const stored = await load<StoredConnection>(connectionKey(id));
    if (!stored) return null;
    const { connection, pendingUntil } = stored.value;
    if (
      connection.status === "pending" &&
      (!pendingUntil || !isFuture(pendingUntil, nowMs()))
    )
      return null;
    if (
      connection.status === "revoked" &&
      (!connection.revokedAt ||
        !(Date.parse(connection.revokedAt) + KEEP_REVOKED_MS > nowMs()))
    )
      return null;
    return stored;
  }
  const loadSignIn = async (id: string) =>
    UUID.test(id) ? load<StoredSignIn>(signInKey(id)) : null;

  /** Creates the record, or replaces exactly the one that was loaded. */
  function put(
    key: Key,
    value: unknown,
    previous: { rev: number } | null,
    deleteAtMs?: number,
  ): WriteOp {
    const ttl = deleteAtMs && { ttl: Math.ceil(deleteAtMs / 1000) };
    const rev = (previous?.rev ?? 0) + 1;
    return {
      op: "put",
      item: codec.seal({ ...key, rev, ...ttl, value }),
      if: previous ? { rev: previous.rev } : "absent",
    };
  }
  const putSignIn = (value: StoredSignIn, previous: { rev: number } | null) =>
    put(
      signInKey(value.authorization.id),
      value,
      previous,
      Date.parse(value.authorization.expiresAt) + KEEP_SIGN_IN_MS,
    );
  const putConnection = (
    value: StoredConnection,
    previous: { rev: number } | null,
    deleteAtMs?: number,
  ) => {
    // Leave room below the 400 KiB item limit for keys, rotation and revoke.
    if (
      value.connection.status !== "revoked" &&
      Buffer.byteLength(JSON.stringify(value.connection)) > 390 * 1024
    )
      throw new McpOAuthConflictError("The connection is too large");
    return put(connectionKey(value.connection.id), value, previous, deleteAtMs);
  };

  async function loadClient(clientId: string) {
    if (!isDynamicMcpClientId(clientId)) return null;
    const stored = await load<McpOAuthClientRecord & { expiresAtMs?: number }>(
      clientKey(clientId),
    );
    if (!stored) return null;
    const { expiresAtMs, ...record } = stored.value;
    const until =
      expiresAtMs ?? Date.parse(record.createdAt) + UNUSED_CLIENT_MS;
    return until > nowMs() ? { value: record, rev: stored.rev } : null;
  }

  // Rotate the registration in the same conditional write as the token pair.
  // Legacy HTTPS clients have no DCR record.
  async function extendClient(
    clientId: string,
    at: number,
  ): Promise<WriteOp[]> {
    if (!isDynamicMcpClientId(clientId)) return [];
    const client = await loadClient(clientId);
    if (!client)
      throw new McpOAuthAuthorizationError(
        "invalid_client",
        "Unknown or expired MCP client",
      );
    const expiresAtMs = at + ACTIVE_CLIENT_MS;
    return [
      put(
        clientKey(clientId),
        { ...client.value, expiresAtMs },
        client,
        expiresAtMs,
      ),
    ];
  }

  const pairOf = (
    connectionId: string,
    tokens: TokenState,
    era: number,
  ): McpOAuthTokenOutput => ({
    accessToken: credentials.token(
      "access",
      {
        connectionId,
        generation: tokens.generation,
        expiresAt: tokens.accessExpiresAt,
      },
      era,
    ),
    refreshToken: credentials.token(
      "refresh",
      {
        connectionId,
        generation: tokens.generation,
        expiresAt: tokens.refreshExpiresAt,
      },
      era,
    ),
    expiresIn: Math.max(
      0,
      Math.floor((tokens.accessExpiresAt - nowMs()) / 1000),
    ),
  });

  return {
    async assertServable() {
      await currentEra();
    },

    async wasRevoked(accessToken) {
      const token = credentials.readToken(
        "access",
        accessToken,
        await currentEra(),
      );
      return (
        !!token &&
        (await loadConnection(token.connectionId))?.value.connection.status ===
          "revoked"
      );
    },

    async createPending(input) {
      const era = await currentEra();
      const { connection, authorization } = await buildMcpOAuthAuthorization(
        input,
        // Only for a `/mcp/<token>` URL, which OAuth does not return.
        { publicOrigin: "", now: clock },
      );
      // The tokens follow from `TokenState`; none is stored, not even hashed.
      delete connection.tokenExpiresAt;
      const pending: StoredConnection = {
        pendingUntil: authorization.expiresAt,
        connection: { ...connection, tokenHash: "" },
        binding: null,
        tokens: null,
      };
      const deleteAt = Date.parse(authorization.expiresAt) + KEEP_SIGN_IN_MS;
      await table.write([
        putConnection(pending, null, deleteAt),
        putSignIn({ era, authorization }, null),
      ]);
      return {
        authorizationId: authorization.id,
        connectionId: connection.id,
        granteeAddress: connection.granteeAddress,
        expiresAt: authorization.expiresAt,
      };
    },

    async approve({ authorizationId, binding, grants }) {
      const era = await currentEra();
      const signIn = await loadSignIn(authorizationId);
      const authorization = signIn?.value.authorization;
      const stored =
        authorization && (await loadConnection(authorization.connectionId));
      if (
        !signIn ||
        !authorization ||
        signIn.value.era !== era ||
        authorization.status !== "pending" ||
        !isFuture(authorization.expiresAt, nowMs()) ||
        stored?.value.connection.status !== "pending"
      )
        throw new McpOAuthConflictError("The sign-in is no longer pending");

      const connection = await approveMcpConnection(
        { connectionId: authorization.connectionId, grants },
        {
          store: draftOf(stored.value.connection),
          now: clock,
          // The ingress takes an empty list only with the owner's signature.
          allowsNoGrants: true,
        },
      );
      const approved: McpOAuthAuthorizationRecord = {
        ...authorization,
        status: "approved",
        approvedAt: clock().toISOString(),
      };
      try {
        await table.write([
          putConnection({ connection, binding, tokens: null }, stored),
          put(linkKey(binding, connection.id), null, null),
          putSignIn({ era, authorization: approved }, signIn),
        ]);
      } catch (err) {
        if (err instanceof ConditionFailed)
          throw new McpOAuthConflictError("The sign-in is no longer pending");
        throw err;
      }

      const authorizationCode = credentials.code(authorization.id, era);
      const redirectTo = new URL(authorization.redirectUri);
      redirectTo.searchParams.set("code", authorizationCode);
      if (authorization.state)
        redirectTo.searchParams.set("state", authorization.state);
      return { redirectTo: redirectTo.toString(), authorizationCode };
    },

    async redeem(input) {
      const era = await currentEra();
      const code = credentials.readCode(input.authorizationCode, era);
      if (!code) throw invalidGrant("Unknown MCP authorization code");
      return untilWritten(async () => {
        const signIn = await loadSignIn(code.authorizationId);
        const authorization = signIn?.value.authorization;
        if (!signIn || !authorization || signIn.value.era !== era)
          throw invalidGrant("Unknown MCP authorization code");
        if (authorization.status !== "approved")
          throw invalidGrant(
            "MCP authorization code has already been used or is not approved",
          );
        if (authorization.clientId !== input.clientId)
          throw invalidGrant("client_id does not match authorization request");
        if (authorization.redirectUri !== input.redirectUri)
          throw invalidGrant(
            "redirect_uri does not match authorization request",
          );
        const at = nowMs();
        if (!isFuture(authorization.expiresAt, at))
          throw invalidGrant("MCP authorization code expired");
        const proven = await verifyPkceS256({
          codeVerifier: input.codeVerifier,
          expectedChallenge: authorization.codeChallenge,
        });
        if (!proven) throw invalidGrant("PKCE verification failed");
        const stored = await loadConnection(authorization.connectionId);
        if (
          !stored ||
          stored.value.connection.status !== "approved" ||
          stored.value.tokens
        )
          throw invalidGrant("MCP connection is not approved");

        const tokens: TokenState = {
          generation: 1,
          rotatedAt: at,
          accessExpiresAt: at + MCP_TOKEN_TTL_MS,
          previousAccessExpiresAt: 0,
          refreshExpiresAt: at + MCP_REFRESH_TTL_MS,
          refreshCancelled: false,
        };
        const redeemed: McpOAuthAuthorizationRecord = {
          ...authorization,
          status: "redeemed",
          redeemedAt: new Date(at).toISOString(),
        };
        await table.write([
          putConnection({ ...stored.value, tokens }, stored),
          putSignIn({ era, authorization: redeemed }, signIn),
          ...(await extendClient(input.clientId, at)),
        ]);
        return {
          ...pairOf(authorization.connectionId, tokens, era),
          ...(authorization.scope ? { scope: authorization.scope } : {}),
        };
      });
    },

    async refresh(input) {
      const era = await currentEra();
      const token = credentials.readToken("refresh", input.refreshToken, era);
      if (!token) throw invalidGrant("Unknown MCP refresh token");
      return untilWritten(async () => {
        const stored = await loadConnection(token.connectionId);
        const tokens = stored?.value.tokens;
        if (!tokens || stored.value.connection.status !== "approved")
          throw invalidGrant("MCP connection is not approved");
        if (stored.value.connection.clientId !== input.clientId)
          throw invalidGrant(
            "client_id does not match the issued refresh token",
          );
        const at = nowMs();
        if (!(Math.min(token.expiresAt, tokens.refreshExpiresAt) > at))
          throw invalidGrant("MCP refresh token expired");
        if (tokens.refreshCancelled)
          throw invalidGrant("MCP refresh token no longer works");

        // Only now does the generation count: up to here nothing is written,
        // so neither another client nor an expired token can end the chain.
        const isCurrent = token.generation === tokens.generation;
        const isRepeat =
          token.generation === tokens.generation - 1 &&
          isInGrace(tokens, graceMs, at);
        // Two holders have this chain of tokens, and which one is the thief is
        // not knowable, so it ends for both. The access token runs out by
        // itself within the hour.
        if (token.generation < tokens.generation && !isRepeat) {
          const cancelled = { ...tokens, refreshCancelled: true };
          await table.write([
            putConnection({ ...stored.value, tokens: cancelled }, stored),
          ]);
          throw invalidGrant(
            "MCP refresh token was already used; connect again",
          );
        }
        // A later generation than the record's: the table went back in time.
        if (!isCurrent && !isRepeat)
          throw invalidGrant("MCP refresh token no longer works");
        if (isRepeat) return pairOf(token.connectionId, tokens, era);

        const next: TokenState = {
          generation: tokens.generation + 1,
          rotatedAt: at,
          accessExpiresAt: at + MCP_TOKEN_TTL_MS,
          previousAccessExpiresAt: tokens.accessExpiresAt,
          refreshExpiresAt: at + MCP_REFRESH_TTL_MS,
          refreshCancelled: false,
        };
        await table.write([
          putConnection({ ...stored.value, tokens: next }, stored),
          ...(await extendClient(input.clientId, at)),
        ]);
        return pairOf(token.connectionId, next, era);
      });
    },

    async revoke(connectionId, expectedRevision) {
      await currentEra();
      // No limit of attempts: whatever else is going on, revoking wins.
      return untilWritten(async () => {
        const stored = await loadConnection(connectionId);
        if (!stored) throw new McpOAuthConflictError("No such connection");
        const { connection, binding } = stored.value;
        if (connection.status === "revoked") return connection;
        if (
          expectedRevision !== undefined &&
          expectedRevision !== (connection.revision ?? 0)
        )
          throw new McpOAuthConflictError("The connection changed");
        const at = clock();
        const revoked = await edit(connection, (latest) => ({
          ...latest,
          status: "revoked",
          revokedAt: at.toISOString(),
        }));
        const deleteAt = at.getTime() + KEEP_REVOKED_MS;
        const key = binding && linkKey(binding, connectionId);
        const link = key && (await table.get(key));
        await table.write([
          putConnection(
            { connection: revoked, binding, tokens: null },
            stored,
            deleteAt,
          ),
          ...(key && link ? [put(key, null, link, deleteAt)] : []),
        ]);
        return revoked;
      }, Infinity);
    },

    async widen({ connectionId, grants, checked, reviewedScopes, approval }) {
      await currentEra();
      return untilWritten(async () => {
        const stored = await loadConnection(connectionId);
        const current = stored?.value.connection;
        if (!current || current.status !== "approved")
          throw new McpOAuthConflictError("The connection changed");
        if (isMcpApprovalRepeated(current, { ...approval, grants }))
          return current;
        if (
          (checked && checked.revision !== (current.revision ?? 0)) ||
          !includesMcpGrants(grants, checked?.live ?? current.grants) ||
          isMcpApprovalOutdated(
            current,
            { ...approval, grants },
            checked?.live ?? current.grants,
          )
        )
          throw new McpOAuthConflictError("The connection changed");
        const connection = await approveMcpConnection(
          { connectionId, grants, reviewedScopes },
          { store: draftOf(current), now: clock, isAlwaysOn: true },
        );
        await table.write([
          putConnection({ ...stored.value, connection }, stored),
        ]);
        return connection;
      });
    },

    async requestAccess(input) {
      await currentEra();
      return untilWritten(async () => {
        const stored = await loadConnection(input.connectionId);
        if (stored?.value.connection.status !== "approved")
          throw new McpOAuthConflictError("The connection changed");
        const current = stored.value.connection;
        if (input.checked && input.checked.revision !== (current.revision ?? 0))
          throw new McpOAuthConflictError("The connection changed");
        const outcome = await requestMcpScopeAccess(
          { ...input, liveGrants: input.checked?.live },
          {
            store: draftOf(current),
            now: clock,
            isAlwaysOn: true,
          },
        );
        // The reply has only what is live. Store that as well: a scope the
        // owner removed at the Gateway comes back by an approval, never because
        // a grant signed for this request names it again.
        const { connection } = outcome;
        if (connection.revision !== (current.revision ?? 0))
          await table.write([
            putConnection({ ...stored.value, connection }, stored),
          ]);
        return outcome;
      });
    },

    async denyAccess(connectionId) {
      await currentEra();
      return untilWritten(async () => {
        const stored = await loadConnection(connectionId);
        if (stored?.value.connection.status !== "approved")
          throw new McpOAuthConflictError("The connection changed");
        const connection = await denyMcpScopeAccessRequest(
          { connectionId },
          {
            store: draftOf(stored.value.connection),
            now: clock,
            isAlwaysOn: true,
          },
        );
        await table.write([
          putConnection({ ...stored.value, connection }, stored),
        ]);
        return connection;
      });
    },

    async resolve(accessToken) {
      const era = await currentEra();
      const token = credentials.readToken("access", accessToken, era);
      if (!token) return null;
      const stored = await loadConnection(token.connectionId);
      if (!stored?.value.tokens) return null;
      const { connection, binding, tokens } = stored.value;
      if (connection.status !== "approved" || !binding) return null;
      const at = nowMs();
      const works =
        token.generation === tokens.generation
          ? tokens.accessExpiresAt > at
          : token.generation === tokens.generation - 1 &&
            isInGrace(tokens, graceMs, at) &&
            !tokens.refreshCancelled &&
            tokens.previousAccessExpiresAt > at;
      return works ? { connection, binding } : null;
    },

    async getAuthorization(id) {
      const era = await currentEra();
      const signIn = await loadSignIn(id);
      return signIn?.value.era === era &&
        isFuture(signIn.value.authorization.expiresAt, nowMs())
        ? signIn.value.authorization
        : null;
    },

    async getConnection(id) {
      await currentEra();
      const stored = await loadConnection(id);
      return (
        stored && {
          connection: stored.value.connection,
          binding: stored.value.binding,
        }
      );
    },

    async ownerConnections(owner, onTruncated) {
      await currentEra();
      const pk = ownerPk(lookupKey, owner);
      const active: McpConnectionRecord[] = [];
      const revoked: McpConnectionRecord[] = [];
      let before: string | undefined;
      let truncated = false;
      let scanned = 0;
      // Revoked links can precede every active one in ID order.
      pages: for (;;) {
        if (scanned >= MAX_SCANNED_LINKS) {
          truncated = true;
          break;
        }
        const links = (
          await table.query(pk, "C#", LINKS_PER_PAGE, before)
        ).reverse();
        scanned += links.length;
        for (const link of links) codec.open(link);
        for (let i = 0; i < links.length;) {
          const room = MAX_OWNER_CONNECTIONS - active.length;
          if (!room) {
            truncated = true;
            break pages;
          }
          const batch = links.slice(i, i + Math.min(room, CONNECTION_LOOKUPS));
          i += batch.length;
          const loaded = await Promise.all(
            batch.map((link) => loadConnection(link.sk.slice("C#".length))),
          );
          for (const stored of loaded) {
            if (
              stored?.value.binding?.owner.toLowerCase() !== owner.toLowerCase()
            )
              continue;
            const { connection } = stored.value;
            if (connection.status === "approved") active.push(connection);
            else if (connection.status === "revoked") revoked.push(connection);
            if (active.length + revoked.length > MAX_OWNER_CONNECTIONS) {
              revoked.pop();
              truncated = true;
            }
          }
        }
        if (links.length < LINKS_PER_PAGE) break;
        before = links.at(-1)!.sk;
      }
      if (truncated) onTruncated?.();
      const byCreation = (a: McpConnectionRecord, b: McpConnectionRecord) =>
        a.createdAt.localeCompare(b.createdAt);
      return active.sort(byCreation).concat(revoked.sort(byCreation));
    },

    clients: {
      async create(record) {
        await currentEra();
        await table.write([
          put(
            clientKey(record.clientId),
            record,
            null,
            nowMs() + UNUSED_CLIENT_MS,
          ),
        ]);
      },
      /** The approved callback list and self-asserted label expire together. */
      async getById(clientId) {
        await currentEra();
        return (await loadClient(clientId))?.value ?? null;
      },
    },
  };
}

/** One front door on its own: the same logic over a table that a restart empties. */
export async function openMemorySignIn(
  options: Omit<HostedSignInOptions, "table" | "tableName"> & MemoryTableLimits,
): Promise<HostedSignIn> {
  const table = createMemoryStateTable(options);
  const tableName = "memory";
  const codec = createRecordCodec({
    key: options.keys.state,
    table: tableName,
  });
  await raiseSignInEra({ table, codec }, options.minimumEra);
  return createHostedSignIn({ ...options, table, tableName });
}

/** Runs `attempt` again whenever another writer changed its records first. */
async function untilWritten<T>(
  attempt: () => Promise<T>,
  maxAttempts = MAX_ATTEMPTS,
): Promise<T> {
  for (let failed = 1; ; failed++) {
    try {
      return await attempt();
    } catch (err) {
      if (!(err instanceof ConditionFailed)) throw err;
    }
    if (failed >= maxAttempts)
      throw new SignInUnavailableError("The record is too busy");
    await sleep(Math.random() * Math.min(100, 2 ** failed));
  }
}

type Change = (record: McpConnectionRecord) => McpConnectionRecord;

/** Applies a change the way a connection store does, without storing it. */
async function edit(
  connection: McpConnectionRecord,
  change: Change,
): Promise<McpConnectionRecord> {
  const next = change(structuredClone(connection));
  const revision = nextMcpConnectionRevision(connection, next);
  return { ...next, revision };
}

/** Lets core's own functions work out the next version of one record. */
function draftOf(
  connection: McpConnectionRecord,
): Pick<McpConnectionStore, "mutate"> {
  return { mutate: (_id, change) => edit(connection, change) };
}

/** Off at 0 even when another front door's clock runs ahead of this one's. */
function isInGrace(tokens: TokenState, graceMs: number, at: number): boolean {
  return graceMs > 0 && at < tokens.rotatedAt + graceMs;
}

/** False for a date that cannot be read. */
function isFuture(iso: string, at: number): boolean {
  return Date.parse(iso) > at;
}

function invalidGrant(message: string): McpOAuthAuthorizationError {
  return new McpOAuthAuthorizationError("invalid_grant", message);
}
