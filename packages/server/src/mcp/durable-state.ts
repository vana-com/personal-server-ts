import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";
import { AsyncLocalStorage } from "node:async_hooks";
import { mkdir, open, readFile, rename, rm } from "node:fs/promises";
import { dirname } from "node:path";
import {
  evictableMcpClient,
  isMcpTokenExpired,
  matchesMcpRefreshHash,
  nextMcpConnectionRevision,
  type McpConnectionRecord,
  type McpConnectionStore,
  type McpOAuthAuthorizationRecord,
  type McpOAuthAuthorizationStore,
  type McpOAuthClientRecord,
  type McpOAuthClientStore,
} from "@opendatalabs/personal-server-ts-core/mcp";
import type { Address } from "viem";
import { fsyncDirectory } from "../storage/fsync.js";

const AAD = Buffer.from("vana.mcp.tee-state.v1");

/** Whether a missing or unreadable sealed state file is a genuine first boot
 * (`Optional`, today's default) or a lost durable volume (`Required`, set
 * by the caller). */
export enum McpStateRequirement {
  Optional = "optional",
  Required = "required",
}

/** Stable code for a required sealed MCP state file that was missing or
 * could not be decrypted at boot. Distinguishes a lost durable volume from
 * an ordinary first boot; callers must never fall back to fresh state. */
export const MCP_STATE_REQUIRED_MISSING_CODE = "MCP_STATE_REQUIRED_MISSING";

export class McpStateRequiredError extends Error {
  constructor(cause: unknown) {
    super("MCP durable state file is required but missing or unreadable", {
      cause,
    });
    this.name = "McpStateRequiredError";
  }
}

export interface McpOwnerBinding {
  owner: Address;
  chainId: number;
}

interface State {
  // Never resume a sealed file whose previous writer was fenced.
  writer?: { fenced: boolean };
  connections: Record<string, McpConnectionRecord>;
  authorizations: Record<string, McpOAuthAuthorizationRecord>;
  /** Absent in files and snapshots written before clients were kept. */
  clients: Record<string, McpOAuthClientRecord>;
  owners: Record<string, McpOwnerBinding>;
}

export interface McpDurableState {
  connections: McpConnectionStore;
  /**
   * Connections bound to one owner, out of one snapshot. Scoped here rather
   * than by filtering `connections.list()`: a caller-side filter would first copy all of them,
   * private keys included.
   */
  ownerConnections(owner: Address): Promise<McpConnectionRecord[]>;
  authorizations: McpOAuthAuthorizationStore;
  clients: McpOAuthClientStore;
  bindOwner(connectionId: string, binding: McpOwnerBinding): Promise<void>;
  getOwner(connectionId: string): Promise<McpOwnerBinding | null>;
  /** Serializes multi-step OAuth mutations in the single ingress process. */
  exclusive<T>(operation: () => Promise<T>): Promise<T>;
  /**
   * Refuses every later write and resolves once the writes already admitted
   * have reached disk. The request path may start a write without awaiting it;
   * the server awaits this on shutdown so none outlives its storage directory.
   */
  close(): Promise<void>;
}

/** One writer per sealed file. Keep the original AAD for existing servers. */
export async function openMcpDurableState(options: {
  path: string;
  key: Uint8Array;
  requirement?: McpStateRequirement;
}): Promise<McpDurableState> {
  const requirement = options.requirement ?? McpStateRequirement.Optional;
  if (options.key.length !== 32)
    throw new Error("MCP state key must be 32 bytes");
  const key = Buffer.from(options.key);
  let state: State = {
    connections: {},
    authorizations: {},
    clients: {},
    owners: {},
  };
  try {
    const envelope = JSON.parse(await readFile(options.path, "utf8")) as {
      v: number;
      iv: string;
      tag: string;
      ciphertext: string;
    };
    if (envelope.v !== 1) throw new Error("Unsupported MCP state version");
    const decipher = createDecipheriv(
      "aes-256-gcm",
      key,
      Buffer.from(envelope.iv, "base64"),
    );
    decipher.setAAD(AAD);
    decipher.setAuthTag(Buffer.from(envelope.tag, "base64"));
    const plaintext = Buffer.concat([
      decipher.update(Buffer.from(envelope.ciphertext, "base64")),
      decipher.final(),
    ]);
    try {
      state = JSON.parse(plaintext.toString("utf8")) as State;
      state.clients ??= {};
      if (!state.connections || !state.authorizations || !state.owners) {
        throw new Error("Invalid MCP state");
      }
    } finally {
      plaintext.fill(0);
    }
  } catch (error) {
    // A missing file is a genuine first boot only when the caller has not
    // demanded continuity; otherwise it, and any undecryptable file, means
    // the durable volume was lost and must never be papered over.
    if (requirement === McpStateRequirement.Required)
      throw new McpStateRequiredError(error);
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }

  let writes: Promise<unknown> = Promise.resolve();
  let operations: Promise<unknown> = Promise.resolve();
  const assertActive = (): void => {
    if (state.writer?.fenced)
      throw new Error("MCP writer fenced for migration");
  };
  // One admission gate for every operation that can write. Once close()
  // begins, each entry point refuses new work synchronously. An operation
  // admitted earlier runs to completion, and writes made while it is active
  // stay admitted through its token, so a multi-step exclusive operation is
  // never refused halfway. The token is revoked when the operation settles, so
  // work it leaves running afterwards is refused like any later call.
  let closed = false;
  let closing: Promise<void> | undefined;
  const admitted = new AsyncLocalStorage<{ active: boolean }>();
  // Runs a caller-supplied callback, or an operation that awaits one, under a
  // fresh token that is revoked once it settles. Its own writes stay admitted
  // after close begins, and a close made from inside it is rejected.
  const scoped = async <T>(run: () => Promise<T>): Promise<T> => {
    const token = { active: true };
    try {
      return await admitted.run(token, run);
    } finally {
      token.active = false;
    }
  };
  const refused = <T>(): Promise<T> =>
    Promise.reject(new Error("MCP state is closed"));
  const mutate = <T>(change: (draft: State) => T): Promise<T> => {
    if (closed && !admitted.getStore()?.active) return refused();
    const result = writes.then(async () => {
      assertActive();
      const draft = structuredClone(state);
      const value = change(draft);
      await persist(options.path, key, draft);
      state = draft;
      return structuredClone(value);
    });
    writes = result.catch(() => undefined);
    return result;
  };
  const read = async <T>(select: (current: State) => T): Promise<T> => {
    await writes;
    assertActive();
    return structuredClone(select(state));
  };

  return {
    connections: {
      create: (record) =>
        mutate((draft) => {
          if (draft.connections[record.id])
            throw new Error("MCP connection already exists");
          draft.connections[record.id] = structuredClone(record);
        }),
      replacePendingOAuthConnections: (clientId, expiredBefore, replacement) =>
        mutate((draft) => {
          if (
            replacement.status !== "pending" ||
            replacement.clientId !== clientId
          ) {
            throw new Error("OAuth replacement must be pending for its client");
          }
          if (draft.connections[replacement.id])
            throw new Error("MCP connection already exists");
          for (const record of Object.values(draft.connections)) {
            const expired = Date.parse(record.createdAt) <= expiredBefore;
            if (
              record.status !== "pending" ||
              !record.clientId ||
              (record.clientId !== clientId && !expired)
            ) {
              continue;
            }
            draft.connections[record.id] = {
              ...record,
              status: "revoked",
              revokedAt: replacement.createdAt,
            };
          }
          draft.connections[replacement.id] = structuredClone(replacement);
        }),
      list: () => read((current) => Object.values(current.connections)),
      getById: (id) => read((current) => current.connections[id] ?? null),
      getByTokenHash: (hash) =>
        read(
          (current) =>
            Object.values(current.connections).find(
              (record) =>
                record.tokenHash === hash &&
                record.status === "approved" &&
                !isMcpTokenExpired(record),
            ) ?? null,
        ),
      getByRefreshTokenHash: (hash) =>
        read(
          (current) =>
            Object.values(current.connections).find((record) =>
              matchesMcpRefreshHash(record, hash),
            ) ?? null,
        ),
      mutate: (id, update) =>
        mutate((draft) => {
          const record = draft.connections[id];
          if (!record) return null;
          const next = update(structuredClone(record));
          return (draft.connections[id] = {
            ...next,
            revision: nextMcpConnectionRevision(record, next),
          });
        }),
      update: (id, patch) =>
        mutate((draft) => {
          const record = draft.connections[id];
          if (!record) return null;
          const next = { ...record, ...patch };
          return (draft.connections[id] = {
            ...next,
            revision: nextMcpConnectionRevision(record, next),
          });
        }),
    },
    authorizations: {
      create: (record) =>
        mutate((draft) => {
          if (draft.authorizations[record.id])
            throw new Error("MCP authorization already exists");
          draft.authorizations[record.id] = structuredClone(record);
        }),
      getById: (id) => read((current) => current.authorizations[id] ?? null),
      getByCodeHash: (hash) =>
        read(
          (current) =>
            Object.values(current.authorizations).find(
              (record) => record.authorizationCodeHash === hash,
            ) ?? null,
        ),
      update: (id, patch) =>
        mutate((draft) => {
          const record = draft.authorizations[id];
          if (!record) return null;
          return (draft.authorizations[id] = { ...record, ...patch });
        }),
      delete: (id) =>
        mutate((draft) => {
          delete draft.authorizations[id];
        }),
    },
    clients: {
      create: (record) =>
        mutate((draft) => {
          const evicted = evictableMcpClient(Object.values(draft.clients));
          if (evicted) delete draft.clients[evicted];
          draft.clients[record.clientId] = structuredClone(record);
        }),
      getById: (id) => read((current) => current.clients[id] ?? null),
    },
    bindOwner: (connectionId, binding) =>
      mutate((draft) => {
        if (!draft.connections[connectionId])
          throw new Error("Unknown MCP connection");
        const prior = draft.owners[connectionId];
        if (
          prior &&
          (prior.owner.toLowerCase() !== binding.owner.toLowerCase() ||
            prior.chainId !== binding.chainId)
        ) {
          throw new Error("MCP connection owner cannot change");
        }
        draft.owners[connectionId] = structuredClone(binding);
      }),
    getOwner: (id) => read((current) => current.owners[id] ?? null),
    ownerConnections: (owner) => {
      const wanted = owner.toLowerCase();
      return read((current) =>
        Object.values(current.connections).filter(
          (connection) =>
            current.owners[connection.id]?.owner.toLowerCase() === wanted,
        ),
      );
    },
    exclusive<T>(operation: () => Promise<T>): Promise<T> {
      if (closed) return refused();
      const result = operations.then(() => scoped(operation));
      operations = result.catch(() => undefined);
      return result;
    },
    close() {
      // Close waits for every admitted operation, so an operation that closed
      // the state would wait for itself.
      if (admitted.getStore()?.active)
        return Promise.reject(
          new Error(
            "MCP state cannot be closed from inside one of its operations",
          ),
        );
      closed = true;
      // Admitted operations queue their own writes, so settle them before the
      // writes. Nothing new is admitted once their tokens are revoked, so both
      // tails are final.
      return (closing ??= (async () => {
        await operations;
        await writes;
      })());
    },
  };
}

async function persist(path: string, key: Buffer, state: State): Promise<void> {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(AAD);
  const plaintext = Buffer.from(JSON.stringify(state));
  let ciphertext: Buffer;
  try {
    ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  } finally {
    plaintext.fill(0);
  }
  const serialized = JSON.stringify({
    v: 1,
    iv: iv.toString("base64"),
    tag: cipher.getAuthTag().toString("base64"),
    ciphertext: ciphertext.toString("base64"),
  });
  await mkdir(dirname(path), { recursive: true, mode: 0o700 });
  const temporary = `${path}.${randomBytes(8).toString("hex")}.tmp`;
  try {
    const file = await open(temporary, "wx", 0o600);
    try {
      await file.writeFile(serialized, "utf8");
      await file.sync();
    } finally {
      await file.close();
    }
    await rename(temporary, path);
    await fsyncDirectory(dirname(path));
  } finally {
    await rm(temporary, { force: true });
  }
}
