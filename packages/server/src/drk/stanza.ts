/**
 * The owner's DRK stanza on this server (DRK Minimum spec 4.9).
 *
 * A device pushes `{ owner, drkId, streamRoot, wrap?, active, capsule? }`.
 * The server opens the delegate wrap with its key.json key, checks the owner
 * and drkId, opens the capsule with the DRK when one is sent (which proves the
 * DRK is the right one), and stores everything except the plaintext DRK in
 * `<root>/drk-stanza.json`. The DRK lives in process memory only.
 */

import { readFile } from "node:fs/promises";
import { isAddress } from "viem";
import {
  DelegateWrapSchema,
  LegacyV1WrapSchema,
  WrapError,
  drkId as computeDrkId,
  isDrkId,
  unwrapCapsule,
  type DelegateWrap,
  type Keyring,
  type StreamRoot,
} from "@opendatalabs/vana-sdk/node";
import { createOwnerKeyring } from "@opendatalabs/personal-server-ts-core/keys";
import { ProtocolError } from "@opendatalabs/personal-server-ts-core/errors";
import type { DrkStatus, LiveOwnerKeys } from "./live-owner-keys.js";

export const DRK_STANZA_FILE = "drk-stanza.json";

/** The capsule as it travels: the legacy-v1 wrap fields, wrap hex convention. */
export interface StanzaCapsule {
  nonce: string;
  ct: string;
}

/** The delegate wrap record plus its ciphertext, as it travels. */
export type StanzaWrap = DelegateWrap & { ct: string };

/** The PUT body, validated. */
export interface StanzaBody {
  owner: `0x${string}`;
  drkId: string;
  streamRoot: StreamRoot;
  wrap?: StanzaWrap;
  active: boolean;
  capsule?: StanzaCapsule;
}

/** `<root>/drk-stanza.json`. Never holds the plaintext DRK. */
export interface StoredStanza {
  v: 1;
  owner: `0x${string}`;
  drkId: string;
  streamRoot: StreamRoot;
  wrap?: StanzaWrap;
  active: boolean;
  capsule?: StanzaCapsule;
  updatedAt: string;
}

/** Opens a delegate wrap with the server's own key (key.json). */
export type OpenDelegateWrap = (
  wrap: DelegateWrap,
  ct: string,
  expected: { owner: string; drkId: string },
) => Promise<Uint8Array>;

const BODY_KEYS = new Set([
  "owner",
  "drkId",
  "streamRoot",
  "wrap",
  "active",
  "capsule",
]);

function invalidBody(message: string): ProtocolError {
  return new ProtocolError(400, "INVALID_BODY", message);
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseWrap(value: unknown): StanzaWrap | null {
  if (!isObject(value)) return null;
  const { ct, ...record } = value;
  if (typeof ct !== "string") return null;
  const parsed = DelegateWrapSchema.safeParse(record);
  return parsed.success ? { ...parsed.data, ct } : null;
}

function parseCapsule(value: unknown): StanzaCapsule | null {
  if (!isObject(value) || Object.keys(value).length !== 2) return null;
  const parsed = LegacyV1WrapSchema.safeParse({
    kind: "legacy-v1",
    id: "legacy-v1",
    nonce: value.nonce,
    ct: value.ct,
  });
  return parsed.success
    ? { nonce: parsed.data.nonce, ct: parsed.data.ct }
    : null;
}

function isStreamRoot(value: unknown): value is StreamRoot {
  return value === "drk" || value === "legacy-v1";
}

/** Validates a PUT body. Throws 400 `INVALID_BODY`. */
export function parseStanzaBody(value: unknown): StanzaBody {
  if (!isObject(value)) throw invalidBody("Body must be a JSON object");
  for (const key of Object.keys(value)) {
    if (!BODY_KEYS.has(key)) throw invalidBody(`Unknown field ${key}`);
  }
  const { owner, drkId, streamRoot, wrap, active, capsule } = value;
  if (typeof owner !== "string" || !isAddress(owner, { strict: false })) {
    throw invalidBody("owner must be an address");
  }
  if (!isDrkId(drkId)) throw invalidBody("drkId must be 32 lowercase hex");
  if (!isStreamRoot(streamRoot)) {
    throw invalidBody('streamRoot must be "drk" or "legacy-v1"');
  }
  if (typeof active !== "boolean") throw invalidBody("active must be boolean");
  const body: StanzaBody = {
    owner: owner.toLowerCase() as `0x${string}`,
    drkId,
    streamRoot,
    active,
  };
  if (wrap !== undefined) {
    const parsed = parseWrap(wrap);
    if (!parsed) throw invalidBody("wrap must be a delegate wrap with ct");
    body.wrap = parsed;
  }
  if (capsule !== undefined) {
    const parsed = parseCapsule(capsule);
    if (!parsed) throw invalidBody("capsule must be { nonce, ct }");
    body.capsule = parsed;
  }
  return body;
}

/** Parses `<root>/drk-stanza.json`; undefined when the file does not exist. */
export async function readStoredStanza(
  path: string,
): Promise<StoredStanza | undefined> {
  let text: string;
  try {
    text = await readFile(path, "utf8");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return undefined;
    throw error;
  }
  const raw: unknown = JSON.parse(text);
  if (!isObject(raw) || raw.v !== 1 || typeof raw.updatedAt !== "string") {
    throw new Error(`${path} is not a version 1 DRK stanza`);
  }
  const { v: _v, updatedAt, ...rest } = raw;
  let body: StanzaBody;
  try {
    body = parseStanzaBody(rest);
  } catch {
    throw new Error(`${path} is not a valid DRK stanza`);
  }
  if (!body.wrap) throw new Error(`${path} holds no wrap`);
  return { v: 1, ...body, updatedAt };
}

/** The keys a stanza opens to: the DRK and, from the capsule, the signature. */
export interface OpenedStanza {
  drk: Uint8Array;
  capsuleSignature?: Uint8Array;
}

/**
 * Opens a stanza's wrap and capsule. Throws `WrapError` when the wrap does not
 * open or names another owner or drkId; `DrkIdMismatch` when the DRK is not
 * the claimed one or the capsule does not open under it.
 */
export async function openStanza(
  stanza: {
    owner: string;
    drkId: string;
    wrap: StanzaWrap;
    capsule?: StanzaCapsule;
  },
  openWrap: OpenDelegateWrap,
): Promise<OpenedStanza> {
  const { ct, ...record } = stanza.wrap;
  const binding = { owner: stanza.owner, drkId: stanza.drkId };
  const drk = await openWrap(record, ct, binding);
  if (computeDrkId(drk) !== stanza.drkId) {
    throw new DrkIdMismatch("The wrap opens to another DRK than drkId names");
  }
  if (!stanza.capsule) return { drk };
  return {
    drk,
    capsuleSignature: await openCapsule(stanza.capsule, drk, binding),
  };
}

/** Opens a capsule with the DRK; `DrkIdMismatch` when it does not open. */
export async function openCapsule(
  capsule: StanzaCapsule,
  drk: Uint8Array,
  binding: { owner: string; drkId: string },
): Promise<Uint8Array> {
  try {
    return await unwrapCapsule(
      { kind: "legacy-v1", id: "legacy-v1", ...capsule },
      drk,
      binding,
    );
  } catch {
    throw new DrkIdMismatch("The capsule does not open under this DRK");
  }
}

export class DrkIdMismatch extends Error {
  override readonly name = "DrkIdMismatch";
}

/** Builds the keyring a stanza gives, keeping `fallbackSignature` without a capsule. */
export function stanzaKeyring(
  opened: OpenedStanza,
  streamRoot: StreamRoot,
  fallbackSignature?: Uint8Array,
): Keyring {
  const legacySignature = opened.capsuleSignature ?? fallbackSignature;
  return createOwnerKeyring({
    drk: opened.drk,
    ...(legacySignature ? { legacySignature } : {}),
    streamRoot,
  });
}

export interface DrkStanzaService {
  /** Applies a PUT body. Throws a 400 ProtocolError with the contract codes. */
  deliver(body: unknown): Promise<DrkStatus>;
}

export interface DrkStanzaServiceDeps {
  /** This server's owner. */
  owner: `0x${string}`;
  /** `<root>/drk-stanza.json`. */
  path: string;
  /** Durable write of the state file (`writeDurableRootFile`). */
  writeFile(path: string, content: string): Promise<void>;
  openWrap: OpenDelegateWrap;
  live: LiveOwnerKeys;
  logger?: { warn(obj: object, message: string): void };
  now?: () => Date;
}

function stanzaError(code: string, message: string): ProtocolError {
  return new ProtocolError(400, code, message);
}

export function createDrkStanzaService(
  deps: DrkStanzaServiceDeps,
): DrkStanzaService {
  let restartWarned = false;
  // One delivery at a time: a re-send must see the file the last one wrote.
  let queue: Promise<unknown> = Promise.resolve();

  async function apply(raw: unknown): Promise<DrkStatus> {
    const body = parseStanzaBody(raw);
    if (body.owner !== deps.owner.toLowerCase()) {
      throw stanzaError(
        "OWNER_MISMATCH",
        "The stanza names another owner than this server's",
      );
    }
    const stored = await readStoredStanza(deps.path);
    if (stored && stored.streamRoot !== body.streamRoot) {
      throw stanzaError(
        "STREAM_ROOT_CHANGED",
        "The owner's stream-sync root cannot change",
      );
    }
    // With no stanza stored, the root is the one the server runs on: a DRK
    // from VANA_DRK, or `legacy-v1` for a server that holds the signature
    // (every owner who exists before M1 is migrated, spec 7.1).
    const liveRoot =
      deps.live.keyring.streamRoot ??
      (deps.live.keyring.legacyMasterSig ? "legacy-v1" : undefined);
    if (!stored && liveRoot && liveRoot !== body.streamRoot) {
      throw stanzaError(
        "STREAM_ROOT_CHANGED",
        "The owner's stream-sync root cannot change",
      );
    }
    let wrap = body.wrap;
    if (!wrap) {
      if (!stored?.wrap) {
        throw stanzaError(
          "WRAP_REQUIRED",
          "The first stanza for this server must carry its wrap",
        );
      }
      if (stored.drkId !== body.drkId) {
        throw stanzaError(
          "DRK_ID_MISMATCH",
          "The stored wrap is for another drkId",
        );
      }
      wrap = stored.wrap;
    }
    const capsule = body.capsule ?? stored?.capsule;
    if (
      body.streamRoot === "legacy-v1" &&
      !capsule &&
      !deps.live.keyring.legacyMasterSig
    ) {
      throw stanzaError(
        "CAPSULE_REQUIRED",
        "A legacy-v1 stream root needs the capsule on a server without the signature",
      );
    }
    let opened: OpenedStanza;
    try {
      opened = await openStanza(
        { owner: body.owner, drkId: body.drkId, wrap, capsule },
        deps.openWrap,
      );
    } catch (error) {
      if (error instanceof DrkIdMismatch) {
        throw stanzaError("DRK_ID_MISMATCH", error.message);
      }
      if (error instanceof WrapError) {
        throw stanzaError("WRAP_INVALID", "The wrap does not open");
      }
      throw error;
    }
    const keyring = stanzaKeyring(
      opened,
      body.streamRoot,
      deps.live.keyring.legacyMasterSig,
    );
    const next: StoredStanza = {
      v: 1,
      owner: body.owner,
      drkId: body.drkId,
      streamRoot: body.streamRoot,
      wrap,
      active: body.active,
      ...(capsule ? { capsule } : {}),
      updatedAt: (deps.now?.() ?? new Date()).toISOString(),
    };
    await deps.writeFile(deps.path, `${JSON.stringify(next, null, 2)}\n`);
    deps.live.replace(keyring, body.active);
    if (!deps.live.servicesStarted && !restartWarned) {
      restartWarned = true;
      deps.logger?.warn(
        { drkId: body.drkId },
        "DRK stanza stored, but this server booted with no owner key: restart it to start sync, additions, replication, stream-sync and MCP state",
      );
    }
    return deps.live.status()!;
  }

  return {
    deliver(raw) {
      const run = queue.then(() => apply(raw));
      queue = run.catch(() => undefined);
      return run;
    },
  };
}
