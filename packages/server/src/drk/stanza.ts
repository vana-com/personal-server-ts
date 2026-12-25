/**
 * The owner's DRK stanza on this server (DRK Minimum spec 4.9).
 *
 * A device pushes `{ owner, drkId, streamRoot, wrap?, active, capsule? }`.
 * The server opens the delegate wrap with its key.json key, checks the owner
 * and drkId, opens the capsule with the DRK when one is sent and requires it
 * to hold the owner's own master-key signature, binds the stanza to the
 * owner's wallet-signed key_state at the gateway, and stores everything
 * except the plaintext DRK in `<root>/drk-stanza.json`. The DRK lives in
 * process memory only, and once held it never changes (the DRK cannot rotate
 * in this version).
 */

import { readFile } from "node:fs/promises";
import { hexToBytes, isAddress, type Hex } from "viem";
import {
  DelegateWrapSchema,
  LegacyV1WrapSchema,
  WrapError,
  ctHash,
  drkId as computeDrkId,
  isDrkId,
  parseKeyState,
  unwrapCapsule,
  verifyKeyStateRecord,
  type DataPortabilityGatewayConfig,
  type DelegateWrap,
  type KeyState,
  type Keyring,
  type StreamRoot,
} from "@opendatalabs/vana-sdk/node";
import {
  createOwnerKeyring,
  isOwnerMasterKeySignature,
} from "@opendatalabs/personal-server-ts-core/keys";
import { ProtocolError } from "@opendatalabs/personal-server-ts-core/errors";
import type { DrkStatus, LiveOwnerKeys } from "./live-owner-keys.js";
import { KeyStateUnavailable, type FetchKeyState } from "./key-state-source.js";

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
 * open; `DrkIdMismatch` when it does not bind this owner and drkId
 * (`BINDING_MISMATCH` from the SDK, which also refuses a DRK that does not
 * hash to drkId), when the DRK is not the claimed one or when the capsule
 * does not open under it.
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
  let drk: Uint8Array;
  try {
    drk = await openWrap(record, ct, binding);
  } catch (error) {
    if (error instanceof WrapError && error.code === "BINDING_MISMATCH") {
      throw new DrkIdMismatch("The wrap does not carry the DRK drkId names", {
        cause: error,
      });
    }
    throw error;
  }
  // The SDK unwrap already refuses this; kept because `openWrap` is injected.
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

/**
 * Owner keys this server refuses to run with. `CAPSULE_INVALID`: a capsule
 * that does not hold the owner's master-key signature, or holds other bytes
 * than the signature the server already has. `ACTIVE_REQUIRED`: a DRK with no
 * legacy key, left inactive, so the server could write nothing.
 */
export class OwnerKeyError extends Error {
  override readonly name = "OwnerKeyError";
  constructor(
    readonly code: "CAPSULE_INVALID" | "ACTIVE_REQUIRED",
    message: string,
  ) {
    super(message);
  }
}

/**
 * The capsule's 65 bytes must recover to `owner` over the master-key message
 * and, when the server already holds the owner's signature (`held`, the raw
 * legacy key), be those same bytes: one signature has several valid
 * encodings, and each encoding is another legacy key.
 */
export async function assertCapsuleSignature(
  signature: Uint8Array,
  owner: string,
  held?: Uint8Array,
): Promise<void> {
  if (!(await isOwnerMasterKeySignature(signature, owner))) {
    throw new OwnerKeyError(
      "CAPSULE_INVALID",
      "The capsule does not hold the owner's master-key signature",
    );
  }
  if (held && !sameBytes(signature, held)) {
    throw new OwnerKeyError(
      "CAPSULE_INVALID",
      "The capsule holds another signature than the one this server has",
    );
  }
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((byte, i) => byte === b[i]);
}

/**
 * The writer flag for a keyring: a keyring with a DRK and no legacy key
 * writes under the DRK whatever was asked (unset means active), since it has
 * no other key; `false` for it is refused. Otherwise the flag as given, false
 * when unset. Same rule as PS-Lite's `resolvePsLiteKeyring`.
 */
export function resolveWriterFlag(
  keyring: Keyring,
  active: boolean | undefined,
): boolean {
  const drkOnly =
    keyring.drk !== undefined && keyring.legacyMasterSig === undefined;
  if (!drkOnly) return active ?? false;
  if (active === false) {
    throw new OwnerKeyError(
      "ACTIVE_REQUIRED",
      "A server holding only the DRK must write under it (active)",
    );
  }
  return true;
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
  /** The owner's wallet-signed key_state at the gateway, and its domain. */
  keyState: {
    fetch: FetchKeyState;
    config: DataPortabilityGatewayConfig;
  };
  logger?: { warn(obj: object, message: string): void };
  now?: () => Date;
}

function stanzaError(
  code: string,
  message: string,
  status = 400,
): ProtocolError {
  return new ProtocolError(status, code, message);
}

/**
 * 503 `KEY_STATE_UNAVAILABLE`: the gateway's key_state could not be read.
 * Retryable; `retryAfter` is the gateway's `Retry-After` when it rate limited
 * the read, for the route to pass on.
 */
export class KeyStateUnavailableError extends ProtocolError {
  readonly retryAfter?: string;
  constructor(retryAfter?: string) {
    super(
      503,
      "KEY_STATE_UNAVAILABLE",
      "The owner's key_state could not be read from the gateway",
    );
    if (retryAfter !== undefined) this.retryAfter = retryAfter;
  }
}

function sameWrap(a: StanzaWrap, b: StanzaWrap | undefined): boolean {
  return (
    b !== undefined &&
    a.id === b.id &&
    a.role === b.role &&
    a.label === b.label &&
    a.pub.toLowerCase() === b.pub.toLowerCase() &&
    a.ctHash === b.ctHash &&
    a.ct.toLowerCase() === b.ct.toLowerCase()
  );
}

function sameCapsule(a: StanzaCapsule, b: StanzaCapsule | undefined): boolean {
  return (
    b !== undefined &&
    a.nonce.toLowerCase() === b.nonce.toLowerCase() &&
    a.ct.toLowerCase() === b.ct.toLowerCase()
  );
}

/**
 * Binds a stanza to what the owner's wallet signed: the record verifies for
 * this owner, names the stanza's drkId and stream root, commits to this
 * server's wrap ciphertext, and holds the delivered capsule.
 */
async function assertKeyStateBinding(
  deps: DrkStanzaServiceDeps["keyState"],
  owner: `0x${string}`,
  stanza: {
    drkId: string;
    streamRoot: StreamRoot;
    wrap: StanzaWrap;
    capsule?: StanzaCapsule;
  },
): Promise<void> {
  let fetched: Awaited<ReturnType<FetchKeyState>>;
  try {
    fetched = await deps.fetch(owner);
  } catch (error) {
    if (error instanceof KeyStateUnavailable) {
      throw new KeyStateUnavailableError(error.retryAfter);
    }
    throw error;
  }
  if (!fetched) {
    throw stanzaError(
      "KEY_STATE_NOT_FOUND",
      "The owner has no key_state at the gateway: store it before the stanza",
      409,
    );
  }
  const mismatch = (message: string) =>
    stanzaError("KEY_STATE_MISMATCH", message);
  let record: KeyState;
  try {
    record = parseKeyState(fetched.keyState);
  } catch {
    throw mismatch("The gateway's key_state is not a valid record");
  }
  const verified =
    typeof fetched.signature === "string" &&
    (await verifyKeyStateRecord(
      deps.config,
      owner,
      record,
      fetched.signature as Hex,
    ).catch(() => false));
  if (!verified) {
    throw mismatch("The key_state is not signed by this server's owner");
  }
  if (record.drkId !== stanza.drkId) {
    throw mismatch("The key_state names another drkId");
  }
  if (record.streamRoot !== stanza.streamRoot) {
    throw mismatch("The key_state names another stream root");
  }
  const wrapHash = ctHash(hexToBytes(`0x${stanza.wrap.ct}`));
  const pub = stanza.wrap.pub.toLowerCase();
  if (
    !record.wraps.some(
      (w) =>
        w.kind === "delegate" &&
        w.pub.toLowerCase() === pub &&
        w.ctHash === wrapHash,
    )
  ) {
    throw mismatch(
      "The key_state holds no wrap with this ciphertext for this server",
    );
  }
  const capsule = stanza.capsule;
  if (
    capsule &&
    !record.wraps.some(
      (w) =>
        w.kind === "legacy-v1" &&
        sameCapsule(capsule, { nonce: w.nonce, ct: w.ct }),
    )
  ) {
    throw mismatch("The key_state holds another capsule");
  }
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
    // The DRK cannot rotate: once held (a stored stanza or VANA_DRK), a
    // stanza for another drkId is refused, wrap or not.
    const heldDrkId = deps.live.keyring.drkId ?? stored?.drkId;
    if (
      (heldDrkId !== undefined && heldDrkId !== body.drkId) ||
      (stored !== undefined && stored.drkId !== body.drkId)
    ) {
      throw stanzaError(
        "DRK_ID_MISMATCH",
        "This server already holds another DRK",
      );
    }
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
      wrap = stored.wrap;
    }
    const capsule = body.capsule ?? stored?.capsule;
    const heldSignature = deps.live.keyring.legacyMasterSig;
    if (body.streamRoot === "legacy-v1" && !capsule && !heldSignature) {
      throw stanzaError(
        "CAPSULE_REQUIRED",
        "A legacy-v1 stream root needs the capsule on a server without the signature",
      );
    }
    if (!body.active && !capsule && !heldSignature) {
      throw stanzaError(
        "ACTIVE_REQUIRED",
        "A server holding only the DRK must write under it (active)",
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
    if (opened.capsuleSignature) {
      try {
        await assertCapsuleSignature(
          opened.capsuleSignature,
          body.owner,
          heldSignature,
        );
      } catch (error) {
        if (error instanceof OwnerKeyError) {
          throw stanzaError(error.code, error.message);
        }
        throw error;
      }
    }
    // A first stanza, or one bringing a wrap or capsule the server does not
    // hold yet, must match the owner's signed record. A re-send that changes
    // only `active` needs no read.
    const bringsNewKeys =
      !stored ||
      !sameWrap(wrap, stored.wrap) ||
      (body.capsule !== undefined &&
        !sameCapsule(body.capsule, stored.capsule));
    if (bringsNewKeys) {
      await assertKeyStateBinding(deps.keyState, body.owner, {
        drkId: body.drkId,
        streamRoot: body.streamRoot,
        wrap,
        ...(capsule ? { capsule } : {}),
      });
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
