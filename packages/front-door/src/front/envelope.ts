/**
 * The sealed secret of a person, from the Gateway to the sandbox. Only the
 * ciphertext is kept, for ten minutes. The route accepts each signature once,
 * so every try signs again.
 */

import { toHex } from "viem";
import type { OwnerHandoff } from "../contracts/index.js";
import type { HostedSourcePosition } from "@opendatalabs/personal-server-ts-core/hosted-stream-reader";
import {
  configuredOrigin,
  MASTER_SIGNATURE_SECRET_VERSION,
  signRead,
  unsealOwnerSecret,
  type KeyDeriver,
  type SealedEnvelope,
} from "../keys/index.js";
import { pause, type Clock } from "./clock.js";
import { GatewayUnavailable, type Gateway } from "./gateway.js";
import type { Identity } from "./identity.js";
import type { Report } from "./report.js";

const SECOND = 1_000;
const KEEP_MS = 600 * SECOND;
const MAX_KEPT = 10_000;
/** For a spent signature, a fault, or a chain that cannot be asked. */
const QUICK_TRIES = 3;
const QUICK_PAUSE_MS = 300;
/** A registration is sent to the chain after enrolment, and may never arrive. */
const UNCONFIRMED = { tries: 30, waitMs: 10 * SECOND, mostMs: 60 * SECOND };
const UNCONFIRMED_HOLD_MS = 3_600 * SECOND;
const REFUSED_HOLD_MS = 60 * SECOND;
const NOT_SEALED_HOLD_MS = 10 * SECOND;
const MASTER_SIGNATURE_BYTES = 65;

/** The Gateway gave no envelope, and trying again at once does not help. */
export class EnvelopeRefused extends Error {
  override readonly name = "EnvelopeRefused";
  constructor(
    /** Whether time alone can change the answer. */
    readonly waiting: boolean,
  ) {
    super("No envelope for this person");
  }
}

export interface Envelopes {
  /** The envelope of exactly this epoch. Version 1 only. */
  get(identity: Identity): Promise<SealedEnvelope>;
  /** Opens it, for the sandbox that is about to be theirs. */
  handoff(
    identity: Identity,
    positions: HostedSourcePosition[],
    prepared?: SealedEnvelope,
  ): Promise<OwnerHandoff>;
  /** Forgets every epoch of an identity. */
  drop(id: string): void;
}

interface Kept {
  id: string;
  envelope?: SealedEnvelope;
  loading?: Promise<SealedEnvelope>;
  until: number;
  refused?: EnvelopeRefused;
  unconfirmedTries: number;
}

export function createEnvelopes(options: {
  keys: KeyDeriver;
  gateway: Pick<Gateway, "get">;
  /** Shared across requests, cancelled only at service shutdown. */
  signal?: AbortSignal;
  gatewayUrl: string;
  clock: Clock;
  report: Report;
}): Envelopes {
  const { keys, gateway, clock, report, signal } = options;
  const origin = configuredOrigin(options.gatewayUrl);
  if (origin === null) throw new Error("gatewayUrl is not an https origin");
  const kept = new Map<string, Kept>();

  function entryOf(identity: Identity): Kept {
    const key = `${identity.id}:${identity.epoch}`;
    let entry = kept.get(key);
    if (!entry) {
      entry = { id: identity.id, until: 0, unconfirmedTries: 0 };
      kept.set(key, entry);
      if (kept.size > MAX_KEPT) kept.delete(kept.keys().next().value as string);
    }
    return entry;
  }

  function refuse(entry: Kept, holdMs: number, waiting: boolean): never {
    entry.refused = new EnvelopeRefused(waiting);
    entry.until = clock.now() + holdMs;
    throw entry.refused;
  }

  async function ask(identity: Identity) {
    const uri = `/v1/identity/${identity.id}/envelope`;
    const session = { ...identity, isLive: () => true };
    const authorization = await signRead(keys, session, {
      aud: origin!,
      method: "GET",
      uri,
    });
    return gateway.get(uri, { authorization: authorization! }, signal);
  }

  async function load(entry: Kept, identity: Identity) {
    for (let tries = 1; ; tries++) {
      const answer = await ask(identity).catch((error: unknown) => {
        if (error instanceof GatewayUnavailable) return null;
        throw error;
      });
      const status = answer?.status ?? 0;
      if (status === 200) {
        const envelope = readEnvelope(answer!.body, identity.epoch);
        // Sealed again meanwhile, or not version 1: nothing to open.
        if (!envelope) {
          report("envelope-refused", { status });
          refuse(entry, NOT_SEALED_HOLD_MS, true);
        }
        return envelope;
      }
      if (status === 403 || status === 409) {
        report("envelope-refused", { status });
        const code = (answer!.body as { code?: unknown } | undefined)?.code;
        if (code === "IDENTITY_NOT_SEALED")
          refuse(entry, NOT_SEALED_HOLD_MS, true);
        if (code !== "SERVER_NOT_CONFIRMED")
          refuse(entry, REFUSED_HOLD_MS, false);
        if (++entry.unconfirmedTries >= UNCONFIRMED.tries) {
          entry.unconfirmedTries = 0;
          refuse(entry, UNCONFIRMED_HOLD_MS, false);
        }
        const seconds = Number(answer!.retryAfter);
        const wait = seconds > 0 ? seconds * SECOND : UNCONFIRMED.waitMs;
        refuse(entry, Math.min(wait, UNCONFIRMED.mostMs), true);
      }
      if (tries >= QUICK_TRIES) {
        report("envelope-refused", { status });
        throw new GatewayUnavailable();
      }
      await pause(clock, QUICK_PAUSE_MS * tries, signal);
    }
  }

  const get = (identity: Identity): Promise<SealedEnvelope> => {
    const entry = entryOf(identity);
    if (entry.loading) return entry.loading;
    if (entry.until > clock.now()) {
      if (entry.envelope) return Promise.resolve(entry.envelope);
      if (entry.refused) return Promise.reject(entry.refused);
    }
    delete entry.envelope;
    delete entry.refused;
    entry.loading = load(entry, identity)
      .then((envelope) => {
        entry.envelope = envelope;
        entry.until = clock.now() + KEEP_MS;
        entry.unconfirmedTries = 0;
        return envelope;
      })
      .finally(() => delete entry.loading);
    return entry.loading;
  };

  const drop = (id: string) => {
    for (const [key, entry] of kept) if (entry.id === id) kept.delete(key);
  };

  return {
    get,
    drop,
    async handoff(identity, positions, prepared) {
      const sealedEnvelope = prepared ?? (await get(identity));
      const { id, epoch, owner, chainId } = identity;
      const bytes = await unsealOwnerSecret(keys, {
        userPsId: id,
        epoch,
        sealedEnvelope,
        sealedEnvelopeVersion: MASTER_SIGNATURE_SECRET_VERSION,
      }).catch((error: unknown) => {
        // Damaged, or not this person's. The next request asks again.
        drop(id);
        throw error;
      });
      try {
        if (bytes.length !== MASTER_SIGNATURE_BYTES)
          throw new EnvelopeRefused(false);
        return {
          v: 1,
          owner,
          chainId,
          epoch,
          serverAddress: identity.serverAddress,
          serverPublicKey: identity.serverPublicKey,
          secretVersion: MASTER_SIGNATURE_SECRET_VERSION,
          secret: toHex(bytes),
          positions,
        };
      } finally {
        bytes.fill(0);
      }
    },
  };
}

/** Null for another epoch, another version or another shape. */
function readEnvelope(body: unknown, epoch: number): SealedEnvelope | null {
  const answer = body as {
    epoch?: unknown;
    envelopeVersion?: unknown;
    envelope?: Partial<SealedEnvelope>;
  } | null;
  if (
    typeof answer !== "object" ||
    answer?.epoch !== epoch ||
    answer.envelopeVersion !== 1
  )
    return null;
  const { envelope } = answer;
  if (envelope?.v !== 1) return null;
  const outer = readBox(envelope);
  const wrappedContentKey = readBox(envelope.wrappedContentKey);
  return outer && wrappedContentKey && { v: 1, ...outer, wrappedContentKey };
}

function readBox(value: unknown) {
  const { iv, ciphertext, tag } = (value ?? {}) as Record<string, unknown>;
  return typeof iv === "string" &&
    typeof ciphertext === "string" &&
    typeof tag === "string"
    ? { iv, ciphertext, tag }
    : null;
}
