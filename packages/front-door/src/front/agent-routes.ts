/**
 * What the Gateway may ask of this front door: whether it is there, the
 * evidence for one identity, and to seal one delivered secret. No other agent
 * route exists here. An error is a status and one code from a short list.
 */

import { createHash, timingSafeEqual } from "node:crypto";
import { Hono, type Context } from "hono";
import { isAddress, isHex, type Address, type Hex } from "viem";
import type { FrontKeeper } from "../contracts/index.js";
import {
  AgentError,
  attestWithKeeper,
  buildIdentityEvidence,
  EnvelopeVersionMismatch,
  EpochRetired,
  MAX_EPOCH,
  sealDelivery,
  type IdentityRequestBody,
  type KeyDeriver,
  type SealRequestBody,
} from "../keys/index.js";
import type { Report } from "./report.js";

export const AGENT_PREFIX = "/agent/";
const MAX_BODY_BYTES = 64 * 1024;
const DRK_ID = /^[0-9a-f]{32}$/;

export interface AgentRoutesOptions {
  /** SHA-256 of the Gateway's bearer secret, hex. The secret is not here. */
  tokenSha256: string;
  chainId: number;
  keys: KeyDeriver;
  keeper: Pick<FrontKeeper, "info" | "status">;
  /** Numbers and yes or no, for the health answer. */
  health(): { draining: boolean; activeSandboxes: number };
  report: Report;
}

class BadRequest extends AgentError {
  constructor(status = 400, code = "BAD_REQUEST") {
    super("Request refused", status, code);
  }
}

export function createAgentRoutes(options: AgentRoutesOptions): Hono {
  const { chainId, keys, keeper, report } = options;
  if (!/^[0-9a-f]{64}$/.test(options.tokenSha256))
    throw new Error("The agent token is given as 64 hex characters of SHA-256");
  const expected = Buffer.from(options.tokenSha256, "hex");
  const app = new Hono();

  app.use("*", async (c, next) => {
    const header = c.req.header("authorization") ?? "";
    const token = /^Bearer (.{1,512})$/.exec(header)?.[1] ?? "";
    const given = createHash("sha256").update(token).digest();
    if (!timingSafeEqual(given, expected)) return refusal(401, "UNAUTHORIZED");
    await next();
    report("agent-request", { status: c.res.status });
  });

  app.get("/agent/v1/health", async (c) => {
    const { seed, role } = await keeper.status();
    return c.json({ ok: seed === "ready", role, seed, ...options.health() });
  });

  app.post("/agent/v1/identity", async (c) => {
    const body = await readBody(c);
    const request = identityBody(body, chainId);
    if (
      body.minEpoch !== undefined &&
      request.epoch < (body.minEpoch as number)
    )
      throw new EpochRetired();
    return c.json(
      await buildIdentityEvidence(keys, attestWithKeeper(keeper), request),
    );
  });

  app.post("/agent/v1/secrets/seal", async (c) =>
    c.json(await sealDelivery(keys, sealBody(await readBody(c), chainId))),
  );

  app.notFound(() => refusal(404, "NOT_FOUND"));
  app.onError((error) =>
    error instanceof AgentError
      ? refusal(error.status, error.code)
      : refusal(503, "UNAVAILABLE"),
  );
  return app;
}

function refusal(status: number, code: string): Response {
  return Response.json(
    { error: code, code },
    { status, headers: { "cache-control": "no-store" } },
  );
}

async function readBody(c: Context): Promise<Record<string, unknown>> {
  const chunks: Uint8Array[] = [];
  let bytes = 0;
  for await (const chunk of c.req.raw.body ?? []) {
    bytes += chunk.length;
    if (bytes > MAX_BODY_BYTES) throw new BadRequest(413, "BODY_TOO_LARGE");
    chunks.push(chunk);
  }
  let value: unknown;
  try {
    value = JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    throw new BadRequest();
  }
  if (typeof value !== "object" || value === null || Array.isArray(value))
    throw new BadRequest();
  return value as Record<string, unknown>;
}

function identityBody(
  body: Record<string, unknown>,
  chainId: number,
): IdentityRequestBody {
  const { ownerAddress, epoch, minEpoch } = body;
  if (
    !isAddressValue(ownerAddress) ||
    body.chainId !== chainId ||
    !isEpoch(epoch) ||
    (minEpoch !== undefined && !isEpoch(minEpoch))
  )
    throw new BadRequest();
  return { ownerAddress, chainId, epoch };
}

function sealBody(
  body: Record<string, unknown>,
  chainId: number,
): SealRequestBody {
  const request = identityBody(body, chainId);
  const { enclaveAddress, ciphertext, boundSigner, drkId } = body;
  // Version 2 is not served yet: its readers are not ready for it.
  if (body.envelopeVersion !== undefined && body.envelopeVersion !== 1)
    throw new EnvelopeVersionMismatch();
  if (
    !isAddressValue(enclaveAddress) ||
    !isHex(ciphertext, { strict: true }) ||
    (boundSigner !== undefined && !isAddressValue(boundSigner)) ||
    (drkId !== undefined && (typeof drkId !== "string" || !DRK_ID.test(drkId)))
  )
    throw new BadRequest();
  return {
    ...request,
    enclaveAddress,
    ciphertext: ciphertext as Hex,
    envelopeVersion: 1,
    ...(body.minEpoch === undefined
      ? {}
      : { minEpoch: body.minEpoch as number }),
    ...(boundSigner === undefined ? {} : { boundSigner }),
    ...(drkId === undefined ? {} : { drkId }),
  };
}

function isEpoch(value: unknown): value is number {
  const epoch = Number.isSafeInteger(value) ? (value as number) : 0;
  return epoch >= 1 && epoch <= MAX_EPOCH;
}

function isAddressValue(value: unknown): value is Address {
  return typeof value === "string" && isAddress(value);
}
