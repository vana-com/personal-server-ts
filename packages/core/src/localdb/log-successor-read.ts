import { HEAD_LIMIT_BYTES } from "@opendatalabs/personal-server-ts-stream-sync";
import { getAddress, type Address } from "viem";
import { z } from "zod";
import { AdditionsBudget, readBoundedJson } from "../additions/budget.js";
import type { RequestSigner } from "../signing/request-signer.js";
import {
  RegistryReadRefusedError,
  RegistryUnavailableError,
} from "../stream-sync/ports.js";
import { replicationScopeUri } from "../stream-sync/replication-read-uris.js";
import type { StreamLogAcceptance } from "./log-replication-evidence.js";

const missing = z.strictObject({ error: z.string() });
const successorShape = z.strictObject({
  lifetime: z.string(),
  acceptance: z.unknown(),
});

// At most two signed members, their predecessors and the two cutover slots.
// Use the protocol head limit as the enclosing budget, including JSON copies.
const CUTOVER_RESPONSE_BUDGET = HEAD_LIMIT_BYTES;

export interface StreamLogSuccessor {
  readonly lifetime: string;
  readonly acceptance: StreamLogAcceptance;
}

export type VerifyStreamLogSuccessor = (input: {
  readonly owner: Address;
  readonly legacyScope: string;
  readonly lifetime: string;
  readonly acceptance: unknown;
}) => Promise<StreamLogAcceptance | undefined>;

export interface GatewayCutoverRequests {
  readonly origin: string;
  readonly ownerAddress: Address;
  readonly requestSigner: RequestSigner;
  readonly fetch?: typeof globalThis.fetch;
}

const failed = (status: number) => `Gateway cutover request failed (${status})`;

export function gatewayCutoverRequests(input: GatewayCutoverRequests) {
  const origin = new URL(input.origin).origin;
  const ownerAddress = getAddress(input.ownerAddress).toLowerCase() as Address;

  async function send(
    uri: string,
    signal?: AbortSignal,
    // A device repairs a basis with this; a reader sends no body.
    write?: { readonly method: string; readonly json: unknown },
  ) {
    signal?.throwIfAborted();
    const method = write?.method ?? "GET";
    const body = write && new TextEncoder().encode(JSON.stringify(write.json));
    const authorization = await input.requestSigner.signRequest({
      aud: origin,
      method,
      uri,
      nonce: globalThis.crypto.randomUUID(),
      ...(body && { body }),
    });
    signal?.throwIfAborted();
    const response = await (input.fetch ?? globalThis.fetch)(
      new URL(uri, origin),
      {
        method,
        headers: {
          Authorization: authorization,
          ...(body && { "Content-Type": "application/json" }),
        },
        body,
        signal,
        cache: "no-store",
        redirect: "error",
      },
    );
    const status = response.status;
    if (status !== 200 && status !== 404) {
      await response.body?.cancel();
      throw status === 401 || status === 403
        ? new RegistryReadRefusedError(failed(status), status)
        : new Error(failed(status));
    }
    return {
      status,
      json: await readBoundedJson(
        response,
        new AdditionsBudget(CUTOVER_RESPONSE_BUDGET, undefined, signal),
      ),
    };
  }

  /** No answer is not a wrong answer: a caller may ask again later. */
  async function request(...given: Parameters<typeof send>) {
    try {
      return await send(...given);
    } catch (error) {
      given[1]?.throwIfAborted();
      if (error instanceof RegistryReadRefusedError) throw error;
      throw new RegistryUnavailableError(
        error instanceof Error ? error.message : String(error),
        { cause: error },
      );
    }
  }

  async function read(
    route: "legacy-basis" | "successor",
    scope: string,
    signal?: AbortSignal,
  ) {
    const { status, json } = await request(
      replicationScopeUri(route, ownerAddress, scope),
      signal,
    );
    if (status === 200) return json;
    if (missing.safeParse(json).data?.error === `no-${route}`) return null;
    throw new RegistryUnavailableError(failed(status));
  }

  return { ownerAddress, request, read };
}

/** Where a legacy connection moved, checked against the Gateway's signature. */
export function createGatewaySuccessorRead(
  input: GatewayCutoverRequests & {
    readonly verifySuccessor: VerifyStreamLogSuccessor;
  },
) {
  const { ownerAddress, read } = gatewayCutoverRequests(input);
  return async (
    legacyScope: string,
    signal?: AbortSignal,
  ): Promise<StreamLogSuccessor | null> => {
    const json = await read("successor", legacyScope, signal);
    if (json === null) return null;
    const { lifetime, acceptance: wire } = successorShape.parse(json);
    const acceptance = await input.verifySuccessor({
      owner: ownerAddress,
      legacyScope,
      lifetime,
      acceptance: wire,
    });
    if (!acceptance) throw new Error("Unverified replication successor");
    return { lifetime, acceptance };
  };
}
