/** A Gateway in memory, behind the `fetch` that the front door is given. */

import {
  GRANT_REVOCATION_TYPES,
  grantRevocationDomain,
  parseWeb3SignedHeader,
} from "@opendatalabs/vana-sdk/node";
import type {
  SignedBuilder,
  SignedGrant,
} from "@opendatalabs/personal-server-ts-core/policy";
import {
  getAddress,
  recoverMessageAddress,
  toHex,
  type Address,
  type Hex,
} from "viem";
import type { privateKeyToAccount } from "viem/accounts";
import {
  deriveEnclaveIdentity,
  seal,
  userPsId,
  type KeyDeriver,
  type SealedEnvelope,
} from "../keys/index.js";
import { FAKE_CHAIN_ID } from "../testing/fake-keys.js";

export const GATEWAY_URL = "https://gateway.example";

export interface Enrolled {
  owner: Address;
  epoch: number;
  state: string;
  address: Address;
  publicKey: Hex;
  envelope: SealedEnvelope;
}

export interface FakeGateway {
  fetch: typeof fetch;
  /** Every request, as "METHOD path". */
  calls: string[];
  grants: Map<string, SignedGrant & { revocationSignerAddress?: Address }>;
  revoke(
    grantId: string,
    owner: ReturnType<typeof privateKeyToAccount>,
  ): Promise<void>;
  builders: Map<string, SignedBuilder>;
  people: Map<string, Enrolled>;
  enrol(
    keys: KeyDeriver,
    owner: ReturnType<typeof privateKeyToAccount>,
    epoch?: number,
  ): Promise<Hex>;
  /** Answers before anything else does, when it returns something. */
  instead?: (method: string, path: string) => Response | Error | undefined;
}

export const refused = (
  status: number,
  fields: Record<string, unknown> = {},
  headers?: HeadersInit,
) => Response.json({ success: false, ...fields }, { status, headers });

export function createFakeGateway(): FakeGateway {
  const spent = new Set<string>();
  const people: FakeGateway["people"] = new Map();
  const grants: FakeGateway["grants"] = new Map();
  const builders: FakeGateway["builders"] = new Map();

  async function envelope(path: string, id: string, headers: Headers) {
    const { payload, payloadBase64, signature } = await parseWeb3SignedHeader(
      headers.get("authorization") ?? "",
    );
    const signer = await recoverMessageAddress({
      message: payloadBase64,
      signature,
    });
    if (
      spent.has(payloadBase64) ||
      payload.uri !== path ||
      payload.method !== "GET" ||
      payload.aud !== GATEWAY_URL
    )
      return refused(401, { reason: "REPLAYED" });
    spent.add(payloadBase64);
    const person = people.get(id);
    if (!person || person.state === "retired" || person.address !== signer)
      return refused(403);
    return Response.json({
      epoch: person.epoch,
      envelopeVersion: 1,
      envelope: person.envelope,
    });
  }

  const gateway: FakeGateway = {
    calls: [],
    grants,
    builders,
    people,
    async revoke(grantId, owner) {
      const row = grants.get(grantId)!;
      const grantVersion = BigInt(row.grantVersion) + 1n;
      const { gatewayConfig } =
        await import("../../../server/src/mcp/signed-grants.test-utils.js");
      const revocationSignature = await owner.signTypedData({
        domain: grantRevocationDomain(gatewayConfig),
        types: GRANT_REVOCATION_TYPES,
        primaryType: "GrantRevocation",
        message: {
          grantorAddress: owner.address,
          grantId: grantId as Hex,
          grantVersion,
        },
      });
      grants.set(grantId, {
        ...row,
        grantVersion: String(grantVersion),
        revokedAt: new Date().toISOString(),
        revocationSignature,
        revocationSignerAddress: owner.address,
      });
    },
    async enrol(keys, owner, epoch = 1) {
      const id = userPsId(FAKE_CHAIN_ID, owner.address);
      const { address, publicKey } = await deriveEnclaveIdentity(
        keys,
        id,
        epoch,
      );
      const secret = new Uint8Array(65).fill(epoch);
      people.set(id, {
        owner: owner.address,
        epoch,
        state: "sealed",
        address,
        publicKey,
        envelope: await seal(keys, id, epoch, secret),
      });
      return id;
    },
    async fetch(input, init) {
      const request = new Request(input as URL, init);
      const url = new URL(request.url);
      const path = url.pathname;
      gateway.calls.push(`${request.method} ${path}`);
      const given = gateway.instead?.(request.method, path);
      if (given instanceof Error) throw given;
      if (given) return given;
      const [, , kind, id = "", rest] = path.split("/");
      if (kind === "identity" && rest === "envelope")
        return envelope(path, id, request.headers);
      if (kind === "identity") {
        const owner = getAddress(url.searchParams.get("owner")!);
        const chainId = Number(url.searchParams.get("chainId"));
        const userId = userPsId(chainId, owner);
        const person = people.get(userId);
        if (!person) return refused(404, { error: "Identity not found" });
        const { epoch, address, publicKey, state } = person;
        return Response.json({
          identity: {
            userPsId: userId,
            ownerAddress: owner,
            chainId,
            epoch,
            address,
            publicKey,
          },
          state,
          sealed: state === "sealed",
        });
      }
      if (kind === "builders" && request.method === "POST") {
        const body = (await request.json()) as SignedBuilder;
        const { deriveBuilderId } =
          await import("@opendatalabs/personal-server-ts-core/policy");
        const { gatewayConfig } =
          await import("../../../server/src/mcp/signed-grants.test-utils.js");
        builders.set(body.granteeAddress.toLowerCase(), {
          ...body,
          id: deriveBuilderId(body, gatewayConfig),
          addedAt: new Date().toISOString(),
          signature: request.headers
            .get("authorization")!
            .replace("Web3Signed ", "") as Hex,
        });
        return Response.json({}, { status: 201 });
      }
      const data =
        kind === "builders"
          ? builders.get(id.toLowerCase())
          : kind === "grants"
            ? grants.get(id.toLowerCase())
            : undefined;
      if (data && "expiresAt" in data) {
        const expired =
          data.expiresAt !== null && Date.parse(data.expiresAt) <= Date.now();
        return Response.json({
          data: Object.assign({ expired, status: "confirmed" }, data),
        });
      }
      return data ? Response.json({ data }) : refused(404);
    },
  };
  return gateway;
}

export const secretOfEpoch = (epoch: number) =>
  toHex(new Uint8Array(65).fill(epoch));
