import { createHash } from "node:crypto";
import { createGatewayClient } from "@opendatalabs/vana-sdk/node";
import {
  createVanaSyncStorageAdapter,
  type StorageReadAuthorizer,
} from "@opendatalabs/personal-server-ts-core/storage/adapters";
import type { CreateServerOptions } from "./bootstrap.js";
import type { ServerConfig } from "@opendatalabs/personal-server-ts-core/schemas";
import {
  createPublicOnlyAccount,
  recoverOwnerAddress,
} from "@opendatalabs/personal-server-ts-core/keys";
import { isHex, keccak256, stringToHex, type Address, type Hex } from "viem";
import type { OwnerDrkInput } from "./drk/owner-keys.js";

export interface EnclaveEnv {
  /** Delivery v1: the owner's master signature. */
  ownerSignature?: Hex;
  /** Delivery v2 (DRK Minimum spec 4.9): the DRK, the owner and the capsule. */
  ownerDrk?: OwnerDrkInput;
  accessToken: string;
  serverAddress: Address;
  serverPublicKey: Hex;
  agentUrl: string;
}

const STORAGE_READ_SIGNING_PATH = "/agent/v1/storage/reads/sign";
/** Matches the storage adapter's signing timeout, after which a read goes unsigned. */
const AGENT_RPC_TIMEOUT_MS = 5_000;

/**
 * Storage read claims from the node agent, which signs a GET or HEAD only for
 * a blob of the bound owner on the node's own storage origin. One local RPC
 * per read: a claim is bound to one path, so none is reused for another.
 */
function createAgentStorageReadAuthorizer(input: {
  env: Pick<EnclaveEnv, "agentUrl" | "accessToken">;
  ownerAddress: Address;
  chainId: number;
}): StorageReadAuthorizer {
  const endpoint = `${input.env.agentUrl.replace(/\/+$/, "")}${STORAGE_READ_SIGNING_PATH}`;
  return async ({ method, url, signal }) => {
    const timeout = AbortSignal.timeout(AGENT_RPC_TIMEOUT_MS);
    const response = await fetch(endpoint, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${input.env.accessToken}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        owner: input.ownerAddress,
        chainId: input.chainId,
        method,
        uri: new URL(url).pathname,
      }),
      redirect: "error",
      signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
    });
    if (!response.ok) {
      await response.body?.cancel();
      // "failed (5xx)" reads as transient to the storage retry policy; a
      // refusal is final.
      throw Object.assign(
        new Error(
          response.status >= 500
            ? `Storage read signing failed (${response.status})`
            : `Storage read signing refused (${response.status})`,
        ),
        { status: response.status },
      );
    }
    const result: unknown = await response.json();
    if (
      typeof result !== "object" ||
      result === null ||
      !("authorization" in result) ||
      typeof result.authorization !== "string" ||
      !result.authorization.startsWith("Web3Signed ")
    )
      throw new Error("Invalid storage read authorization");
    return result.authorization;
  };
}

/** Sandbox adapter: all signing stays behind the node's closed agent RPCs. */
export async function createEnclaveAdditionsPorts(
  config: ServerConfig,
  env: EnclaveEnv,
): Promise<
  Pick<
    CreateServerOptions,
    "additionsInventorySigner" | "additionsWriter" | "storageReadAuthorizer"
  >
> {
  const ownerAddress = env.ownerDrk
    ? env.ownerDrk.ownerAddress
    : await recoverOwnerAddress(env.ownerSignature!);
  const storageReadAuthorizer = createAgentStorageReadAuthorizer({
    env,
    ownerAddress,
    chainId: config.gateway.chainId,
  });
  const sources = new Map<string, string>();
  const sourceFor = (scope: string) =>
    scope.startsWith("vana.system.additions.")
      ? scope.slice("vana.system.additions.".length)
      : sources.get(scope);
  async function rpc(body: Record<string, unknown>) {
    const response = await fetch(
      `${env.agentUrl.replace(/\/+$/, "")}/agent/v1/additions/sign`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${env.accessToken}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          ...body,
          owner: ownerAddress,
          chainId: config.gateway.chainId,
        }),
        redirect: "error",
        signal: AbortSignal.timeout(15_000),
      },
    );
    if (!response.ok) {
      await response.body?.cancel();
      throw new Error(`Additions signing refused (${response.status})`);
    }
    const result: unknown = await response.json();
    if (typeof result !== "object" || result === null)
      throw new Error("Invalid additions signing result");
    return result;
  }
  const additionsInventorySigner: NonNullable<
    CreateServerOptions["additionsInventorySigner"]
  > = {
    async signRequest(params) {
      if (
        params.aud !== new URL(config.gateway.url).origin ||
        params.method !== "GET" ||
        params.body ||
        params.grantId !== undefined
      )
        throw new Error("Only inventory signing is supported");
      const uri = new URL(params.uri, params.aud);
      if (
        uri.origin !== params.aud ||
        !/^\/v1\/data\/0x[0-9a-f]{64}\/versions$/.test(uri.pathname) ||
        uri.hash ||
        uri.searchParams.get("user") !== ownerAddress.toLowerCase() ||
        [...uri.searchParams.keys()].join(",") !== "user,scope,after,limit"
      )
        throw new Error("Only canonical inventory signing is supported");
      const source = uri.searchParams.get("scope");
      if (source && !source.startsWith("vana.system."))
        sources.set(
          `vana.system.additions-hash.${keccak256(stringToHex(source)).slice(2)}`,
          source,
        );
      const result = await rpc({
        kind: "inventory",
        scope: uri.searchParams.get("scope"),
        after: uri.searchParams.get("after"),
        limit: uri.searchParams.get("limit"),
      });
      if (
        !("authorization" in result) ||
        typeof result.authorization !== "string"
      )
        throw new Error("Invalid inventory authorization");
      return result.authorization;
    },
  };
  // This account cannot sign: reads are signed by the agent's read RPC and
  // upload authorization uses the dedicated RPC below.
  const readStorage = createVanaSyncStorageAdapter({
    config,
    serverOwner: ownerAddress,
    serverAccount: createPublicOnlyAccount({
      address: env.serverAddress,
      publicKey: env.serverPublicKey,
    }),
    readOnly: { authorizeRead: storageReadAuthorizer },
  });
  const storageEndpoint = (
    config.storage.config.vana?.apiUrl ?? "https://storage.vana.org"
  ).replace(/\/+$/, "");
  const keyUrl = (address: string, key: string) =>
    `${storageEndpoint}/v1/chains/${config.gateway.chainId}/blobs/${address.toLowerCase()}/${key.split("/").map(encodeURIComponent).join("/")}`;
  const storageAdapter: NonNullable<
    CreateServerOptions["additionsWriter"]
  >["storageAdapter"] = {
    urlForKey(key) {
      return keyUrl(ownerAddress, key);
    },
    async upload(key, data) {
      const parts = key.split("/");
      if (parts.length !== 2) throw new Error("Invalid checkpoint key");
      const result = await rpc({
        kind: "upload",
        sourceScope: sourceFor(parts[0] ?? ""),
        scope: parts[0],
        version: parts[1],
        bodyHash: `sha256:${createHash("sha256").update(data).digest("hex")}`,
      });
      if (
        !("authorization" in result) ||
        typeof result.authorization !== "string"
      )
        throw new Error("Invalid upload authorization");
      const url = keyUrl(ownerAddress, key);
      const response = await fetch(url, {
        method: "PUT",
        headers: {
          Authorization: result.authorization,
          "Content-Type": "application/octet-stream",
        },
        body: new Uint8Array(data),
        redirect: "error",
        signal: AbortSignal.timeout(15_000),
      });
      await response.body?.cancel();
      if (!response.ok)
        throw new Error(`Checkpoint upload failed (${response.status})`);
      return url;
    },
    async download(url) {
      return readStorage.download(url);
    },
    async downloadBounded(url, budget) {
      return readStorage.downloadBounded(url, budget);
    },
    async exists(url) {
      return readStorage.exists(url);
    },
    async delete() {
      throw new Error("Checkpoint deletion is not authorized");
    },
  };
  return {
    additionsInventorySigner,
    storageReadAuthorizer,
    additionsWriter: {
      storageAdapter,
      gateway: createGatewayClient(config.gateway.url),
      signer: {
        async signAddData(message) {
          if (message.ownerAddress.toLowerCase() !== ownerAddress.toLowerCase())
            throw new Error("Checkpoint owner mismatch");
          const result = await rpc({
            kind: "register",
            sourceScope: sourceFor(message.scope),
            scope: message.scope,
            version: String(message.expectedVersion),
            dataHash: message.dataHash,
            metadataHash: message.metadataHash,
          });
          if (!("signature" in result) || !isHex(result.signature))
            throw new Error("Invalid checkpoint signature");
          return result.signature;
        },
      },
    },
  };
}
