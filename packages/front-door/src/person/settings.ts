import tls from "node:tls";
import type { DataPortabilityGatewayConfig } from "@opendatalabs/vana-sdk/node";
import { isAddress } from "viem";

/** One network's settings. A file of the measured image, never of the host. */
export interface PersonSettings {
  readonly gateway: DataPortabilityGatewayConfig & { readonly url: string };
  readonly storageUrl: string;
  /**
   * Whose signature makes a move to record replication true. Absent: a source
   * that moved cannot be read, and the read says so.
   */
  readonly gatewayReceiptSigner?: `0x${string}`;
}

function origin(value: unknown): string {
  if (typeof value !== "string" || !URL.canParse(value))
    throw new Error("settings: a URL is missing");
  const url = new URL(value);
  const isLocal = url.hostname === "127.0.0.1" || url.hostname === "localhost";
  if (url.protocol !== "https:" && !(url.protocol === "http:" && isLocal))
    throw new Error("settings: a URL is not https");
  if (url.href !== `${url.origin}/`)
    throw new Error("settings: a URL is more than an origin");
  return url.origin;
}

/** Throws unless every setting is there: a default could name another network. */
export function parsePersonSettings(value: unknown): PersonSettings {
  const { gateway, storageUrl, gatewayReceiptSigner, testRoot } = (value ??
    {}) as {
    gateway?: { url?: unknown; chainId?: unknown; contracts?: unknown };
    storageUrl?: unknown;
    gatewayReceiptSigner?: unknown;
    testRoot?: unknown;
  };
  if (typeof testRoot === "string") tls.setDefaultCACertificates([testRoot]);
  const chainId = gateway?.chainId;
  if (!Number.isSafeInteger(chainId) || (chainId as number) < 1)
    throw new Error("settings: the chain is missing");
  const given = (gateway?.contracts ?? {}) as Record<string, unknown>;
  const contract = (name: keyof PersonSettings["gateway"]["contracts"]) => {
    const address = given[name];
    if (typeof address !== "string" || !isAddress(address))
      throw new Error("settings: a contract is missing");
    return address;
  };
  if (
    gatewayReceiptSigner !== undefined &&
    (typeof gatewayReceiptSigner !== "string" ||
      !isAddress(gatewayReceiptSigner))
  )
    throw new Error("settings: the Gateway's signer is not an address");
  return {
    ...(gatewayReceiptSigner !== undefined && { gatewayReceiptSigner }),
    gateway: {
      url: origin(gateway?.url),
      chainId: chainId as number,
      contracts: {
        dataRegistry: contract("dataRegistry"),
        dataPortabilityPermissions: contract("dataPortabilityPermissions"),
        dataPortabilityServer: contract("dataPortabilityServer"),
        dataPortabilityGrantees: contract("dataPortabilityGrantees"),
        dataPortabilityEscrow: contract("dataPortabilityEscrow"),
        feeRegistry: contract("feeRegistry"),
      },
    },
    storageUrl: origin(storageUrl),
  };
}

/** Limit concurrent decryption and materialization in a 512 MiB sandbox. */
export const PERSON_READ_CONCURRENCY = {
  maxConcurrentLoads: 1,
  maxConcurrentBodies: 1,
} as const;
