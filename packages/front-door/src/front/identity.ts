/** Who a person is right now, by the Gateway and by the keeper's keys. */

import {
  McpOwnerAccessRevokedError,
  type McpOwnerBinding,
} from "@opendatalabs/personal-server-ts-server/mcp/tee";
import type { Address, Hex } from "viem";
import {
  deriveEnclaveIdentity,
  userPsId,
  type KeyDeriver,
} from "../keys/index.js";
import { GatewayUnavailable, type Gateway } from "./gateway.js";
import type { Person } from "./pool.js";

const MAX_KNOWN = 10_000;

/** One owner at one epoch, with the server key this front door has for them. */
export interface Identity extends Person {
  id: Hex;
  owner: Address;
  chainId: number;
  serverAddress: Address;
  serverPublicKey: Hex;
}

/** Not enrolled to the end, or with another server. Not a withdrawal. */
export class IdentityNotReady extends Error {
  override readonly name = "IdentityNotReady";
  constructor() {
    super("The identity is not ready here");
  }
}

export interface Identities {
  isCurrent(person: Identity): boolean;
  /**
   * Asked for every request, because the epoch decides who may still read.
   * Rejects with `McpOwnerAccessRevokedError` only when the Gateway says that
   * the owner has no identity any more, with `IdentityNotReady` when it has one
   * that this front door cannot serve now, and otherwise with
   * `GatewayUnavailable`.
   */
  current(binding: McpOwnerBinding, signal?: AbortSignal): Promise<Identity>;
}

export function createIdentities(options: {
  keys: KeyDeriver;
  gateway: Pick<Gateway, "get">;
  chainId: number;
  /** Whatever runs for an earlier epoch of this identity must end. */
  onEnded(id: Hex): void;
}): Identities {
  const { keys, gateway, chainId } = options;
  const epochs = new Map<Hex, number>();
  const publicKeys = new Map<string, { address: Address; publicKey: Hex }>();

  /** Public values only, so they may stay. */
  async function ownKeys(id: Hex, epoch: number) {
    const name = `${id}:${epoch}`;
    const known = publicKeys.get(name);
    if (known) return known;
    const { address, publicKey } = await deriveEnclaveIdentity(keys, id, epoch);
    publicKeys.set(name, { address, publicKey });
    if (publicKeys.size > MAX_KNOWN)
      publicKeys.delete(publicKeys.keys().next().value as string);
    return { address, publicKey };
  }

  return {
    isCurrent: ({ id, epoch }) => epochs.get(id) === epoch,
    async current({ owner, chainId: askedChain }, signal) {
      if (askedChain !== chainId) throw new IdentityNotReady();
      const id = userPsId(chainId, owner);
      const query = new URLSearchParams({ owner, chainId: String(chainId) });
      const { status, body } = await gateway.get(
        `/v1/identity?${query}`,
        undefined,
        signal,
      );
      signal?.throwIfAborted();
      if (typeof body !== "object" || body === null)
        throw new GatewayUnavailable();
      const ended = (error: Error) => {
        options.onEnded(id);
        return error;
      };
      // The route's own 404, not one of a Gateway without the route.
      if (
        status === 404 &&
        "success" in body &&
        body.success === false &&
        "error" in body &&
        body.error === "Identity not found"
      )
        throw ended(new McpOwnerAccessRevokedError());
      if (status !== 200) throw new GatewayUnavailable();
      const live = body as {
        state?: unknown;
        sealed?: unknown;
        identity?: Record<string, unknown>;
      };
      const said = live.identity;
      if (
        !said ||
        !sameText(said.userPsId, id) ||
        !sameText(said.ownerAddress, owner) ||
        said.chainId !== chainId ||
        !Number.isSafeInteger(said.epoch)
      )
        throw new GatewayUnavailable();
      const epoch = said.epoch as number;
      if (epoch < (epochs.get(id) ?? 0)) throw new IdentityNotReady();
      if (live.state === "retired")
        throw ended(new McpOwnerAccessRevokedError());
      // A new epoch that the owner has not finished.
      if (live.state !== "sealed" || live.sealed !== true)
        throw ended(new IdentityNotReady());
      const own = await ownKeys(id, epoch);
      const previous = epochs.get(id);
      if (previous !== undefined && epoch < previous)
        throw new IdentityNotReady();
      // Enrolled with another server: these keys cannot act for it.
      if (
        !sameText(said.address, own.address) ||
        !sameText(said.publicKey, own.publicKey)
      )
        throw ended(new IdentityNotReady());
      epochs.set(id, epoch);
      if (previous !== undefined && previous < epoch) options.onEnded(id);
      return {
        id,
        epoch,
        owner,
        chainId,
        serverAddress: own.address,
        serverPublicKey: own.publicKey,
      };
    },
  };
}

function sameText(left: unknown, right: string): boolean {
  return typeof left === "string" && left.toLowerCase() === right.toLowerCase();
}
