import type { HostedSourcePosition } from "@opendatalabs/personal-server-ts-core/hosted-stream-reader";
import type { Address, Hex } from "viem";

/**
 * What a front door gives a person sandbox, once, through the attested channel.
 * The channel itself is specified in keeper/PROTOCOL.md; TypeScript never
 * implements it. No key of the connected app is ever in here.
 */
export interface OwnerHandoff {
  v: 1;
  owner: Address;
  chainId: number;
  epoch: number;
  serverAddress: Address;
  serverPublicKey: Hex;
  /** 1: the master signature. 2: the DRK secret. */
  secretVersion: 1 | 2;
  secret: Hex;
  positions: HostedSourcePosition[];
}
