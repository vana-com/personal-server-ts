/**
 * Reads an owner's switch receipt from the Gateway, for a server that has no
 * Account session (an always-on server). Gateway contract:
 * `GET /v1/data/stream-cutover/status`. See "An always-on server" in
 * docs/stream-sync-legacy-write-refusal.md.
 *
 * Only two answers exist: `switched`, from a receipt whose signature this file
 * checked, and `unswitched`, from an explicit "no receipt" that nothing in the
 * registry contradicts. Everything else throws, and the mode is then unknown.
 */
import { dataRegistryDomain } from "@opendatalabs/vana-sdk/browser";
import {
  getAddress,
  keccak256,
  recoverTypedDataAddress,
  toHex,
  type Address,
  type Hex,
} from "viem";
import {
  AdditionsBudget as ResponseBudget,
  readBoundedJson,
} from "../../additions/budget.js";
import {
  NAMESPACE_CLAUSES,
  STREAM_CUTOVER_POLICY_HASH,
  STREAM_CUTOVER_TYPES,
} from "./cutover-signature.js";

export type CutoverAnswer = "switched" | "unswitched";

/**
 * Every receipt policy the Gateway has admitted. They differ in which old-file
 * deletions stay open after the switch, never in whether the account switched.
 */
const RECEIPT_POLICIES: ReadonlyMap<unknown, Hex> = new Map([
  [
    1,
    keccak256(
      toHex(
        `gateway-owner-stream-cutover-v1;${NAMESPACE_CLAUSES};operations=post,batch,status,tombstone;receipt-replay=allowed;pending=let-finish`,
      ),
    ),
  ],
  [
    2,
    keccak256(
      toHex(
        `gateway-owner-stream-cutover-v2;${NAMESPACE_CLAUSES};operations=post,batch,status;tombstone=owner-signed-exact-only;exclusive-replay=read-only;receipt-replay=allowed;adoption=first-receipt-only;pending=let-finish`,
      ),
    ),
  ],
  [3, STREAM_CUTOVER_POLICY_HASH],
]);
/** The longest a check of the mode may hold up the read that needs it. */
export const MODE_CHECK_LIMIT_MS = 5_000;
const MAX_ANSWER_BYTES = 64 * 1024;

/**
 * Signs exactly one request: GET `uri` at `aud`, as a server registered for the
 * owner. Returns the `Web3Signed` Authorization value. The host that holds the
 * server key supplies it; it must build the request itself and compare.
 */
export type CutoverReadAuthorizer = (read: {
  aud: string;
  uri: string;
  signal: AbortSignal;
}) => Promise<string>;

export interface CutoverReaderOptions {
  gatewayUrl: string;
  ownerAddress: Address;
  chainId: number;
  registryAddress: Address;
  authorize: CutoverReadAuthorizer;
  fetch?: typeof fetch;
}

/** The path and query of the status read, as the Gateway requires it signed. */
export function cutoverStatusUri(ownerAddress: string): string {
  return `/v1/data/stream-cutover/status?ownerAddress=${ownerAddress.toLowerCase()}`;
}

const record = (value: unknown): Record<string, unknown> | null =>
  typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
const sameText = (a: unknown, b: string) =>
  typeof a === "string" && a.toLowerCase() === b.toLowerCase();

export function createCutoverReader(
  options: CutoverReaderOptions,
): (limitMs?: number, stop?: AbortSignal) => Promise<CutoverAnswer> {
  const { ownerAddress, chainId, registryAddress } = options;
  const aud = new URL(options.gatewayUrl).origin;
  const uri = cutoverStatusUri(ownerAddress);
  const url = `${options.gatewayUrl.replace(/\/+$/, "")}${uri}`;
  const request: typeof fetch =
    options.fetch ?? ((input, init) => globalThis.fetch(input, init));

  const names = (value: Record<string, unknown>) =>
    value.chainId === String(chainId) &&
    sameText(value.registryAddress, registryAddress) &&
    sameText(value.ownerAddress, ownerAddress);

  /** Throws unless `value` is a receipt this owner, or a server of it, signed. */
  async function verifyReceipt(value: unknown): Promise<void> {
    const receipt = record(value);
    const policyHash = RECEIPT_POLICIES.get(receipt?.policyVersion);
    if (
      !receipt ||
      !names(receipt) ||
      !policyHash ||
      !sameText(receipt.policyHash, policyHash) ||
      typeof receipt.deadline !== "string" ||
      !/^\d{1,78}$/.test(receipt.deadline) ||
      typeof receipt.signature !== "string" ||
      !/^0x[0-9a-fA-F]{130}$/.test(receipt.signature) ||
      (receipt.signerAddress !== null &&
        typeof receipt.signerAddress !== "string")
    )
      throw new Error("The switch receipt is not valid for this account");
    const signer = await recoverTypedDataAddress({
      domain: dataRegistryDomain({
        chainId,
        contracts: { dataRegistry: registryAddress },
      } as Parameters<typeof dataRegistryDomain>[0]),
      types: STREAM_CUTOVER_TYPES,
      primaryType: "ActivateOwnerStreamSync",
      message: {
        ownerAddress: getAddress(ownerAddress),
        policyVersion: BigInt(receipt.policyVersion as number),
        policyHash,
        deadline: BigInt(receipt.deadline),
      },
      signature: receipt.signature as Hex,
    });
    // A null signer is the owner. A server's registration is the Gateway's
    // statement: it checked that when it admitted the receipt.
    if (!sameText(signer, receipt.signerAddress ?? ownerAddress))
      throw new Error("The switch receipt's signature does not match");
  }

  async function read(signal: AbortSignal): Promise<CutoverAnswer> {
    const authorization = await options.authorize({ aud, uri, signal });
    signal.throwIfAborted();
    const response = await request(url, {
      headers: { Authorization: authorization },
      cache: "no-store",
      redirect: "error",
      signal,
    });
    if (response.status !== 200) {
      void response.body?.cancel().catch(() => undefined);
      throw new Error(`The switch status read failed (${response.status})`);
    }
    const body = record(
      await readBoundedJson(
        response,
        // The helper also books the copy and the decoding.
        new ResponseBudget(MAX_ANSWER_BYTES * 5, undefined, signal),
      ),
    );
    const data = record(body?.data);
    if (
      body?.success !== true ||
      !data ||
      !names(data) ||
      !("receipt" in data) ||
      typeof data.streamRows !== "boolean"
    )
      throw new Error("The switch status answer is not valid");
    if (data.receipt !== null) {
      await verifyReceipt(data.receipt);
      return "switched";
    }
    // Some accounts were switched before receipts existed. Stream rows never
    // prove a switch, but they do contradict "not switched".
    if (data.streamRows)
      throw new Error("Stream rows exist without a switch receipt");
    return "unswitched";
  }

  return async (limitMs = MODE_CHECK_LIMIT_MS, stop) => {
    const limit = AbortSignal.timeout(limitMs);
    const signal = stop ? AbortSignal.any([limit, stop]) : limit;
    let onAbort: () => void = () => {};
    const expired = new Promise<never>((_, reject) => {
      onAbort = () =>
        reject(
          new Error(
            stop?.aborted
              ? "The switch status read was stopped"
              : "The switch status read timed out",
          ),
        );
      if (signal.aborted) onAbort();
      else signal.addEventListener("abort", onAbort, { once: true });
    });
    expired.catch(() => undefined);
    try {
      // Raced, so a signer that ignores the signal cannot hold a read open.
      return await Promise.race([read(signal), expired]);
    } finally {
      signal.removeEventListener("abort", onAbort);
    }
  };
}
