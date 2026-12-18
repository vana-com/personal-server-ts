import type { FrontKeeper, KeyPath } from "../contracts/index.js";

const KEY_BYTES = 32;

/** 32 bytes each. Node holds them for as long as it runs. */
export interface SignInKeys {
  /** Encrypts the records. */
  state: Uint8Array;
  /** Hides owners in the table's keys. */
  lookup: Uint8Array;
  /** Authenticates tokens and sign-in codes. */
  tokens: Uint8Array;
}

export async function deriveStateKey(keeper: Pick<FrontKeeper, "deriveKey">) {
  return (await keeper.deriveKey("mcp/ingress/state/v1")).key;
}

export async function deriveSignInKeys(
  keeper: Pick<FrontKeeper, "deriveKey">,
): Promise<SignInKeys> {
  const derive = async (path: KeyPath) => (await keeper.deriveKey(path)).key;
  return {
    state: await deriveStateKey(keeper),
    lookup: await derive("front/state-lookup/v1"),
    tokens: await derive("front/tokens/v1"),
  };
}

/** A private copy, so nobody can change or erase a key in use. */
export function copyKey(key: Uint8Array): Uint8Array {
  if (key.length !== KEY_BYTES)
    throw new Error(`A sign-in key must be ${KEY_BYTES} bytes`);
  return Uint8Array.from(key);
}
