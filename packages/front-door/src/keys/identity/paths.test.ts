import { describe, expect, it, vi } from "vitest";
import { userPsId as sdkUserPsId } from "@opendatalabs/vana-sdk/protocol/identity";
import {
  concat,
  hexToBytes,
  keccak256,
  pad,
  stringToBytes,
  toBytes,
} from "viem";
import {
  FIRST_EPOCH,
  MAX_EPOCH,
  USER_PS_ID_DOMAIN,
  sealingPath,
  userPsId,
  walletPath,
} from "./paths.js";
import { createFakeKeyDeriver } from "../../testing/index.js";
import { seal } from "../sealing/envelope.js";
import { deriveEnclaveIdentity } from "./wallet.js";

const OWNER = "0x1234567890AbcdEF1234567890aBcdef12345678" as const;
const CHAIN_ID = 14800;
const FIXED_ID =
  "0x0000000000000000000000000000000000000000000000000000000000000abc" as const;
const NEXT_EPOCH = FIRST_EPOCH + 1;
const INVALID_EPOCHS = [0, -1, 1.5];

describe("userPsId", () => {
  it("is keccak256(domain || uint256(chainId) || address)", () => {
    const expected = keccak256(
      concat([
        stringToBytes(USER_PS_ID_DOMAIN),
        pad(toBytes(CHAIN_ID), { size: 32 }),
        hexToBytes(OWNER),
      ]),
    );

    expect(userPsId(CHAIN_ID, OWNER)).toBe(expected);
  });

  it("ignores address casing", () => {
    expect(userPsId(CHAIN_ID, OWNER.toLowerCase() as `0x${string}`)).toBe(
      userPsId(CHAIN_ID, OWNER),
    );
  });

  it("matches the SDK userPsId bytes", () => {
    expect(userPsId(CHAIN_ID, OWNER)).toBe(sdkUserPsId(CHAIN_ID, OWNER));
  });

  it("differs by chain and owner", () => {
    const base = userPsId(CHAIN_ID, OWNER);

    expect(userPsId(CHAIN_ID + 1, OWNER)).not.toBe(base);
    expect(
      userPsId(CHAIN_ID, "0x0000000000000000000000000000000000000001"),
    ).not.toBe(base);
  });

  it("rejects a malformed address", () => {
    expect(() => userPsId(CHAIN_ID, "0xnope")).toThrow();
  });
});

describe("paths", () => {
  it("wallet path is exact", () => {
    expect(walletPath(FIXED_ID, FIRST_EPOCH)).toBe(
      `users/${FIXED_ID}/wallet/ethereum/secp256k1/v1`,
    );
  });

  it("sealing path is exact", () => {
    expect(sealingPath(FIXED_ID, FIRST_EPOCH)).toBe(
      `users/${FIXED_ID}/secrets/master-signature/v1`,
    );
  });

  it("seals the DRK secret (version 2) under its own path", () => {
    expect(sealingPath(FIXED_ID, FIRST_EPOCH, 2)).toBe(
      `users/${FIXED_ID}/secrets/drk/v1`,
    );
    expect(sealingPath(FIXED_ID, FIRST_EPOCH, 1)).toBe(
      sealingPath(FIXED_ID, FIRST_EPOCH),
    );
  });

  it("changes paths with the epoch", () => {
    expect(walletPath(FIXED_ID, NEXT_EPOCH)).not.toBe(
      walletPath(FIXED_ID, FIRST_EPOCH),
    );
    expect(sealingPath(FIXED_ID, NEXT_EPOCH)).not.toBe(
      sealingPath(FIXED_ID, FIRST_EPOCH),
    );
  });

  it.each(INVALID_EPOCHS)("rejects invalid epoch %s", (epoch) => {
    expect(() => walletPath(FIXED_ID, epoch)).toThrow(Error);
    expect(() => sealingPath(FIXED_ID, epoch)).toThrow(Error);
  });
});

describe("epoch limit", () => {
  it("builds paths up to the keeper's limit, and the keeper derives them", async () => {
    const keys = createFakeKeyDeriver();
    expect(MAX_EPOCH).toBe(999_999_999);
    for (const path of [
      walletPath(FIXED_ID, MAX_EPOCH),
      sealingPath(FIXED_ID, MAX_EPOCH),
      sealingPath(FIXED_ID, MAX_EPOCH, 2),
    ])
      await expect(keys.deriveKey(path)).resolves.toBeDefined();
  });

  it("refuses a later epoch before any key is asked for", async () => {
    const deriveKey = vi.fn();
    const keys = { deriveKey };
    const later = MAX_EPOCH + 1;
    expect(() => walletPath(FIXED_ID, later)).toThrow("epoch");
    expect(() => sealingPath(FIXED_ID, later)).toThrow("epoch");
    await expect(deriveEnclaveIdentity(keys, FIXED_ID, later)).rejects.toThrow(
      "epoch",
    );
    await expect(
      seal(keys, FIXED_ID, later, new Uint8Array(1)),
    ).rejects.toThrow("epoch");
    expect(deriveKey).not.toHaveBeenCalled();
  });
});
