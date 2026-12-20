import { bytesToHex, hexToBytes } from "viem";
import { describe, expect, it } from "vitest";
import {
  LegacyKeyUnavailableError,
  scopeKey,
} from "@opendatalabs/vana-sdk/browser";
import core from "./__fixtures__/drk-v1.core.json";
import { createOwnerKeyring } from "./owner-keyring.js";

const drk = hexToBytes(`0x${core.inputs.drk}`);
const signature = `0x${core.inputs.legacyMasterSig}` as const;
const scope = core.inputs.scope;

describe("createOwnerKeyring", () => {
  it("uses the SDK core fixture version 2", () => {
    expect(core.version).toBe(2);
  });

  it("holds the DRK and the capsule signature of a migrated owner", () => {
    const keyring = createOwnerKeyring({ drk, legacySignature: signature });
    expect(keyring.drkId).toBe(core.drkId.value);
    expect(bytesToHex(scopeKey(keyring, scope, keyring.drkId))).toBe(
      `0x${core.scopeKey.value}`,
    );
    expect(bytesToHex(scopeKey(keyring, scope))).toBe(
      `0x${core.legacyScopeKey.value}`,
    );
    expect(keyring.streamRoot).toBe("legacy-v1");
  });

  it("gives an owner with only a DRK the DRK stream root and no legacy key", () => {
    const keyring = createOwnerKeyring({ drk });
    expect(keyring.streamRoot).toBe("drk");
    expect(keyring.legacyMasterSig).toBeUndefined();
    expect(() => scopeKey(keyring, scope)).toThrow(LegacyKeyUnavailableError);
  });

  it("accepts the signature as raw bytes and keeps an explicit stream root", () => {
    const keyring = createOwnerKeyring({
      drk,
      legacySignature: hexToBytes(signature),
      streamRoot: "drk",
    });
    expect(keyring.streamRoot).toBe("drk");
    expect(bytesToHex(scopeKey(keyring, scope))).toBe(
      `0x${core.legacyScopeKey.value}`,
    );
  });

  it("refuses to build a keyring with no key", () => {
    expect(() => createOwnerKeyring({})).toThrow();
  });
});
