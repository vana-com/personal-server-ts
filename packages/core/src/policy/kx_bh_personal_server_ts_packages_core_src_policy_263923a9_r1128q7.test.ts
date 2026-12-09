// Copyright The Personal Server Contributors
import { expect, test } from "vitest";
import { acceptAnyGrantAuthenticityForTests } from "../test-utils/grant-authenticity.js";
import { resolveDataListGrantScopes } from "./data-read.js";

test("a malformed looked-up grant reports a gateway response error", async () => {
  const owner = "0x0000000000000000000000000000000000000001";
  const signer = "0x0000000000000000000000000000000000000002";
  const ports = {
    grantAuthenticity: acceptAnyGrantAuthenticityForTests,
    authSessionVerifier: { getBuilder: async () => ({ id: signer }) },
    grantVerifier: {
      getGrant: async () => ({
        id: "fixture-grant",
        granteeId: signer,
        grantorAddress: owner,
        scopes: "not-a-list",
        expiresAt: null,
        revokedAt: null,
      }),
    },
  } as unknown as Parameters<typeof resolveDataListGrantScopes>[1];

  await expect(
    resolveDataListGrantScopes(
      { signer, grantId: "fixture-grant", serverOwner: owner },
      ports,
    ),
  ).rejects.toThrow("Grant lookup returned an invalid response");
});
