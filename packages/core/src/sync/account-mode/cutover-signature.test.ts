import { describe, it, expect } from "vitest";
import { privateKeyToAccount } from "viem/accounts";
import { createServerSigner } from "../../signing/signer.js";
import type { ServerAccount } from "../../keys/server-account.js";
import { buildStreamCutoverMessage } from "./cutover-signature.js";
import { cutoverSigner } from "./test-fixtures/cutover-verifier.js";

const owner = "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const config = {
  chainId: 14800,
  contracts: {
    dataRegistry: "0x1111111111111111111111111111111111111111",
    dataPortabilityPermissions: "0x2222222222222222222222222222222222222222",
    dataPortabilityServer: "0x3333333333333333333333333333333333333333",
  },
};
describe("stream cutover signature", () => {
  it("recovers the core builder signature using the independent cutoverSigner", async () => {
    const account = privateKeyToAccount(`0x${"11".repeat(32)}`);
    const signer = createServerSigner(
      account as unknown as ServerAccount,
      config,
    );
    const message = buildStreamCutoverMessage(
      { owner, policyVersion: 3, deadline: "1600" },
      owner,
      1000,
    );
    expect(message.policyHash).toBe(
      "0xe088d6a6898940ca5d343dc13c85ae26d5a4869ae15e0ad3ea59579b965a7cf9",
    );
    const signature = await signer.signStreamCutover(message);
    expect((await cutoverSigner(message, signature)).toLowerCase()).toBe(
      account.address.toLowerCase(),
    );
  });
  it.each([
    [
      {
        owner: "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        policyVersion: 3,
        deadline: "1600",
      },
      403,
    ],
    [{ owner, policyVersion: 2, deadline: "1600" }, 400],
    [{ owner, policyVersion: 3, deadline: "1901" }, 400],
    [{ owner, policyVersion: 3, deadline: "999" }, 400],
    [{ owner, policyVersion: 3, deadline: 1600 }, 400],
  ])("refuses an invalid challenge before signing: %j", (input, code) => {
    try {
      buildStreamCutoverMessage(input, owner, 1000);
      expect.fail("accepted invalid challenge");
    } catch (error) {
      expect(error).toMatchObject({ code });
    }
  });
  it("accepts both deadline boundaries", () => {
    for (const deadline of ["1000", "1900"])
      expect(
        buildStreamCutoverMessage(
          { owner, policyVersion: 3, deadline },
          owner,
          1000,
        ).deadline,
      ).toBe(BigInt(deadline));
  });
});
