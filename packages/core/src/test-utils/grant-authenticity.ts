/**
 * TEST DOUBLE ONLY. Accepts every builder row and every live grant row, the
 * way the read path behaved before the PS checked owner signatures.
 *
 * Use it in tests whose subject is something else (routing, storage, scope
 * matching, fees). It must never reach a runtime: production wiring is
 * `createGrantAuthenticity` (bootstrap.ts, browser-runtime.ts), and the
 * policy fails closed (ServerNotConfiguredError) when the port is missing.
 * Signature behaviour is tested in grants/owner-signed-grant.test.ts, the
 * model-conformance test policy/data-read.model.test.ts, and
 * tests/e2e/lying-gateway.e2e.test.ts.
 */
import type { GatewayGrantResponse } from "@opendatalabs/vana-sdk/browser";
import type { GrantAuthenticityPort } from "../grants/owner-signed-grant.js";

export const acceptAnyGrantAuthenticityForTests: GrantAuthenticityPort = {
  async assertBuilderSigned() {},
  async assertOwnerSigned(grant: GatewayGrantResponse) {
    return {
      grantorAddress: grant.grantorAddress as `0x${string}`,
      granteeId: grant.granteeId as `0x${string}`,
      scopes: [...(grant.scopes ?? [])],
      grantVersion: BigInt(
        /^[0-9]+$/.test(String(grant.grantVersion))
          ? String(grant.grantVersion)
          : "0",
      ),
      expiresAt: 0n,
      signer: grant.grantorAddress as `0x${string}`,
    };
  },
};
