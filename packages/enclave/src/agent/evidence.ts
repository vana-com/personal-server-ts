import type { EnclaveIdentityEvidence } from "@opendatalabs/vana-sdk/protocol/identity";
import { buildIdentityEvidence } from "@opendatalabs/personal-server-ts-front-door/keys/identity/evidence";
import type { DstackClient } from "../dstack/client.js";
import { dstackInfo } from "../dstack/info-cache.js";
import type { IdentityRequestBody } from "./types.js";

export function buildEvidence(
  client: DstackClient,
  request: IdentityRequestBody,
): Promise<EnclaveIdentityEvidence> {
  return buildIdentityEvidence(
    client,
    async (reportData) => {
      const info = await dstackInfo(client);
      // dstack accepts 32-byte report_data here and zero-pads it to 64 bytes.
      return { ...info, ...(await client.quote(reportData)) };
    },
    request,
  );
}
