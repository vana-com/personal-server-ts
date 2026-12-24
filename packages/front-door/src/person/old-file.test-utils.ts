import type { Hex } from "viem";
import type { privateKeyToAccount } from "viem/accounts";
import { encryptWithPassword } from "@opendatalabs/vana-sdk/node";
import { computeDataPointId } from "@opendatalabs/personal-server-ts-core/sync";
import {
  createOwnerKeyring,
  openpgpWriteKey,
} from "@opendatalabs/personal-server-ts-core/keys";
import type { createHostedAccount } from "../../../server/src/localdb/hosted-account.test-utils.js";

export async function serveOldFile(
  account: Awaited<ReturnType<typeof createHostedAccount>>,
  owner: ReturnType<typeof privateKeyToAccount>,
  signature: Hex,
  old: string,
) {
  const id = computeDataPointId(owner.address, old);
  const key = openpgpWriteKey(
    createOwnerKeyring({ legacySignature: signature }),
    old,
    false,
  );
  const bytes = key.store(
    await encryptWithPassword(
      new TextEncoder().encode(
        JSON.stringify({
          version: "1.0",
          scope: old,
          collectedAt: "2026-01-21T10:00:00Z",
          data: { text: "oldgarden" },
        }),
      ),
      key.password,
    ),
  );
  account.remote.intercept = async (url, object) => {
    if (object === old + "/1") return new Response(bytes.slice());
    if (url.pathname.endsWith(id))
      return Response.json({
        data: {
          id,
          ownerAddress: owner.address,
          scope: old,
          dataHash: `0x${"11".repeat(32)}`,
          metadataHash: `0x${"22".repeat(32)}`,
          expectedVersion: "1",
          addedAt: "2026-01-21T10:00:00.000Z",
          deletedAt: null,
        },
      });
  };
}
