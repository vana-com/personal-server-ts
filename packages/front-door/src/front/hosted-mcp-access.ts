import { z } from "zod";
import { deriveEnclaveAccount, type KeyDeriver } from "../keys/index.js";
import type { Identity } from "./identity.js";
import { untilAborted } from "./clock.js";

const ENDPOINT = "https://account-dev.vana.org/api/v1/hosted/mcp-access";
const decision = z.object({ allowed: z.boolean() }).strict();

export async function checkHostedMcpAccess(
  keys: KeyDeriver,
  person: Identity,
  parent: AbortSignal,
  requestFetch: typeof fetch = fetch,
): Promise<boolean> {
  const { id, chainId, epoch } = person;
  const owner = person.owner.toLowerCase();
  const account = await deriveEnclaveAccount(keys, id, epoch);
  const issuedAt = Math.floor(Date.now() / 1000);
  const signature = await account.signMessage(
    [
      "vana.hosted-mcp.v1",
      ENDPOINT,
      String(chainId),
      owner,
      String(epoch),
      String(issuedAt),
    ].join("\n"),
  );

  const signal = AbortSignal.any([parent, AbortSignal.timeout(5000)]);
  signal.throwIfAborted();
  const response = await untilAborted(
    requestFetch(ENDPOINT, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ owner, chainId, epoch, issuedAt, signature }),
      redirect: "error",
      cache: "no-store",
      signal,
    }),
    signal,
  );
  if (response.status !== 200 || !response.body) {
    void response.body?.cancel().catch(() => {});
    throw new Error("Account unavailable");
  }
  const reader = response.body.getReader();
  const bytes = Buffer.alloc(1024);
  let size = 0;
  try {
    for (;;) {
      const { done, value } = await untilAborted(reader.read(), signal);
      if (done) break;
      if (size + value.length > bytes.length)
        throw new Error("Account response too large");
      bytes.set(value, size);
      size += value.length;
    }
    return decision.parse(JSON.parse(bytes.toString("utf8", 0, size))).allowed;
  } finally {
    void reader.cancel().catch(() => {});
  }
}
