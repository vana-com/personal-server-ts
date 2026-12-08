import { createHash } from "node:crypto";
import { privateKeyToAccount } from "viem/accounts";
import { expect, it } from "vitest";
import { createStorageLifetimeEraser } from "./lifetime-erase.js";
import { storageLifetimePath } from "./lifetime-custody.js";

const owner = `0x${"11".repeat(20)}` as const;
const lifetime = "pdpp.fixture~0123456789abcdef";
const endpoint = "https://storage.example";
const signer = privateKeyToAccount(`0x${"22".repeat(32)}`);
const impostor = privateKeyToAccount(`0x${"33".repeat(32)}`);
const digest = (n: number) => n.toString(16).padStart(64, "0");
const listHash = (list: readonly string[]) =>
  `0x${createHash("sha256")
    .update(list.map((address) => address + "\n").join(""))
    .digest("hex")}`;

/** A Storage that signs `removed` and `marked` as given, and serves those lists. */
function storage(input: {
  removed: readonly string[];
  marked: readonly string[];
  /** The lists Storage serves, when they differ from what it signed. */
  served?: { removed?: readonly string[]; marked?: readonly string[] };
  signedBy?: typeof signer;
}) {
  const path = storageLifetimePath({
    chainId: 1480,
    ownerAddress: owner,
    lifetime,
  });
  const erase = createStorageLifetimeEraser({
    endpoint,
    chainId: 1480,
    ownerAddress: owner,
    ownerRequestSigner: { signRequest: async () => "owner-signed" },
    storageEraseSigner: signer.address,
    async fetch(url, init) {
      const target = new URL(String(url));
      if (init?.method === "GET") {
        const list = target.searchParams.get("erasure") as "removed" | "marked";
        return Response.json({
          addresses: input.served?.[list] ?? input[list],
          next: null,
        });
      }
      const statement = {
        type: "vana-storage/replication-erase-v2",
        origin: endpoint,
        path,
        removedCount: input.removed.length,
        markedCount: input.marked.length,
        removedSha256: listHash(input.removed),
        markedSha256: listHash(input.marked),
      };
      return Response.json({
        statement,
        signature: await (input.signedBy ?? signer).signMessage({
          message: JSON.stringify(statement),
        }),
      });
    },
  });
  const inventory = (addresses: readonly string[]) =>
    (async function* () {
      yield* addresses;
    })();
  return {
    erase: (local: readonly string[]) => erase(lifetime, inventory(local)),
  };
}

it("confirms on the signed marked set, and an unadmitted local address does not block it", async () => {
  const admitted = [digest(1), digest(2)];
  const unadmitted = digest(3);
  const { erase } = storage({ removed: admitted, marked: admitted });
  // The device journaled digest 3 before a PUT that never reached Storage.
  await expect(erase([...admitted, unadmitted])).resolves.toEqual({
    removed: 2,
    neverStored: [unadmitted],
  });
});

it("refuses to confirm when a removed address is missing from the marked set", async () => {
  const { erase } = storage({
    removed: [digest(1), digest(2)],
    marked: [digest(1)],
  });
  await expect(erase([digest(1), digest(2)])).rejects.toThrow(
    "missing a removed address from the marked list",
  );
});

it("refuses to confirm a marked list that differs from the one Storage signed", async () => {
  const marked = [digest(1), digest(2)];
  const { erase } = storage({
    removed: [digest(1)],
    marked,
    served: { marked: [digest(1), digest(9)] },
  });
  await expect(erase(marked)).rejects.toThrow(
    "differs from the signed statement",
  );
});

it("refuses a statement not signed by Storage's erase key", async () => {
  const { erase } = storage({ removed: [], marked: [], signedBy: impostor });
  await expect(erase([])).rejects.toThrow("wrong signer");
});
