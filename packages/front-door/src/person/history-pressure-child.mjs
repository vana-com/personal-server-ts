import { createHostedStreamReader } from "@opendatalabs/personal-server-ts-core/hosted-stream-reader";
import { logScope } from "@opendatalabs/personal-server-ts-stream-sync";
import { openBetterSqlite3 } from "../../../server/dist/localdb/better-sqlite3-driver.js";

// Every read lists all sources before looking up the one in the grant.
// A failed lookup leaves the listing unverified for the next read.
const scopes = Array.from({ length: 4096 }, (_, i) =>
  logScope("source-" + i, ""),
);
let version = 0,
  failed = 0;
const reader = await createHostedStreamReader({
  driver: openBetterSqlite3(":memory:"),
  owner: "0x" + "11".repeat(20),
  network: "test",
  registry: {
    async listOwnerRows() {
      return scopes.map((scope, i) => ({
        scope,
        read: {
          found: true,
          version,
          dataHash: "0x" + (version * 4096 + i).toString(16).padStart(64, "0"),
        },
      }));
    },
  },
  keys: { namespaceHmac: async () => new Uint8Array(32) },
  blobs: {},
  logger: { info() {}, warn() {} },
  async loadPosition() {
    throw new Error("unavailable");
  },
});
try {
  const grant = reader.forGrant({ connectors: ["source-0"] });
  for (version = 1; version <= 288; version++) {
    try {
      await grant.sources();
      throw new Error("unexpected answer");
    } catch (error) {
      if (error.errorCode === "GATEWAY_UNAVAILABLE") failed++;
      else throw error;
    }
  }
  global.gc();
  console.log(JSON.stringify({ failed, heap: process.memoryUsage().heapUsed }));
} finally {
  await reader.close();
}
