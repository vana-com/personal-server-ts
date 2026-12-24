/**
 * The Gateway and the storage of one synthetic account, for
 * `scripts/hosted-reads-bench`. It runs in a process of its own, so its memory
 * is not the server's. A Desktop publishes one encrypted ChatGPT log of about
 * `--mb` megabytes; then HTTP serves it, reads only.
 *
 *   tsx hosted-reads-remote.workload.ts --mb 5 [--host 127.0.0.1] [--port 0]
 *
 * Prints one JSON line when it is ready.
 */
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { parseArgs } from "node:util";
import { OWNER_MASTER_KEY_MESSAGE } from "@opendatalabs/personal-server-ts-core/keys";
import { ServerConfigSchema } from "@opendatalabs/personal-server-ts-core/schemas";
import type { Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import {
  createHostedAccount,
  GATEWAY,
  STORAGE,
} from "../hosted-account.test-utils.js";

const { values } = parseArgs({
  options: {
    mb: { type: "string", default: "5" },
    host: { type: "string", default: "127.0.0.1" },
    port: { type: "string", default: "0" },
  },
});
const targetBytes = Number(values.mb) * 1_000_000;
if (!(targetBytes > 0)) throw new Error("--mb must be a number above 0");

// The same made-up owner as `scripts/hosted-reads-bench/server.mjs`.
const owner = privateKeyToAccount(`0x${"31".repeat(32)}`);
const chainId = 14800;
const account = await createHostedAccount({
  owner,
  masterSignature: await owner.signMessage({
    message: OWNER_MASTER_KEY_MESSAGE,
  }),
  drk: `0x${"0d".repeat(32)}`,
  streamRoot: "legacy-v1",
  chainId,
  dataRegistry: ServerConfigSchema.parse({ gateway: { chainId } }).gateway
    .contracts.dataRegistry as Hex,
});

let seed = 1;
const random = () => {
  seed = (seed * 1_103_515_245 + 12_345) % 2_147_483_648;
  return seed / 2_147_483_648;
};
const letters = "etaoinshrdlucmfwypvbgkjqxz";
const words = Array.from({ length: 4_000 }, () =>
  Array.from(
    { length: 2 + Math.floor(random() * 9) },
    () => letters[Math.floor(random() ** 2 * letters.length)],
  ).join(""),
);
const text = (bytes: number) => {
  let made = "";
  while (made.length < bytes)
    made += `${words[Math.floor(random() ** 2 * words.length)]} `;
  return made;
};
/** About 2.2 KB as JSON, as a ChatGPT message is. */
const message = (i: number, last: boolean) => ({
  id: `message-${String(i).padStart(8, "0")}`,
  conversation_id: `conversation-${Math.floor(i / 12)}`,
  role: i % 2 === 0 ? "user" : "assistant",
  create_time: new Date(Date.UTC(2025, 0, 1) + i * 60_000).toISOString(),
  model: "synthetic",
  content: `${last ? "zanzibarneedle " : ""}${text(1_950)}`,
});
const rowBytes = JSON.stringify(message(0, false)).length + 130;
const count = Math.max(1, Math.round(targetBytes / rowBytes));
await account.collect("chatgpt", {
  messages: Array.from({ length: count }, (_, i) =>
    message(i, i === count - 1),
  ),
});
account.remote.receipt = await account.switchReceipt();

const server = createServer((request, response) => {
  void (async () => {
    const path = request.url ?? "/";
    const base = path.startsWith("/v1/chains/") ? STORAGE : GATEWAY;
    const answer = await account.fetch(`${base}${path}`, {
      method: request.method,
      headers: request.headers as Record<string, string>,
    });
    response.writeHead(answer.status, Object.fromEntries(answer.headers));
    response.end(Buffer.from(await answer.arrayBuffer()));
  })().catch((error: unknown) => {
    response.writeHead(500);
    response.end(String(error));
  });
});
server.listen(Number(values.port), values.host, () => {
  const encryptedBytes = [...account.blobs.values()].reduce(
    (sum, bytes) => sum + bytes.length,
    0,
  );
  console.log(
    JSON.stringify({
      url: `http://${values.host}:${(server.address() as AddressInfo).port}`,
      scope: "pdpp.chatgpt.messages",
      needle: "zanzibarneedle",
      records: count,
      encryptedBytes,
      objects: account.blobs.size,
    }),
  );
});
