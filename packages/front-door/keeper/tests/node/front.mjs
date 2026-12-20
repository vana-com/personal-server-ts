// The front door's Node: HTTP/2 client on `requests`, server on `callbacks`.
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import http2 from "node:http2";
import net from "node:net";
import { setTimeout as sleep } from "node:timers/promises";
import { connectKeeper } from "./keeper-client.mjs";

const keeper = connectKeeper();
setTimeout(() => {
  console.log("timed out");
  process.exit(1);
}, 60_000).unref();

async function main() {
  while ((await keeper.call("status")).seed === "waiting") await sleep(20);
  const status = await keeper.call("status");
  assert.equal(status.role, "front");
  assert.equal(status.seed, "ready");
  const { key } = await keeper.call("deriveKey", { path: "front/tokens/v1" });
  assert.match(key, /^[0-9a-f]{64}$/);
  await assert.rejects(keeper.call("deriveKey", { path: "commit" }), {
    message: "not-allowed",
  });

  const slot = { slotId: "s1", address: "127.0.0.2", state: "ready" };
  const secret = {
    v: 1,
    owner: `0x${"11".repeat(20)}`,
    chainId: 14800,
    epoch: 7,
    serverAddress: `0x${"22".repeat(20)}`,
    serverPublicKey: `0x04${"33".repeat(64)}`,
    secretVersion: 2,
    secret: `0x${"44".repeat(32)}`,
    positions: [
      {
        connector: "example",
        namespace: "messages",
        controlVersion: 2,
        logPosition: 3,
        logHash: "55".repeat(32),
      },
    ],
  };
  const session = await keeper.call("assign", { slot, secret });
  const closed = keeper.closed(session.sessionId);

  const callbacks = http2.createServer((request, response) => {
    response.end(`signed ${request.url}`);
  });
  callbacks.emit("connection", net.connect(session.callbacksSocket));
  // Node refuses new streams while one session buffers over 10 MB, its default.
  const client = http2.connect("http://person", {
    maxSessionMemory: 64,
    createConnection: () => net.connect(session.requestsSocket),
  });

  const send = (path, body = "") =>
    new Promise((resolve, reject) => {
      const stream = client.request({ ":method": "POST", ":path": path });
      const chunks = [];
      stream.on("data", (chunk) => chunks.push(chunk));
      stream.on("end", () => resolve(Buffer.concat(chunks)));
      stream.on("error", reject);
      stream.end(body);
    });

  assert.deepEqual(JSON.parse(String(await send("/handoff"))), secret);
  // The person asks back while it answers.
  assert.equal(String(await send("/callback")), "signed /read/7");

  // Ten megabytes each way, with small requests running beside them.
  const big = randomBytes(10 << 20);
  const hash = (data) => createHash("sha256").update(data).digest("hex");
  const [echoed, ...small] = await Promise.all([
    send("/echo", big),
    ...Array.from({ length: 50 }, (_, i) => send("/echo", `small ${i}`)),
  ]);
  assert.equal(hash(echoed), hash(big));
  small.forEach((data, i) => assert.equal(String(data), `small ${i}`));
  // Again and again: the test looks at the keeper's peak memory afterwards.
  for (let i = 0; i < 5; i += 1) {
    assert.equal(hash(await send("/echo", big)), hash(big));
  }

  // Cancel: one stream ends on both sides, the others go on.
  const endless = client.request({ ":path": "/endless" });
  endless.on("error", () => {});
  await new Promise((resolve) => endless.once("data", resolve));
  endless.close(http2.constants.NGHTTP2_CANCEL);
  while (String(await send("/cancelled")) !== "1") await sleep(10);
  await new Promise((resolve, reject) =>
    client.ping((error) => (error ? reject(error) : resolve())),
  );

  // One assignment for life.
  await assert.rejects(keeper.call("assign", { slot, secret }), {
    message: "already-assigned",
  });
  assert.deepEqual(JSON.parse(String(await send("/handoff"))), secret);

  client.on("error", () => {});
  await keeper.call("release", { sessionId: session.sessionId });
  assert.equal(await closed, "released");
  console.log("all checks passed");
}

main().then(
  () => process.exit(0),
  (error) => {
    console.log(error.stack);
    process.exit(1);
  },
);
