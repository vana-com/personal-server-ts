// Runs in the outside network of linux-check, with the two upstreams on 443.
import { computeDataPointId } from "@opendatalabs/personal-server-ts-core/sync";
import { once } from "node:events";
import { readFileSync, readdirSync } from "node:fs";
import { createServer } from "node:https";
import { join } from "node:path";
import { getRequestListener } from "@hono/node-server";
import { buildWeb3SignedHeader } from "@opendatalabs/vana-sdk/node";
import { signOwnerMasterKey } from "@opendatalabs/personal-server-ts-core/keys";
import { hexToBytes } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { expect, it, vi } from "vitest";
import {
  createHostedAccount,
  GATEWAY,
  STORAGE,
} from "../../../server/src/localdb/hosted-account.test-utils.js";
import { seal } from "../keys/index.js";
import { serveOldFile } from "../person/old-file.test-utils.js";
import { createFakeKeyDeriver } from "../testing/fake-keys.js";
import { deferred } from "./clock.test-utils.js";
import { createFakeGateway } from "./gateway.test-utils.js";
import { origin, settings, signIn } from "./oauth.test-utils.js";
import { openTlsKey } from "./tls.js";

const guest = process.env.GUEST;
it.runIf(guest && process.env.LAUNCHER_PID)(
  "serves both formats, retries a dead guest, revokes and drains live reads",
  async () => {
    const keys = createFakeKeyDeriver();
    const gateway = createFakeGateway();
    async function enrol(byte: string) {
      const owner = privateKeyToAccount(`0x${byte.repeat(32)}`);
      const masterSignature = await signOwnerMasterKey(owner);
      const id = await gateway.enrol(keys, owner);
      gateway.people.get(id)!.envelope = await seal(
        keys,
        id,
        1,
        hexToBytes(masterSignature),
      );
      const account = await createHostedAccount({
        owner,
        masterSignature,
        streamRoot: "legacy-v1",
        drk: `0x${"0d".repeat(32)}`,
        chainId: keys.chainId,
        dataRegistry: settings.gatewayConfig.contracts.dataRegistry,
      });
      return { owner, masterSignature, account };
    }
    const alice = await enrol("11"),
      bob = await enrol("22");
    const stream = "pdpp.chatgpt.conversations";
    const old = "chatgpt.conversations";
    alice.account.remote.receipt = await alice.account.switchReceipt();
    await alice.account.collect("chatgpt", {
      conversations: [{ id: "1", title: "stream-marker" }],
    });
    await serveOldFile(bob.account, bob.owner, bob.masterSignature, old);
    const file = (name: string) => readFileSync(join(guest!, name), "utf8");
    const logs = (role: string) =>
      readdirSync(guest!).filter(
        (name) => name.startsWith(role + "-") && name.endsWith(".log"),
      );
    function hold() {
      const started = deferred<void>(),
        release = deferred<void>();
      return {
        started: started.promise,
        release: release.resolve,
        wait() {
          started.resolve();
          return release.promise;
        },
      };
    }
    const first = hold(),
      retry = hold(),
      revoke = hold();
    let block = first;
    const oldId = bob.owner.address.toLowerCase();
    const key = await openTlsKey(keys, new URL(origin).hostname);
    const server = createServer(
      {
        key: key.export({ type: "pkcs8", format: "pem" }),
        cert: readFileSync(
          new URL("../../image/test/chain.pem", import.meta.url),
        ),
      },
      getRequestListener(
        async (req) => {
          const u = new URL(req.url);
          if (/^\/v1\/(identity|grants|builders)(\/|$)/.test(u.pathname))
            return gateway.fetch(req.url, {
              method: req.method,
              headers: req.headers,
              body: req.method === "POST" ? await req.text() : undefined,
            });
          const storage = u.origin === settings.storageUrl;
          const legacy =
            u.href.toLowerCase().includes(oldId) ||
            u.pathname.endsWith(oldPoint);
          if (storage) {
            if (!req.headers.get("authorization")?.startsWith("Web3Signed "))
              return new Response(null, { status: 403 });
            await (legacy ? revoke : block).wait();
          }
          return (legacy ? bob : alice).account.fetch(
            new URL(u.pathname + u.search, storage ? STORAGE : GATEWAY),
            { method: req.method, headers: req.headers },
          );
        },
        { overrideGlobalObjects: false },
      ),
    );
    const oldPoint = computeDataPointId(bob.owner.address, old);
    server.listen(443, "198.51.100.7");
    await once(server, "listening");
    async function during<T>(reading: Promise<Response>, started: Promise<T>) {
      const early = await Promise.race([
        started.then(() => undefined),
        reading,
      ]);
      if (early)
        throw new Error(
          "early answer " + early.status + " " + (await early.text()),
        );
    }
    try {
      await vi.waitFor(
        () =>
          expect(
            logs("front").some((name) =>
              file(name).includes('"event":"serving"'),
            ),
          ).toBe(true),
        { timeout: 20000 },
      );
      const a = await signIn(fetch, gateway, alice.owner, [stream]);
      const b = await signIn(fetch, gateway, bob.owner, [old]);
      const reading = a.call(stream);
      await during(reading, first.started);
      const [assigned] = logs("user").filter((name) =>
        file(name).includes('"event":"assigned"'),
      );
      expect(assigned).toBeDefined();
      const other = b.call(old);
      await during(other, revoke.started);
      const uri = "/v1/mcp/connections/" + b.connectionId;
      const iat = Math.floor(Date.now() / 1000);
      const authorization = await buildWeb3SignedHeader({
        signMessage: (message) => bob.owner.signMessage({ message }),
        aud: origin,
        method: "DELETE",
        uri,
        iat,
        exp: iat + 60,
      });
      expect(
        (
          await fetch(origin + uri, {
            method: "DELETE",
            headers: { authorization },
          })
        ).status,
      ).toBe(200);
      revoke.release();
      const refused = await other;
      expect(refused.status).toBe(401);
      expect(await refused.json()).toEqual({ error: "invalid_token" });
      const again = await signIn(fetch, gateway, bob.owner, [old]);
      const oldAnswer = await (await again.call(old)).text();
      expect(oldAnswer).toContain("oldgarden");
      expect(oldAnswer).not.toContain("stream-marker");
      block = retry;
      process.kill(Number(assigned!.match(/^user-(\d+)\.log$/)![1]), "SIGKILL");
      await during(reading, retry.started);
      process.kill(Number(process.env.LAUNCHER_PID), "SIGTERM");
      // The listener closes first. The admitted call can still finish.
      await vi.waitFor(
        async () => {
          await expect(
            fetch(origin + "/mcp", { headers: { connection: "close" } }),
          ).rejects.toThrow();
        },
        { timeout: 5000 },
      );
      retry.release();
      const streamAnswer = await (await reading).text();
      expect(streamAnswer).toContain("stream-marker");
      expect(streamAnswer).not.toContain("oldgarden");
      expect([
        ...alice.account.remote.writes,
        ...bob.account.remote.writes,
      ]).toEqual([]);
    } finally {
      first.release();
      retry.release();
      revoke.release();
      server.closeAllConnections();
      server.close();
      await alice.account.close();
      await bob.account.close();
    }
  },
  60000,
);
