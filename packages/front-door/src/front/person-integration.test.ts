import { existsSync } from "node:fs";
import { resolve } from "node:path";
import { hexToBytes } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { expect, it, vi } from "vitest";
import { signOwnerMasterKey } from "@opendatalabs/personal-server-ts-core/keys";
import { createStoredPositions } from "../state/positions.js";
import { createMemoryStateTable } from "../state/memory-state-table.js";
import { CODEC, KEYS } from "../state/sign-in.test-utils.js";
import { seal } from "../keys/index.js";
import { createFakeFrontKeeper, createFakeHost } from "../testing/fake-host.js";
import { createFakeKeyDeriver } from "../testing/fake-keys.js";
import { deferred, settle } from "./clock.test-utils.js";
import { createFakeGateway } from "./gateway.test-utils.js";
import { settings, signIn } from "./oauth.test-utils.js";
import { createReport } from "./report.js";
import { createFrontDoor } from "./service.js";

// The person entry is built separately. During integration it can be in
// another checkout, with its own server and native SQLite dependency.
const root = resolve(process.env.PERSON_TEST_ROOT ?? ".");
const entry = resolve(root, "packages/front-door/dist/person/run.js");
const hasPerson = !!process.env.PERSON_TEST_ROOT || existsSync(entry);
it.runIf(hasPerson).each(["restart", "drain"])(
  "reads encrypted stream data through the person entry and signed callbacks on %s",
  async (scenario) => {
    const { runPerson } = await import(entry);
    const { createHostedAccount, GATEWAY, STORAGE } = await import(
      resolve(root, "packages/server/src/localdb/hosted-account.test-utils.ts")
    );
    const owner = privateKeyToAccount(`0x${"11".repeat(32)}`);
    const masterSignature = await signOwnerMasterKey(owner);
    const { gatewayConfig } = settings;
    const account = await createHostedAccount({
      owner,
      masterSignature,
      streamRoot: "legacy-v1",
      drk: `0x${"0d".repeat(32)}`,
      chainId: gatewayConfig.chainId,
      dataRegistry: gatewayConfig.contracts.dataRegistry,
    });
    const keys = createFakeKeyDeriver();
    const gateway = createFakeGateway();
    const id = await gateway.enrol(keys, owner);
    gateway.people.get(id)!.envelope = await seal(
      keys,
      id,
      1,
      hexToBytes(masterSignature),
    );
    const log: string[] = [];
    const original = globalThis.fetch;
    const signed: string[] = [];
    let oversized = true;
    const remote: typeof fetch = async (input, init) => {
      const req = new Request(input, init);
      const u = new URL(req.url);
      if (/^\/v1\/(grants|builders)\//.test(u.pathname))
        return gateway.fetch(input, init);
      if (
        u.origin === settings.storageUrl ||
        u.pathname.includes("stream-cutover")
      )
        signed.push(req.headers.get("authorization") ?? "");
      if (oversized && u.origin === settings.storageUrl)
        return new Response("x", { headers: { "content-length": "10000001" } });
      const endpoint = u.origin === settings.storageUrl ? STORAGE : GATEWAY;
      return account.fetch(new URL(u.pathname + u.search, endpoint), init);
    };
    const host = createFakeHost({
      capacity: 1,
      person: (keeper) =>
        runPerson({
          keeper,
          settings: {
            gateway: { ...gatewayConfig, url: settings.gatewayUrl },
            storageUrl: settings.storageUrl,
          },
          log: (event: string) => log.push(event),
          fetch: remote,
        }),
    });
    const positions: unknown[][] = [];
    const assign = host.assign;
    host.assign = async (input) => {
      positions.push(input.secret.positions);
      return assign(input);
    };
    const stored = createStoredPositions(
      createMemoryStateTable(),
      CODEC,
      KEYS.lookup,
    );
    const front = await createFrontDoor(
      { ...settings, spare: 0 },
      {
        keeper: createFakeFrontKeeper({ host, keys }),
        host,
        positions: stored,
        requestFetch: gateway.fetch,
        report: createReport((line) => log.push(line)),
      },
    );
    try {
      account.remote.receipt = await account.switchReceipt();
      await account.collect("chatgpt", {
        conversations: [{ id: "1", title: "answer-marker" }],
      });
      const scope = "pdpp.chatgpt.conversations";
      const music = "pdpp.spotify.saved_tracks";
      await account.collect("spotify", {
        saved_tracks: [{ id: "t1", name: "Blue in Green" }],
      });
      const client = await signIn(
        (input, init) => front.fetch(new Request(input, init)),
        gateway,
        owner,
        [scope, music],
      );
      const large = await client.call(scope);
      expect(large.status).toBe(200);
      const problem = await large.json();
      expect(problem.result.isError).toBe(true);
      expect(problem.result.content[0].text).toContain("ChatGPT");
      expect(problem.result.content[0].text).toContain("10 MB");
      oversized = false;
      if (scenario === "drain") {
        const held = deferred<void>();
        const started = deferred<void>();
        const save = stored.save;
        vi.spyOn(stored, "save").mockImplementation(
          async (key, position, signal) => {
            if (position.connector === "spotify") {
              started.resolve();
              await held.promise;
              signal?.throwIfAborted();
            }
            return save(key, position, signal);
          },
        );
        expect(await (await client.call(music)).text()).toContain(
          "Blue in Green",
        );
        await started.promise;
        const draining = front.drain(5000);
        await settle(50);
        held.resolve();
        await draining;
        expect(
          await stored.load(id + ":1", { connector: "spotify", namespace: "" }),
        ).toMatchObject({ logPosition: 1 });
        return;
      }
      expect(await (await client.call(music)).text()).toContain(
        "Blue in Green",
      );
      // Replay the pre-delete listing to a cold reader after thousands of
      // other sources have advanced for this same identity.
      const previous = structuredClone(account.gateway.versions);
      await account.collect("spotify", {}, { saved_tracks: ["t1"] });
      expect(await (await client.call(music)).text()).not.toContain(
        "Blue in Green",
      );
      await vi.waitFor(async () =>
        expect(
          await stored.load(id + ":1", { connector: "spotify", namespace: "" }),
        ).toMatchObject({ logPosition: 2 }),
      );
      for (let i = 0; i < 4000; i++) {
        await stored.save(id + ":1", {
          connector: "a".repeat(220) + i,
          namespace: "",
          controlVersion: 1,
          logPosition: 1,
        });
      }
      account.gateway.versions.clear();
      for (const [key, rows] of previous)
        account.gateway.versions.set(key, rows);
      // A size refusal is cached for that source version in this sandbox.
      await host.kill((await host.list()).slots[0]!.slotId);
      const text = await (await client.call(scope)).text();
      expect(text).toContain("answer-marker");
      const replay = await (await client.call(music)).json();
      expect(JSON.stringify(replay)).not.toContain("Blue in Green");
      expect(replay.result.isError).toBe(true);
      expect(positions).toEqual([[], []]);
      expect(signed.length).toBeGreaterThan(1);
      expect(signed.every((token) => token.startsWith("Web3Signed "))).toBe(
        true,
      );
      expect(account.remote.writes).toEqual([]);
      expect(log.join("")).not.toContain("answer-marker");
    } finally {
      await front.drain(0);
      globalThis.fetch = original;
      await account.close();
    }
  },
);

it.runIf(hasPerson)(
  "follows a source that moved, with reads the front door signed",
  async () => {
    const { runPerson } = await import(entry);
    const { createHostedAccount, GATEWAY, STORAGE } = await import(
      resolve(root, "packages/server/src/localdb/hosted-account.test-utils.ts")
    );
    const owner = privateKeyToAccount(`0x${"11".repeat(32)}`);
    const movesSigner = privateKeyToAccount(`0x${"91".repeat(32)}`);
    const masterSignature = await signOwnerMasterKey(owner);
    const { gatewayConfig } = settings;
    const account = await createHostedAccount({
      owner,
      masterSignature,
      streamRoot: "legacy-v1",
      drk: `0x${"0d".repeat(32)}`,
      chainId: gatewayConfig.chainId,
      dataRegistry: gatewayConfig.contracts.dataRegistry,
      movesSigner,
    });
    account.remote.gatewayOrigin = settings.gatewayUrl;
    const keys = createFakeKeyDeriver();
    const gateway = createFakeGateway();
    const id = await gateway.enrol(keys, owner);
    gateway.people.get(id)!.envelope = await seal(
      keys,
      id,
      1,
      hexToBytes(masterSignature),
    );
    /** The reads of moved sources that arrived, by what was signed. */
    const moved: string[] = [];
    const remote: typeof fetch = async (input, init) => {
      const { url, headers } = new Request(input, init);
      const u = new URL(url);
      if (/^\/v1\/(grants|builders)\//.test(u.pathname))
        return gateway.fetch(input, init);
      if (/replication|\/versions$/.test(u.pathname)) {
        const token = headers.get("authorization")!.replace("Web3Signed ", "");
        const { aud, uri, method } = JSON.parse(
          Buffer.from(token.split(".")[0]!, "base64url").toString(),
        );
        expect([method, aud, uri]).toEqual([
          "GET",
          u.origin,
          u.pathname + u.search,
        ]);
        moved.push(uri);
      }
      const endpoint = u.origin === settings.storageUrl ? STORAGE : GATEWAY;
      return account.fetch(new URL(u.pathname + u.search, endpoint), init);
    };
    const host = createFakeHost({
      capacity: 1,
      person: (keeper) =>
        runPerson({
          keeper,
          settings: {
            gateway: { ...gatewayConfig, url: settings.gatewayUrl },
            storageUrl: settings.storageUrl,
            gatewayReceiptSigner: movesSigner.address,
          },
          log: () => undefined,
          fetch: remote,
        }),
    });
    const front = await createFrontDoor(
      { ...settings, spare: 0 },
      {
        keeper: createFakeFrontKeeper({ host, keys }),
        host,
        positions: createStoredPositions(
          createMemoryStateTable(),
          CODEC,
          KEYS.lookup,
        ),
        requestFetch: gateway.fetch,
        report: createReport(() => undefined),
      },
    );
    try {
      account.remote.receipt = await account.switchReceipt();
      const chat = "pdpp.chatgpt.conversations";
      const music = "pdpp.spotify.saved_tracks";
      await account.collect("chatgpt", {
        conversations: [
          { id: "1", title: "first-title" },
          { id: "2", title: "deleted-later" },
        ],
      });
      await account.collect("spotify", {
        saved_tracks: [{ id: "t1", name: "Blue in Green" }],
      });
      const signInWith = (scopes: string[]) =>
        signIn(
          (input, init) => front.fetch(new Request(input, init)),
          gateway,
          owner,
          scopes,
        );
      const client = await signInWith([chat]);
      expect(await (await client.call(chat)).text()).toContain("first-title");
      expect(moved).toEqual([]);

      await account.move("chatgpt");
      await account.collect(
        "chatgpt",
        { conversations: [{ id: "1", title: "second-title" }] },
        { conversations: ["2"] },
      );
      const other = await signInWith([music]);
      expect(await (await other.call(music)).text()).toContain("Blue in Green");
      expect(moved).toEqual([]);

      const text = await (await client.call(chat)).text();
      expect(text).toContain("second-title");
      expect(text).not.toContain("first-title");
      expect(text).not.toContain("deleted-later");
      for (const read of [
        "/v1/replication/successor?",
        "/versions?",
        "/replication-v1/",
      ])
        expect(moved.some((uri) => uri.includes(read))).toBe(true);
      expect(account.remote.writes).toEqual([]);
    } finally {
      await front.drain(0);
      await account.close();
    }
  },
);
