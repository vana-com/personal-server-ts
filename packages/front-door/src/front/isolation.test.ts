import { parseWeb3SignedHeader } from "@opendatalabs/vana-sdk/node";
import { recoverMessageAddress, toHex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { expect, it } from "vitest";
import { createFakeHost, createFakeFrontKeeper } from "../testing/fake-host.js";
import { createFakeKeyDeriver, FAKE_CHAIN_ID } from "../testing/fake-keys.js";
import { createFakeClock, settle } from "./clock.test-utils.js";
import { createFakeGateway } from "./gateway.test-utils.js";
import { settings, signIn } from "./oauth.test-utils.js";
import {
  personThat,
  answerJson,
  type PersonCall,
} from "./person.test-utils.js";
import { createReport } from "./report.js";
import { createFrontDoor } from "./service.js";

const seed = 0x51b2026;
it(`isolates 50 people in five places through churn (seed ${seed})`, async () => {
  let state = seed;
  const random = (n: number) =>
    (state = (Math.imul(state, 1664525) + 1013904223) >>> 0) % n;
  function shuffle<T>(items: T[]) {
    const result = [...items];
    for (let i = result.length - 1; i > 0; i--) {
      const j = random(i + 1);
      [result[i], result[j]] = [result[j]!, result[i]!];
    }
    return result;
  }
  const clock = createFakeClock();
  const keys = createFakeKeyDeriver();
  const gateway = createFakeGateway();
  const logs: string[] = [];
  const slots = new Map<string, string>();
  const streams = new Set<string>();
  const failures: unknown[] = [];
  const markers = new Set<string>();
  const handlers = new Map<string, (call: PersonCall) => Promise<void>>();
  const host = createFakeHost({
    capacity: 5,
    person: personThat(async (call) => {
      streams.add(call.requestId);
      call.cancelled.addEventListener(
        "abort",
        () => streams.delete(call.requestId),
        { once: true },
      );
      try {
        await handlers.get(call.body.connection.id)!(call);
      } catch (error) {
        failures.push(error);
        answerJson(call, { error: "unexpected" });
      }
    }),
  });
  const keeper = createFakeFrontKeeper({ host, keys });
  const service = await createFrontDoor(settings, {
    host,
    keeper,
    clock,
    requestFetch: gateway.fetch,
    report: createReport((line) => logs.push(line)),
  });
  async function enrol(n: number) {
    const owner = privateKeyToAccount(toHex(n, { size: 32 }));
    const id = await gateway.enrol(keys, owner, n);
    const stop = new AbortController();
    const local: typeof fetch = async (input, init) =>
      service.fetch(
        new Request(input, { ...init, signal: stop.signal }),
        "192.0.2." + n,
      );
    const client = await signIn(
      local,
      gateway,
      owner,
      n % 2 ? ["github.profile", "spotify.profile"] : ["github.profile"],
    );
    for (const value of [owner.address, id, client.connectionId, client.token])
      markers.add(value);
    return { owner, id, n, client, stop };
  }
  const people: Awaited<ReturnType<typeof enrol>>[] = [];
  const killed = new Set<number>();
  let restored = 0;
  try {
    for (let n = 1; n <= 50; n++) people.push(await enrol(n));
    for (let round = 0; round < 2; round++) {
      const order = shuffle(people);
      while (order.length) {
        await clock.advance(31000);
        const actions = shuffle([
          "kill",
          "error",
          "slow",
          "ok",
          round ? "cancel" : "ok",
        ]);
        const batch = order.splice(0, 5);
        const tasks = batch.map(
          async ({ n, client, owner, id, stop }, index) => {
            const action =
              actions[index] === "kill" && killed.has(n)
                ? "slow"
                : actions[index];
            if (action === "kill") killed.add(n);
            if (round && n % 5 === 0) await gateway.enrol(keys, owner, n + 60);
            const { address, publicKey, epoch } = gateway.people.get(id)!;
            const marker = `person-${n}-epoch-${epoch}!`;
            const secret = toHex(new Uint8Array(65).fill(epoch));
            const position = {
              connector: "github",
              namespace: epoch.toString(16).padStart(16, "a"),
              controlVersion: epoch,
              logPosition: 1,
              logHash: toHex(new Uint8Array(32).fill(epoch)),
            };
            for (const value of [
              marker,
              secret,
              position.logHash,
              address,
              publicKey,
            ])
              markers.add(value);
            const uri = `/v1/chains/${FAKE_CHAIN_ID}/blobs/${owner.address.toLowerCase()}/pdpp.github~/h-${position.logHash.slice(2)}`;
            const live = client.grants.slice();
            if (round && live.length === 2) {
              const grant = gateway.grants.get(live.pop()!.grantId)!;
              await gateway.revoke(grant.id, owner);
              const denied = await (
                await client.call("spotify.profile")
              ).text();
              expect(denied).toContain("was revoked");
              expect(denied).not.toContain("person-");
            }
            let last: PersonCall | undefined;
            let attempt = 0;
            handlers.set(client.connectionId, async (call) => {
              last = call;
              expect(slots.get(call.slotId) ?? marker).toBe(marker);
              slots.set(call.slotId, marker);
              expect(call.body.connection.grants).toEqual(live);
              expect(call.secret).toMatchObject({
                owner: owner.address,
                epoch,
                secret,
                serverAddress: address,
                serverPublicKey: publicKey,
              });
              expect(call.secret.positions).toEqual([]);
              const restoredPosition = await call.callback(
                "POST",
                "/v1/positions/load",
                {
                  connector: position.connector,
                  namespace: position.namespace,
                },
              );
              expect(restoredPosition.status).toBe(200);
              const saved = JSON.parse(restoredPosition.body);
              if (saved) {
                expect(saved).toEqual(position);
                restored++;
              }
              const signed = await call.callback(
                "POST",
                "/v1/storage-reads/sign",
                { method: "GET", uri },
              );
              expect(signed.status).toBe(200);
              const { payloadBase64, payload, signature } =
                await parseWeb3SignedHeader(
                  JSON.parse(signed.body).authorization,
                );
              expect(payload.uri).toBe(uri);
              expect(
                await recoverMessageAddress({
                  message: payloadBase64,
                  signature,
                }),
              ).toBe(address);
              expect(
                (await call.callback("PUT", "/v1/positions", position)).status,
              ).toBe(204);
              if (action === "kill" && attempt++ === 0)
                return host.kill(call.slotId);
              if (action === "cancel") return stop.abort();
              if (action === "slow") await settle();
              answerJson(
                call,
                action === "error" ? { error: marker } : { data: marker },
              );
            });
            const result = await client.call();
            const text = await result.text();
            if (failures.length) throw failures[0];
            if (action === "cancel") {
              expect(result.status).toBe(503);
              expect(text).not.toContain("person-");
            } else
              expect(JSON.parse(text)).toEqual(
                action === "error" ? { error: marker } : { data: marker },
              );
            await settle();
            expect(
              (
                await last!.callback("POST", "/v1/storage-reads/sign", {
                  method: "GET",
                  uri,
                })
              ).status,
            ).toBe(403);
          },
        );
        await Promise.all(tasks);
      }
    }
    expect(restored).toBeGreaterThan(10);
    expect(logs.join("")).toContain("sandbox-evicted");
    expect(host.reported.length).toBeGreaterThan(0);
    const observed = JSON.stringify([logs, host.reported]).toLowerCase();
    for (const value of markers)
      expect(observed.includes(value.toLowerCase())).toBe(false);
  } finally {
    const done = service.drain(1000);
    await clock.advance(1000);
    await done;
  }
  expect((await host.list()).slots).toEqual([]);
  expect(streams.size).toBe(0);
  expect(clock.pending()).toBe(0);
}, 30000);
