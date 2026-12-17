import { buildWeb3SignedHeader } from "@opendatalabs/vana-sdk/node";
import { privateKeyToAccount } from "viem/accounts";
import { expect, it } from "vitest";
import { ACTIVITY_HEADER } from "../contracts/index.js";
import { setEra, TABLE_NAME } from "../state/sign-in.test-utils.js";
import type { StateTable } from "../state/state-table.js";
import { createFakeFrontKeeper, createFakeHost } from "../testing/fake-host.js";
import { createFakeKeyDeriver } from "../testing/fake-keys.js";
import { createFakeGateway } from "./gateway.test-utils.js";
import { settings, origin, signIn } from "./oauth.test-utils.js";
import { personThat, answerJson } from "./person.test-utils.js";
import { createReport } from "./report.js";
import { createFrontDoor } from "./service.js";

export function describeTwoDoors(
  name: string,
  open: () => Promise<StateTable>,
) {
  it(`alternates every request between two front doors on ${name}`, async () => {
    const table = await open();
    await setEra(table, 2);
    const keys = createFakeKeyDeriver();
    const owner = privateKeyToAccount(`0x${"11".repeat(32)}`);
    const other = privateKeyToAccount(`0x${"22".repeat(32)}`);
    const gateway = createFakeGateway();
    await gateway.enrol(keys, owner);
    const position = {
      connector: "github",
      namespace: "",
      controlVersion: 2,
      logPosition: 3,
    };
    const result = {
      tool: "read_scope",
      sources: ["github"],
      outcome: "ok",
      count: 1,
    };
    const doors = await Promise.all(
      [0, 1].map(async (index) => {
        const host = createFakeHost({
          capacity: 1,
          person: personThat(async (call) => {
            const loaded = await call.callback("POST", "/v1/positions/load", {
              connector: position.connector,
              namespace: "",
            });
            const saved = await call.callback("PUT", "/v1/positions", position);
            call.response.setHeader(
              ACTIVITY_HEADER,
              Buffer.from(JSON.stringify(result)).toString("base64url"),
            );
            answerJson(call, {
              index,
              position: JSON.parse(loaded.body),
              positions: call.secret.positions,
              saved: saved.status,
            });
          }),
        });
        return createFrontDoor(
          { ...settings, dynamo: { region: "local", tableName: TABLE_NAME } },
          {
            host,
            keeper: createFakeFrontKeeper({ host, keys }),
            requestFetch: gateway.fetch,
            report: createReport(() => {}),
            openDynamo: () => ({ table, buckets: table, close: () => {} }),
          },
        );
      }),
    );
    let next = 0;
    const local: typeof fetch = async (input, init) =>
      doors[next++ % 2]!.fetch(new Request(input, init), "192.0.2.1");
    async function signed(uri: string, signer = owner, method = "GET") {
      const iat = Math.floor(Date.now() / 1000);
      const authorization = await buildWeb3SignedHeader({
        signMessage: (message) => signer.signMessage({ message }),
        aud: origin,
        method,
        uri,
        iat,
        exp: iat + 60,
      });
      return local(origin + uri, { method, headers: { authorization } });
    }
    try {
      const client = await signIn(local, gateway, owner);
      const first = await (await client.call()).json();
      expect(first).toMatchObject({
        position: null,
        positions: [],
        saved: 204,
      });
      expect(await (await client.call()).json()).toEqual({
        index: 1 - first.index,
        position,
        positions: [],
        saved: 204,
      });
      const path = "/v1/mcp/activity";
      expect((await local(origin + path)).status).toBe(401);
      expect(await (await signed(path, other)).json()).toEqual({
        activity: [],
      });
      const history = await (await signed(path)).json();
      expect(history.activity).toEqual(
        Array(2).fill({
          ...result,
          connectionId: client.connectionId,
          appName: "client-marker",
          time: expect.any(String),
        }),
      );
      const refresh = await client.refresh();
      expect(refresh.status).toBe(200);
      const token = (await refresh.json()).access_token;
      expect(
        (
          await signed(
            "/v1/mcp/connections/" + client.connectionId,
            owner,
            "DELETE",
          )
        ).status,
      ).toBe(200);
      const revoked = await local(origin + "/mcp", {
        method: "POST",
        headers: { authorization: "Bearer " + token },
      });
      expect(revoked.status).toBe(401);
      expect(revoked.headers.get("www-authenticate")).toContain(
        "Access was revoked",
      );
    } finally {
      await Promise.all(doors.map((door) => door.drain(0)));
    }
  });
}
