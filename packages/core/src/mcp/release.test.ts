import { describe, expect, it, vi } from "vitest";
import {
  holdReadRecords,
  type PersonalServerDataApiDeps,
} from "../api/index.js";
import type { LiveGrant } from "./connection-api.js";
import type { McpDataReadClient } from "./read-client.js";
import { handleMcpStreamableHttpRequest } from "./server.js";
import type { McpConnectionRecord } from "./types.js";

const NOTES = "notes.entries";
const PLAYS = "plays.history";
const BOTH = [{ grantId: `0x${"8f".repeat(32)}`, scopes: [NOTES, PLAYS] }];
const NOTES_ONLY = [{ ...BOTH[0]!, scopes: [NOTES] }];
const FILE = {
  scope: NOTES,
  mimeType: "text/plain",
  contentBase64: "c2VjcmV0",
  sizeBytes: 6,
};
const TOOL = {
  method: "tools/call",
  params: { name: "get_scope_file", arguments: { scope: NOTES } },
};
const RESOURCE = {
  method: "resources/read",
  params: { uri: `vana://scope/${NOTES}/raw` },
};

/** An always-on call; `live` are the grants the Gateway shows at each check. */
async function call(
  request: { method: string; params: object },
  live: readonly LiveGrant[][],
  {
    assertCurrent = () => {},
    read = async () => FILE as unknown,
    isNewest = () => true,
    onLog = () => {},
    confirmCurrent = undefined as (() => Promise<void>) | undefined,
  } = {},
) {
  const left = [...live];
  const logged: string[] = [];
  const reported: string[] = [];
  let made = 0;
  const response = await handleMcpStreamableHttpRequest(
    new Request("https://fixture.example/mcp", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json, text/event-stream",
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, ...request }),
    }),
    {
      connection: {
        id: "c",
        granteeAddress: "0x1111111111111111111111111111111111111111",
        status: "approved",
        grants: BOTH,
      } as unknown as McpConnectionRecord,
      readClient: {} as McpDataReadClient,
      verifyGrantsLive: async () => left.shift()!,
      hosted: {
        openAnswer() {
          const id = String((made += 1));
          const records = holdReadRecords({
            accessLogWriter: {
              write: async ({ logId }: { logId: string }) => {
                logged.push(logId);
                onLog();
              },
            },
            readFulfillmentReporter: {
              report: async ({ logId }: { logId: string }) =>
                void reported.push(logId),
            },
          } as unknown as PersonalServerDataApiDeps);
          const readRawScopeFile = async () => {
            const file = await read();
            const event = { logId: id, grantId: BOTH[0]!.grantId } as any;
            await records.accessLogWriter.write(event);
            await records.readFulfillmentReporter!.report(event);
            return file;
          };
          return {
            readClient: {
              readRawScopeFile,
              getScopeMetadata: async () => null,
            } as unknown as McpDataReadClient,
            assertCurrent,
            isNewest,
            confirmCurrent,
            takeRecords: records.take,
          };
        },
      },
    },
  );
  expect(left).toEqual([]);
  return { text: await response.text(), logged, reported };
}

describe.each([
  ["a tool", TOOL],
  ["a resource", RESOURCE],
])("the release of %s on an always-on server", (_what, request) => {
  it("keeps the records of the answer that leaves, and of no other", async () => {
    const answer = await call(request, [BOTH, NOTES_ONLY, NOTES_ONLY]);
    expect(answer.text).toContain("sizeBytes");
    expect(answer).toMatchObject({ logged: ["2"], reported: ["2"] });
  });

  it("drops a file whose grant is gone once it was read", async () => {
    const answer = await call(request, [BOTH, []]);
    expect(answer.text).toContain("couldn't confirm that this data is still");
    expect(answer.text).not.toMatch(/sizeBytes|c2VjcmV0/);
    expect(answer).toMatchObject({ logged: [], reported: [] });
  });

  it("drops an error about a scope whose grant is gone", async () => {
    const answer = await call(request, [BOTH, []], {
      read: () => Promise.reject(new Error("Notes is too large")),
    });
    expect(answer.text).toContain("couldn't confirm that this data is still");
    expect(answer.text).not.toContain("too large");
  });

  it.each<[string, (changed: () => boolean) => object]>([
    ["newer data", (changed) => ({ isNewest: () => !changed() })],
    [
      "another account mode",
      (changed) => ({
        assertCurrent: () => {
          if (changed()) throw new Error("switched");
        },
      }),
    ],
  ])(
    "drops a file when %s is seen while it is reported",
    async (_what, check) => {
      let changed = false;
      const answer = await call(request, [BOTH, BOTH], {
        onLog: () => void (changed = true),
        ...check(() => changed),
      });
      expect(changed).toBe(true);
      expect(answer.text).toContain("Vana can't reach your data right now");
      expect(answer.text).not.toMatch(/sizeBytes|c2VjcmV0/);
    },
  );

  it("drops a file when the account mode changed during the last check", async () => {
    const assertCurrent = vi
      .fn()
      .mockImplementationOnce(() => {})
      .mockImplementation(() => {
        throw new Error("switched");
      });
    const answer = await call(request, [BOTH, BOTH], { assertCurrent });
    expect(answer.text).toContain("Vana can't reach your data right now");
    expect(answer.text).not.toMatch(/sizeBytes|c2VjcmV0/);
    expect(answer).toMatchObject({ logged: [], reported: [] });
  });

  it.each([
    ["says the mode changed", () => Promise.reject(new Error("switched"))],
    ["gets no answer", () => new Promise<void>(() => {})],
  ])(
    "drops a file when the mode is asked again and %s",
    async (_how, confirmCurrent) => {
      vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
      try {
        const pending = call(request, [BOTH, BOTH], { confirmCurrent });
        await vi.runAllTimersAsync();
        const answer = await pending;
        expect(answer.text).toContain("Vana can't reach your data right now");
        expect(answer.text).not.toMatch(/sizeBytes|c2VjcmV0/);
        expect(answer).toMatchObject({ logged: [], reported: [] });
      } finally {
        vi.useRealTimers();
      }
    },
  );

  it("asks for the mode once per answer that leaves", async () => {
    const confirmCurrent = vi.fn(async () => {});
    const answer = await call(request, [BOTH, BOTH], { confirmCurrent });
    expect(answer.text).toContain("sizeBytes");
    expect(confirmCurrent).toHaveBeenCalledTimes(1);
  });
});
