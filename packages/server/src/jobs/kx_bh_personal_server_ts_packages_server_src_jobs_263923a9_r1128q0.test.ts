import assert from "node:assert/strict";
import { test } from "vitest";
import { createAccessReporter } from "./access-reporter.js";

test("retries an access record after the agent is temporarily rate limited", async () => {
  const requestBodies: string[] = [];
  const warnings: Record<string, unknown>[] = [];
  const reporter = createAccessReporter({
    agentEndpoint: "http://agent.invalid",
    accessToken: "fixture-token",
    chainId: 14_800,
    fetch: async (_input, init) => {
      requestBodies.push(String(init?.body));
      return new Response(null, {
        status: requestBodies.length === 1 ? 429 : 202,
      });
    },
    logger: {
      warn: (payload) => {
        warnings.push(payload);
      },
    },
  });

  try {
    await reporter.report({
      builder: "0x1111111111111111111111111111111111111111",
      grantId: "fixture-grant",
      logId: "fixture-read",
      outcome: "served",
      scope: "fixture.records",
      servedAt: "2026-09-09T00:00:00.000Z",
      source: "mcp",
    });
    await reporter.flush();

    assert.equal(requestBodies.length, 2);
    assert.equal(requestBodies[0], requestBodies[1]);
    assert.equal(warnings.length, 0);
  } finally {
    await reporter.stop();
  }
});
