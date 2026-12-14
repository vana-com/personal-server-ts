// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { PdppResponse } from "@pdpp/conformance-suite";
import { requireAccountScreen } from "../src/vana-account-screens.ts";
import { vanaOwnerHistory } from "../src/vana-w5-hist.ts";
import { stoppedWith } from "./stops.ts";

const entry = (mode: string | undefined): NodeJS.ProcessEnv => (mode === undefined ? {} : { PDPP_VANA_ENTRY: mode });

describe("owner displays Account has no screen for", () => {
  it("stops the decommission display as not run when the run goes through Account", () => {
    assert.throws(() => requireAccountScreen("decommission", entry("account")), stoppedWith("control:account-screen.decommission"));
  });

  it("reads it as before when the run uses the Personal Server's own routes", () => {
    assert.doesNotThrow(() => requireAccountScreen("decommission", entry("personal-server")));
    assert.doesNotThrow(() => requireAccountScreen("decommission", entry(undefined)));
  });

  it("sends no request for the decommission display in an Account run, and one request in a direct run", async () => {
    const calls: string[] = [];
    const history = vanaOwnerHistory({
      baseUrl: "https://ps.example",
      stream: "notes",
      clientId: "client",
      introspect: async () => null,
      ownerGet: async (path) => {
        calls.push(path);
        return { status: 200, json: { grants: [] } } as unknown as PdppResponse;
      },
      ownerPost: async () => {
        throw new Error("no owner post in this test");
      },
    });
    const before = process.env.PDPP_VANA_ENTRY;
    try {
      process.env.PDPP_VANA_ENTRY = "account";
      await assert.rejects(async () => await history.view("decommission"), stoppedWith("control:account-screen.decommission"));
      assert.deepEqual(calls, []);
      await history.view("erasure");
      assert.deepEqual(calls, ["/pdpp/v1/grants"]);
      process.env.PDPP_VANA_ENTRY = "personal-server";
      await history.view("decommission");
      assert.deepEqual(calls, ["/pdpp/v1/grants", "/pdpp/v1/owner/decommission"]);
    } finally {
      if (before === undefined) delete process.env.PDPP_VANA_ENTRY;
      else process.env.PDPP_VANA_ENTRY = before;
    }
  });
});
