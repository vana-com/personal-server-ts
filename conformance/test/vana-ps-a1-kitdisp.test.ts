// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { test } from "node:test";
import { CaseStop } from "@pdpp/conformance-suite";
import { vanaSecondInstance } from "../src/vana-ps-a1-kitdisp.ts";

interface Options {
  /** The list repeats each row, and registration changes nothing: one identity shown twice. */
  readonly duplicate?: boolean;
  /** Registration answers 200 but the id never shows in the list. */
  readonly hideAdded?: boolean;
  /** DELETE answers 200 but the row stays listed. */
  readonly deleteSticks?: boolean;
}

function server(initial: string[], options: Options = {}) {
  const live = new Set(initial);
  const calls: string[] = [];
  const state = { deleteSticks: options.deleteSticks ?? false };
  const http = ((input: Parameters<typeof fetch>[0], init?: RequestInit) => {
    const request = new Request(input, init);
    const { pathname } = new URL(request.url);
    calls.push(`${request.method} ${pathname.startsWith("/pdpp/connections/") ? "/pdpp/connections/{id}" : pathname}`);
    if (request.method === "GET") {
      const ids = [...live].filter((id) => !(options.hideAdded && id.startsWith("conn_")));
      const rows = options.duplicate ? ids.flatMap((id) => [id, id]) : ids;
      return Promise.resolve(Response.json({ connections: rows.map((id) => ({ connection_id: id })) }));
    }
    const id = decodeURIComponent(pathname.split("/").pop() ?? "");
    if (request.method === "DELETE") {
      if (!state.deleteSticks) live.delete(id);
    } else if (!options.duplicate) {
      live.add(id);
    }
    return Promise.resolve(Response.json({ connection_id: id }));
  }) as typeof fetch;
  let eligible = 0;
  const control = vanaSecondInstance({
    baseUrl: "http://ps.test",
    http,
    ownerBearer: () => Promise.resolve("owner"),
    makeEligible: () => {
      eligible += 1;
      return Promise.resolve();
    },
  });
  return { calls, control, live, state, eligible: () => eligible };
}

const setup = (control: ReturnType<typeof server>["control"]) => control.controls.setSecondInstance();

test("a second connection is registered and removed again", async () => {
  const { control, live } = server(["selection:0xowner"]);
  await setup(control);
  assert.equal(live.size, 2);
  await control.restore();
  assert.deepEqual([...live], ["selection:0xowner"]);
});

test("a repeated row for one identity is not two eligible instances", async () => {
  const { control } = server(["selection:0xowner"], { duplicate: true });
  await assert.rejects(setup(control), CaseStop);
});

test("a created identity missing from the list is refused, and still cleaned up", async () => {
  const { calls, control, live } = server(["selection:0xowner"], { hideAdded: true });
  await assert.rejects(setup(control), CaseStop);
  assert.equal(live.size, 2);
  await control.restore();
  assert.equal(calls.filter((call) => call.startsWith("GET")).length >= 4, true, "cleanup read the list again");
});

test("an identity whose deletion is not confirmed stays recorded and stops the next arrangement", async () => {
  const { calls, control, live, state } = server(["selection:0xowner"]);
  await setup(control);
  state.deleteSticks = true;
  await assert.rejects(control.restore(), CaseStop);
  const before = calls.filter((call) => call.startsWith("PUT")).length;
  await assert.rejects(setup(control), CaseStop);
  assert.equal(calls.filter((call) => call.startsWith("PUT")).length, before, "no new registration on dirty state");
  state.deleteSticks = false;
  await control.restore();
  assert.equal(live.size, 1);
  await setup(control);
  assert.equal(live.size, 2);
});
