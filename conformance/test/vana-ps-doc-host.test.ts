// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { appendFileSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fetchLogName, openSharedDocumentHost, sharedDocumentOrigin } from "../src/vana-ps-doc-host.ts";

function machine(checkedAt: string, origin = "https://example-run.trycloudflare.com") {
  const base = join(homedir(), ".tmp");
  mkdirSync(base, { recursive: true });
  const root = mkdtempSync(join(base, "doc-host-test-"));
  const docroot = join(root, "docs");
  mkdirSync(join(docroot, "log"), { recursive: true });
  const state = join(root, "host.json");
  writeFileSync(state, JSON.stringify({ origin, docroot, checkedAt }));
  return { root, docroot, state, done: () => rmSync(root, { recursive: true, force: true }) };
}

const answering = (async () => new Response("ready", { status: 200 })) as typeof fetch;

test("a run publishes under a directory of its own and counts only its own path's fetches", async () => {
  const m = machine(new Date().toISOString());
  try {
    const seen: string[] = [];
    const http = (async (url: string | URL | Request, init?: RequestInit) => {
      seen.push(`${String(url)} ${JSON.stringify(init?.headers)}`);
      return new Response("ready", { status: 200 });
    }) as typeof fetch;
    const one = await openSharedDocumentHost(m.state, http);
    const two = await openSharedDocumentHost(m.state, answering);
    assert.ok(one && two);
    assert.equal(one.publicOrigin, "https://example-run.trycloudflare.com");
    assert.match(seen[0] ?? "", /\/ready .*x-conformance-readiness-probe/u);
    const a = one.publish('{"client_id":"a"}');
    const b = two.publish('{"client_id":"b"}');
    assert.notEqual(a.path.split("/")[2], b.path.split("/")[2]);
    assert.equal(readFileSync(join(m.docroot, a.path), "utf8"), '{"client_id":"a"}');
    a.set('{"client_id":"a2"}');
    assert.equal(readFileSync(join(m.docroot, a.path), "utf8"), '{"client_id":"a2"}');
    // The machine's server writes these lines (doctunnel-server.mjs); here they are written as it would.
    appendFileSync(fetchLogName(m.docroot, a.path), `${JSON.stringify({ path: a.path })}\n`);
    appendFileSync(fetchLogName(m.docroot, a.path), `${JSON.stringify({ path: a.path })}\n`);
    assert.equal(one.fetches(a.path), 2);
    assert.equal(two.fetches(b.path), 0);
    a.drop();
    assert.equal(existsSync(join(m.docroot, a.path)), false);
    await one.close();
    assert.equal(existsSync(fetchLogName(m.docroot, a.path)), false);
    assert.equal(existsSync(join(m.docroot, b.path)), true);
    await two.close();
  } finally {
    m.done();
  }
});

test("a missing, stale or plain-http host gives no document host and opens no tunnel", async () => {
  assert.equal(await openSharedDocumentHost(join(homedir(), ".tmp", "no-such-doc-host.json"), answering), undefined);
  const stale = machine(new Date(Date.now() - 10 * 60_000).toISOString());
  const plain = machine(new Date().toISOString(), "http://127.0.0.1:18790");
  try {
    assert.equal(sharedDocumentOrigin(stale.state), undefined);
    assert.equal(await openSharedDocumentHost(stale.state, answering), undefined);
    assert.equal(await openSharedDocumentHost(plain.state, answering), undefined);
  } finally {
    stale.done();
    plain.done();
  }
});
