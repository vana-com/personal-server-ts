// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { hostedAppsWanted, openHostedApps } from "../src/vana-ps-hosted-apps.ts";

const ORIGIN = "https://example-run.trycloudflare.com";

function machine(checkedAt = new Date().toISOString()) {
  const base = join(homedir(), ".tmp");
  mkdirSync(base, { recursive: true });
  const root = mkdtempSync(join(base, "hosted-apps-test-"));
  const docroot = join(root, "docs");
  mkdirSync(join(docroot, "log"), { recursive: true });
  const state = join(root, "host.json");
  writeFileSync(state, JSON.stringify({ origin: ORIGIN, docroot, checkedAt }));
  return { docroot, state, done: () => rmSync(root, { recursive: true, force: true }) };
}

const document = (docroot: string, url: string) => JSON.parse(readFileSync(join(docroot, new URL(url).pathname), "utf8"));

test("hosted apps are wanted only under Account entry with the document host, and PDPP_VANA_APPS=registered keeps the registered ones", () => {
  const tunnel = { PDPP_VANA_CLIENT_DOCUMENT_TUNNEL: "cloudflared" };
  assert.equal(hostedAppsWanted(tunnel, true), true);
  assert.equal(hostedAppsWanted(tunnel, false), false, "the direct setup is never changed");
  assert.equal(hostedAppsWanted({}, true), false, "no document host in the launch");
  assert.equal(hostedAppsWanted({ ...tunnel, PDPP_VANA_APPS: "registered" }, true), false);
});

test("the apps are documents whose client_id is their own address, with the redirect URIs the cases use", () => {
  const m = machine();
  try {
    const apps = openHostedApps(
      { PDPP_VANA_CLIENT_DOCUMENT_TUNNEL: "cloudflared", PDPP_VANA_CLIENT_DOCUMENT_HOST: m.state },
      true,
      { redirectUri: "https://app.example.com/callback", otherRedirectUri: "https://other-app.example.com/callback" }
    );
    assert.ok(apps?.otherClientId);
    assert.match(apps.clientId, new RegExp(`^${ORIGIN}/r/[0-9a-f-]+/client-metadata-1\\.json$`, "u"));
    assert.notEqual(apps.clientId, apps.otherClientId);
    assert.deepEqual(document(m.docroot, apps.clientId), {
      client_id: apps.clientId,
      redirect_uris: ["https://app.example.com/callback"],
    });
    assert.deepEqual(document(m.docroot, apps.otherClientId).redirect_uris, [
      "https://app.example.com/callback",
      "https://other-app.example.com/callback",
    ]);
    // Nothing in a document asks for a grant lifetime or approval: that is not something an app can ask for.
    // The ordinary app's document names no identity, so a request's own client_display is what the review shows.
    assert.deepEqual(Object.keys(document(m.docroot, apps.clientId)).sort(), ["client_id", "redirect_uris"]);
    assert.deepEqual(Object.keys(document(m.docroot, apps.otherClientId)).sort(), ["client_id", "client_name", "redirect_uris"]);
  } finally {
    m.done();
  }
});

test("a run that asks for hosted apps and finds no document host stops, and a run that does not ask is untouched", async () => {
  const m = machine("2000-01-01T00:00:00.000Z");
  try {
    const wanted = { redirectUri: "https://app.example.com/callback" };
    assert.throws(
      () => openHostedApps({ PDPP_VANA_CLIENT_DOCUMENT_TUNNEL: "cloudflared", PDPP_VANA_CLIENT_DOCUMENT_HOST: m.state }, true, wanted),
      /document host is not answering/u
    );
    // No state file named: a process that runs no case (the admissions check loads the target with a stand-in tunnel).
    assert.equal(openHostedApps({ PDPP_VANA_CLIENT_DOCUMENT_TUNNEL: "http://127.0.0.1:1" }, true, wanted), undefined);
    assert.equal(openHostedApps({}, true, wanted), undefined);
    assert.equal(openHostedApps({ PDPP_VANA_CLIENT_DOCUMENT_TUNNEL: "cloudflared", PDPP_VANA_CLIENT_DOCUMENT_HOST: m.state }, false, wanted), undefined);
  } finally {
    m.done();
  }
});

test("closing the apps removes their documents", async () => {
  const m = machine();
  try {
    const apps = openHostedApps(
      { PDPP_VANA_CLIENT_DOCUMENT_TUNNEL: "cloudflared", PDPP_VANA_CLIENT_DOCUMENT_HOST: m.state },
      true,
      { redirectUri: "https://app.example.com/callback" }
    );
    assert.ok(apps);
    assert.equal(apps.otherClientId, undefined);
    const file = join(m.docroot, new URL(apps.clientId).pathname);
    assert.equal(existsSync(file), true);
    await apps.close();
    assert.equal(existsSync(file), false);
  } finally {
    m.done();
  }
});
