// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// A second owner is a second server, and a credential counts as that owner's only on what both servers say about it.

import assert from "node:assert/strict";
import { test } from "node:test";
import type { VanaClockProcess } from "../src/vana-ps-clock-process.ts";
import { isOtherOwnersCredential, vanaSecondOwnerServer } from "../src/vana-ps-second-owner.ts";

const theirs = { active: true, grant_id: "g-2", subject_id: "0xbbb" };
const here = { active: false };

test("a credential is another owner's when its own server reads it active, this server does not know it, and the subjects differ", () => {
  assert.equal(isOtherOwnersCredential({ theirs, here, ownerSubjectHere: "0xaaa", grantId: "g-2" }), true);
  assert.equal(isOtherOwnersCredential({ theirs: { active: true, subject_id: "0xbbb" }, here, ownerSubjectHere: "0xaaa" }), true);
});

test("each missing observation keeps the credential from counting as another owner's", () => {
  const base = { theirs, here, ownerSubjectHere: "0xaaa", grantId: "g-2" };
  // The second server's owner does not read it active, or names another grant.
  assert.equal(isOtherOwnersCredential({ ...base, theirs: { ...theirs, active: false } }), false);
  assert.equal(isOtherOwnersCredential({ ...base, theirs: { ...theirs, grant_id: "g-9" } }), false);
  assert.equal(isOtherOwnersCredential({ ...base, theirs: { active: true, grant_id: "g-2" } }), false);
  // This server's owner knows it: the two servers share an authority, so they are not two owners.
  assert.equal(isOtherOwnersCredential({ ...base, here: { active: true } }), false);
  assert.equal(isOtherOwnersCredential({ ...base, here: {} }), false);
  // The subjects are the same (compared without regard to letter case) or this server named none.
  assert.equal(isOtherOwnersCredential({ ...base, ownerSubjectHere: "0xBBB" }), false);
  assert.equal(isOtherOwnersCredential({ ...base, ownerSubjectHere: undefined }), false);
});

function fakeProcess(closed: string[]): VanaClockProcess {
  return {
    baseUrl: "http://127.0.0.1:9",
    ownerBootstrapToken: "boot",
    sourceId: "https://example.invalid/source",
    close: async () => void closed.push("closed"),
  } as unknown as VanaClockProcess;
}

function fakeHttp(listing: { status: number; data: unknown }): typeof fetch {
  return (async (url: string | URL | Request) => {
    const target = String(url);
    if (target.endsWith("/pdpp/v1/owner/token")) return Response.json({ access_token: "second-owner-token" });
    return Response.json({ data: listing.data }, { status: listing.status });
  }) as typeof fetch;
}

test("the second owner's server starts once, on first use, and reads its own owner's records", async () => {
  const closed: string[] = [];
  const launches: string[] = [];
  const second = vanaSecondOwnerServer({
    bootPath: "/synthetic/boot.mts",
    launch: (async (boot: string) => {
      launches.push(boot);
      return fakeProcess(closed);
    }) as never,
    seed: (async () => "instance-2") as never,
    http: fakeHttp({ status: 200, data: [{ id: "art_1" }, { id: "art_2" }] }),
  });
  assert.deepEqual(launches, []);
  const first = await second.open();
  const again = await second.open();
  assert.equal(launches.length, 1);
  assert.equal(first?.token, "second-owner-token");
  assert.equal(again, first);
  assert.deepEqual(await first?.recordIds("top_artists"), ["art_1", "art_2"]);
  await second.close();
  assert.deepEqual(closed, ["closed"]);
});

test("a bearer that does not read its own server's records is not offered as a second owner's", async () => {
  const second = vanaSecondOwnerServer({
    bootPath: "/synthetic/boot.mts",
    launch: (async () => fakeProcess([])) as never,
    seed: (async () => "instance-2") as never,
    http: fakeHttp({ status: 401, data: [] }),
  });
  const owner = await second.open();
  assert.equal(await owner?.recordIds("top_artists"), null);
  await second.close();
});

test("closing before anything started stops nothing", async () => {
  const second = vanaSecondOwnerServer({ bootPath: "/synthetic/boot.mts", launch: (async () => assert.fail("no launch")) as never });
  await second.close();
});

test("a server that cannot be seeded is stopped and the failure reaches the caller", async () => {
  const closed: string[] = [];
  const second = vanaSecondOwnerServer({
    bootPath: "/synthetic/boot.mts",
    launch: (async () => fakeProcess(closed)) as never,
    seed: (async () => {
      throw new Error("seed failed");
    }) as never,
  });
  await assert.rejects(second.open(), /seed failed/);
  assert.deepEqual(closed, ["closed"]);
});

test("the second owner's server answers its own introspection of a bearer, asked with its owner's bearer", async () => {
  const asked: { url: string; auth: string | null; body: string }[] = [];
  const http = (async (url: string | URL | Request, init?: RequestInit) => {
    const target = String(url);
    if (target.endsWith("/pdpp/v1/owner/token")) return Response.json({ access_token: "second-owner-token" });
    if (target.endsWith("/pdpp/v1/introspect")) {
      asked.push({ url: target, auth: new Headers(init?.headers).get("authorization"), body: String(init?.body) });
      return Response.json({ active: true, subject_id: "0xbbb" });
    }
    return Response.json({ data: [{ id: "art_1" }] });
  }) as typeof fetch;
  const second = vanaSecondOwnerServer({
    bootPath: "/synthetic/boot.mts",
    launch: (async () => fakeProcess([])) as never,
    seed: (async () => "instance-2") as never,
    http,
  });
  const owner = await second.open();
  assert.equal(owner?.baseUrl, "http://127.0.0.1:9");
  assert.equal(owner?.stream, "top_artists");
  assert.deepEqual(await owner?.introspect("some-bearer"), { active: true, subject_id: "0xbbb" });
  assert.deepEqual(asked, [
    { url: "http://127.0.0.1:9/pdpp/v1/introspect", auth: "Bearer second-owner-token", body: "token=some-bearer" },
  ]);
  await second.close();
});
