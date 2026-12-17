// SPDX-License-Identifier: Apache-2.0

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { captureContractInventory, withRouting } from "../src/vana-ps-contract-capture.ts";

const packet = JSON.parse(readFileSync(new URL("../expected/contract-inventory.json", import.meta.url), "utf8"));
const approvedPacket = { ...packet, status: "approved" };
const BASE = "http://ps.test";
const ISSUER = `${BASE}/pdpp/v1`;
const ACCOUNT = "http://account.test";

function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (value && typeof value === "object") {
    const object = value as Record<string, unknown>;
    return `{${Object.keys(object).sort().map((key) => `${JSON.stringify(key)}:${canonical(object[key])}`).join(",")}}`;
  }
  return JSON.stringify(value);
}
const row = (descriptor: Record<string, unknown>) => ({
  contract: descriptor.contract,
  version: descriptor.version,
  compatibleWithCore01: descriptor.compatibleWithCore01,
  descriptor,
  digest: createHash("sha256").update(canonical(descriptor), "utf8").digest("hex"),
});
const expand = (template: unknown) =>
  JSON.parse(JSON.stringify(template).replaceAll("{issuer}", ISSUER).replaceAll("{account}", ACCOUNT)) as Record<string, unknown>;

/** The discovery documents a server serving exactly the approved descriptors would publish. */
function server(edit: (rows: ReturnType<typeof row>[]) => ReturnType<typeof row>[] = (rows) => rows): typeof fetch {
  const rows = edit(packet.lines.flatMap((line: { descriptors: unknown[] }) => line.descriptors.map((d) => row(expand(d)))));
  const rs = rows.filter((entry) => (entry.descriptor as Record<string, unknown>).role === "resource_server");
  const as = rows.filter((entry) => (entry.descriptor as Record<string, unknown>).role === "authorization_server");
  return async (input) => {
    const url = String(input);
    if (url.endsWith("/.well-known/oauth-authorization-server/pdpp/v1")) {
      return Response.json({ issuer: ISSUER, authorization_endpoint: `${ACCOUNT}/pdpp/authorize`, pdpp_served_contracts: as });
    }
    if (url.endsWith("/.well-known/oauth-protected-resource")) return Response.json({ pdpp_served_contracts: rs });
    return new Response("{}", { status: 404 });
  };
}

test("a server serving exactly the approved descriptors gives two contracts on both sides, equal", async () => {
  const receipt = await captureContractInventory({ base: BASE, http: server(), packet: approvedPacket });
  assert.ok(receipt);
  assert.deepEqual(receipt.served.map((line) => [line.version, line.compatibleWithCore01]), [["0.1", true], ["0.2", false]]);
  assert.deepEqual(receipt.approved.contracts, receipt.served);
  assert.notEqual(receipt.approved.approvalId, receipt.observationId);
});

/** The documents a server with no Account origin publishes: its own authorize endpoint and no pushed-request members. */
function serverWithoutAccount(edit: (descriptor: Record<string, unknown>) => Record<string, unknown> = (descriptor) => descriptor): typeof fetch {
  const own = (template: Record<string, unknown>) => {
    const descriptor = expand(template);
    if (descriptor.role !== "authorization_server") return descriptor;
    delete descriptor.pushed_authorization_request_endpoint;
    delete descriptor.require_pushed_authorization_requests;
    descriptor.authorization_endpoint = `${ISSUER}/authorize`;
    return edit(descriptor);
  };
  const rows = packet.lines.flatMap((line: { descriptors: Record<string, unknown>[] }) => line.descriptors.map((d) => row(own(d))));
  return async (input) => {
    const url = String(input);
    if (url.endsWith("/.well-known/oauth-authorization-server/pdpp/v1")) {
      return Response.json({ issuer: ISSUER, authorization_endpoint: `${ISSUER}/authorize`, pdpp_served_contracts: rows.filter((entry: ReturnType<typeof row>) => (entry.descriptor as Record<string, unknown>).role === "authorization_server") });
    }
    if (url.endsWith("/.well-known/oauth-protected-resource")) {
      return Response.json({ pdpp_served_contracts: rows.filter((entry: ReturnType<typeof row>) => (entry.descriptor as Record<string, unknown>).role === "resource_server") });
    }
    return new Response("{}", { status: 404 });
  };
}

test("a server with no Account origin that serves its own endpoints gives equal contracts on both sides", async () => {
  const receipt = await captureContractInventory({ base: BASE, http: serverWithoutAccount(), packet: approvedPacket });
  assert.ok(receipt);
  assert.deepEqual(receipt.approved.contracts, receipt.served);
});

test("a no-Account server that differs by one member differs from the approved packet", async () => {
  const receipt = await captureContractInventory({
    base: BASE,
    http: serverWithoutAccount((descriptor) => ({ ...descriptor, token_endpoint: `${ISSUER}/other` })),
    packet: approvedPacket,
  });
  assert.ok(receipt);
  assert.notDeepEqual(receipt.approved.contracts, receipt.served);
});

test("an authorize endpoint that is neither the Account's nor the server's own gives no receipt", async () => {
  const odd: typeof fetch = async (input) => {
    const response = await serverWithoutAccount()(input);
    const body = (await response.json()) as Record<string, unknown>;
    return Response.json(body.authorization_endpoint ? { ...body, authorization_endpoint: "http://elsewhere.test/authorize" } : body);
  };
  assert.equal(await captureContractInventory({ base: BASE, http: odd, packet: approvedPacket }), undefined);
});

test("a changed descriptor makes the served digest differ from the approved one", async () => {
  const receipt = await captureContractInventory({
    base: BASE,
    http: server((rows) => rows.map((entry) => (entry.contract === "0.1" ? row({ ...entry.descriptor as Record<string, unknown>, default_contract: "0.2" }) : entry))),
    packet: approvedPacket,
  });
  assert.ok(receipt);
  const served = receipt.served.find((line) => line.version === "0.1");
  const approved = receipt.approved.contracts.find((line) => line.version === "0.1");
  assert.notEqual(served?.digest, approved?.digest);
});

test("an added or removed contract changes the line digest", async () => {
  const removed = await captureContractInventory({ base: BASE, http: server((rows) => rows.slice(1)), packet: approvedPacket });
  assert.ok(removed);
  assert.notDeepEqual(removed.served, removed.approved.contracts);
});

test("a served digest that does not match its descriptor gives no receipt", async () => {
  const tampered = await captureContractInventory({ base: BASE, http: server((rows) => rows.map((entry, index) => (index === 0 ? { ...entry, digest: "0".repeat(64) } : entry))), packet: approvedPacket });
  assert.equal(tampered, undefined);
});

test("the packet is refused until the owner approves it, and when a document cannot be read", async () => {
  assert.equal(await captureContractInventory({ base: BASE, http: server(), packet: { ...packet, status: "draft-pending-owner-approval" } }), undefined);
  assert.equal(await captureContractInventory({ base: BASE, http: async () => new Response("{}", { status: 404 }), packet: approvedPacket }), undefined);
});

test("routing rows carry the answer's Request-Id and the contract line each tried digest belongs to", async () => {
  const http = server();
  const receipt = await captureContractInventory({ base: BASE, http, packet: approvedPacket });
  assert.ok(receipt);
  const rsDescriptor = approvedPacket.lines[0].descriptors.find((d: { role: string }) => d.role === "resource_server");
  const rsDigest = createHash("sha256").update(canonical(expand(rsDescriptor)), "utf8").digest("hex");
  const routed = withRouting(receipt, [
    { responseRequestId: "req-exact", requestedVersion: "0.1", contractAttempts: [rsDigest], complete: true },
    { responseRequestId: "req-alias", requestedVersion: "v0.1", contractAttempts: [], complete: true },
    { responseRequestId: "req-open", requestedVersion: "0.1", contractAttempts: [rsDigest], complete: false },
  ]);
  assert.deepEqual(routed?.routing?.map((row) => row.requestId), ["req-exact"]);
  const [row] = routed?.routing ?? [];
  assert.equal(row?.originalContractDigest, receipt.served.find((line) => line.version === "0.1")?.digest);
  assert.deepEqual(row?.attempts, [row?.originalContractDigest]);
  assert.notEqual(row?.observationId, receipt.observationId);
});
