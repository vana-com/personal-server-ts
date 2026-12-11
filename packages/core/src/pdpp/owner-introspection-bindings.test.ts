/**
 * Owner-token introspection carries `pdpp_instance_bindings` (spec-core §8,
 * L2014), so a separated RS can resolve an owner's instances from the response
 * alone. Grant-token bindings are covered in pdpp-as29-instance-handles.test.ts.
 */

import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { PdppTokenService, type OwnerInstanceScopeResolver } from "./tokens.js";
import { openPdppAuthStore, type PdppAuthStore } from "./store.js";

describe("owner token introspection bindings", () => {
  let dir: string;
  let store: PdppAuthStore;
  let tokens: PdppTokenService;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), "pdpp-owner-bind-"));
    store = openPdppAuthStore(join(dir, "auth.db"));
    tokens = new PdppTokenService(store);
  });
  afterEach(() => {
    store.close();
    rmSync(dir, { recursive: true, force: true });
  });

  const inventory: OwnerInstanceScopeResolver = ({ sourceId, instanceIds }) =>
    [
      { source_id: "src_a", instance: "inst_a1" },
      { source_id: "src_b", instance: "inst_b1" },
    ]
      .filter((e) => !sourceId || e.source_id === sourceId)
      .filter((e) => !instanceIds || instanceIds.includes(e.instance));

  it("lists each instance in the owner's scope under its source, grantless", () => {
    tokens.ownerInstanceScope = inventory;
    const { access_token } = tokens.issueOwnerToken({
      subjectId: "owner",
      instanceIds: ["inst_a1", "inst_b1"],
    });
    const res = tokens.introspect(access_token);
    expect(res.pdpp_token_kind).toBe("owner");
    expect(res.grant_id).toBeUndefined();
    expect(res.authorization_details).toBeUndefined();
    expect(res.pdpp_instance_bindings).toEqual([
      { source_id: "src_a", instance_id: "inst_a1", rs_instance: "inst_a1" },
      { source_id: "src_b", instance_id: "inst_b1", rs_instance: "inst_b1" },
    ]);
    const handles = res.pdpp_instance_bindings!.map((b) => b.instance_id);
    expect(new Set(handles).size).toBe(handles.length);
  });

  it("narrows to the token's source", () => {
    tokens.ownerInstanceScope = inventory;
    const { access_token } = tokens.issueOwnerToken({
      subjectId: "owner",
      sourceId: "src_b",
    });
    expect(tokens.introspect(access_token).pdpp_instance_bindings).toEqual([
      { source_id: "src_b", instance_id: "inst_b1", rs_instance: "inst_b1" },
    ]);
  });

  it("returns an empty list when the scope holds no connection", () => {
    tokens.ownerInstanceScope = () => [];
    const { access_token } = tokens.issueOwnerToken({ subjectId: "owner" });
    expect(tokens.introspect(access_token).pdpp_instance_bindings).toEqual([]);
  });

  it("omits bindings when the host supplies no inventory", () => {
    const { access_token } = tokens.issueOwnerToken({ subjectId: "owner" });
    expect(
      tokens.introspect(access_token).pdpp_instance_bindings,
    ).toBeUndefined();
  });
});
