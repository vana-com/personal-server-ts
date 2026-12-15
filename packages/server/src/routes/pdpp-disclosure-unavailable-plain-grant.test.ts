import { fixedOwnedAccountStorageMode as explicitLegacyStorageMode } from "@opendatalabs/personal-server-ts-core/test-utils";
/**
 * Core 288: "An RS unable to serve a requested projection without changing the meaning of the disclosed data MUST refuse
 * that read with HTTP 403 `disclosure_unavailable`. It MUST NOT repair the projection by disclosing unauthorized fields."
 *
 * Core v0.1.0 defines one grant-request type, so a grant of that plain type is the grant Core describes. Line 288 has no
 * version limit. This file holds the rule to a plain-type grant (`version: "0.1.0"`): a source that stops declaring a
 * member an app was granted can no longer vouch for that member, so the read is refused and the member is not served.
 * The v0.2 counterpart is `pdpp-disclosure-unavailable-v02.test.ts`.
 */

import { describe, it, expect } from "vitest";
import {
  createMemoryRecordStore,
  type StreamDeclaration,
  type StreamDeclarationRegistry,
} from "@opendatalabs/personal-server-ts-core/storage/pdpp-records";
import { createFixtureAuthorizationService } from "@opendatalabs/personal-server-ts-core/ports/pdpp-auth.test-utils";
import type {
  Grant,
  PdppTokenContext,
} from "@opendatalabs/personal-server-ts-core/ports/pdpp-auth";
import { pdppRecordsRoutes } from "./pdpp-records.js";

const AUTH = { Authorization: "Bearer client-tok" };
const SENTINEL = "SENTINEL_WITHDRAWN_VALUE";

const declaration = (declaredFields: string[]): StreamDeclaration => ({
  name: "transactions",
  semantics: "mutable_state",
  primaryKey: ["id"],
  cursorField: "emitted_at",
  requiredFields: ["id"],
  declaredFields,
  schema: {
    type: "object",
    properties: Object.fromEntries(
      declaredFields.map((field) => [field, { type: "string" }]),
    ),
  },
});

/** A registry whose one declaration can be replaced, as a source re-declares a stream. */
function redeclarable(initial: StreamDeclaration) {
  let current = initial;
  const registry: StreamDeclarationRegistry = {
    get: () => current,
    forInstance: () => current,
    declares: () => true,
    list: () => [current],
  };
  return {
    registry,
    redeclare: (next: StreamDeclaration) => {
      current = next;
    },
  };
}

/** A grant of the plain Core v0.1.0 type that approves `id`, `date` and `legacy_note`. */
const PLAIN_GRANT: Grant = {
  version: "0.1.0",
  grant_id: "grant_plain",
  issued_at: "2026-01-01T00:00:00Z",
  subject: { id: "sub_1" },
  client: { client_id: "client_1" },
  source: { kind: "provider_native", id: "src_1" },
  source_declaration: { version: "1" },
  purpose_code: "test",
  access_mode: "continuous",
  streams: [
    {
      name: "transactions",
      instance_ids: ["inst_1"],
      fields: ["id", "date", "legacy_note"],
    },
  ],
};

function buildApp() {
  const { registry, redeclare } = redeclarable(
    declaration(["id", "date", "legacy_note"]),
  );
  const store = createMemoryRecordStore();
  const tokens: Record<string, PdppTokenContext> = {
    "client-tok": {
      active: true,
      tokenKind: "client",
      subjectId: "sub_1",
      clientId: "client_1",
      grant: PLAIN_GRANT,
    },
  };
  store.ingestBatch(
    [
      {
        instance: "inst_1",
        stream: "transactions",
        key: "t1",
        data: {
          id: "t1",
          date: "2026-01-02",
          legacy_note: SENTINEL,
        },
        emitted_at: "2026-01-02T00:00:00Z",
        op: "upsert",
      },
    ],
    () => "mutable_state",
    () => ["id"],
  );
  const app = pdppRecordsRoutes({
    accountStorageMode: explicitLegacyStorageMode("unswitched"),
    store,
    auth: createFixtureAuthorizationService(tokens),
    declarations: registry,
    instancesForSubject: () => ["inst_1"],
  });
  return { app, redeclare };
}

describe("a plain-type grant naming a member the source stopped declaring (Core 288)", () => {
  it("serves the member while the declaration still declares it", async () => {
    const { app } = buildApp();
    const res = await app.request("/streams/transactions/records", {
      headers: AUTH,
    });
    expect(res.status).toBe(200);
    expect(await res.text()).toContain(SENTINEL);
  });

  it("refuses the read with 403 disclosure_unavailable once the declaration omits the member", async () => {
    const { app, redeclare } = buildApp();
    redeclare(declaration(["id", "date"]));
    const res = await app.request("/streams/transactions/records", {
      headers: AUTH,
    });
    expect(res.status).toBe(403);
    const text = await res.text();
    expect(text).not.toContain(SENTINEL);
    const body = JSON.parse(text) as {
      error: { code: string; type: string; message: string };
    };
    expect(body.error.code).toBe("disclosure_unavailable");
    expect(body.error.type).toBe("permission_error");
    expect(body.error.message).toContain("legacy_note");
  });

  it("refuses the single-record and stream-metadata reads the same way", async () => {
    const { app, redeclare } = buildApp();
    redeclare(declaration(["id", "date"]));
    for (const path of [
      "/streams/transactions/records/t1",
      "/streams/transactions",
    ]) {
      const res = await app.request(path, { headers: AUTH });
      expect(res.status, path).toBe(403);
      expect(
        ((await res.json()) as { error: { code: string } }).error.code,
      ).toBe("disclosure_unavailable");
    }
  });
});
