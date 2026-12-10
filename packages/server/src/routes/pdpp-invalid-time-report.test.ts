import { fixedOwnedAccountStorageMode as explicitLegacyStorageMode } from "@opendatalabs/personal-server-ts-core/test-utils";
import { describe, expect, it } from "vitest";
import {
  createMemoryRecordStore,
  createStreamDeclarationRegistry,
} from "@opendatalabs/personal-server-ts-core/storage/pdpp-records";
import { createFixtureAuthorizationService } from "@opendatalabs/personal-server-ts-core/ports/pdpp-auth.test-utils";
import type { Grant } from "@opendatalabs/personal-server-ts-core/ports/pdpp-auth";
import { pdppRecordsRoutes } from "./pdpp-records.js";

describe("time-bounded read reports records with an invalid stored time", () => {
  it("tells the operator once per excluded record, by id, stream and field, without content", async () => {
    const store = createMemoryRecordStore();
    const grant: Grant = {
      version: "0.1.0",
      grant_id: "g",
      issued_at: "2026-01-01T00:00:00Z",
      subject: { id: "s" },
      client: { client_id: "c" },
      source: { kind: "connector", id: "src" },
      source_declaration: { version: "1" },
      purpose_code: "test",
      access_mode: "continuous",
      streams: [
        {
          name: "events",
          instance_ids: ["i"],
          fields: ["id"],
          time_constraint: {
            field: "at",
            since: "2026-01-01T00:00:00Z",
            until: "2027-01-01T00:00:00Z",
          },
        },
      ],
    };
    const warnings: Array<{ payload: Record<string, unknown>; msg: string }> =
      [];
    const records = pdppRecordsRoutes({
      accountStorageMode: explicitLegacyStorageMode("unswitched"),
      store,
      auth: createFixtureAuthorizationService({
        t: { active: true, tokenKind: "client", subjectId: "s", grant },
      }),
      declarations: createStreamDeclarationRegistry([
        {
          name: "events",
          semantics: "mutable_state",
          primaryKey: ["id"],
          requiredFields: ["id"],
          cursorField: "emitted_at",
        },
      ]),
      logger: {
        error: () => {},
        warn: (payload, msg) => warnings.push({ payload, msg }),
      },
    });
    const times: Record<string, unknown> = {
      good: "2026-06-01T00:00:00Z",
      badText: "2026-99-99T12:00:00Z",
      badNumber: 42,
      absent: undefined,
      nullTime: null,
      early: "2025-06-01T00:00:00Z",
    };
    for (const [id, at] of Object.entries(times))
      store.ingestBatch(
        [
          {
            instance: "i",
            stream: "events",
            key: id,
            data: { id, at },
            emitted_at: "2026-04-01T00:00:00Z",
          },
        ],
        () => "mutable_state",
        () => ["id"],
      );

    const response = await records.request("/streams/events/records", {
      headers: { Authorization: "Bearer t" },
    });
    expect(response.status).toBe(200);
    expect(
      (await response.json()).data.map((r: { id: string }) => r.id),
    ).toEqual(["good"]);

    expect(
      warnings
        .map((w) => w.payload)
        .sort((a, b) => String(a.recordKey).localeCompare(String(b.recordKey))),
    ).toEqual([
      { stream: "events", recordKey: "badNumber", field: "at" },
      { stream: "events", recordKey: "badText", field: "at" },
    ]);
    expect(JSON.stringify(warnings)).not.toContain("2026-99-99");
  });
});
