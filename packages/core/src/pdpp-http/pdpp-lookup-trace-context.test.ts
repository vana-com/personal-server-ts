import { describe, expect, it, vi } from "vitest";
import { parseRecordQuery } from "../api/pdpp-record-query.js";
import { resolveReadScope } from "../storage/pdpp-records/enforcement.js";
import type { PdppTokenContext } from "../ports/pdpp-auth.js";
import { createPdppLookupRecorder } from "./pdpp-lookup-trace.js";
import {
  runWithLookupObservation,
  traceLookups,
} from "./pdpp-lookup-trace-context.js";

const context: PdppTokenContext = {
  active: true,
  tokenKind: "client",
  subjectId: "sub_1",
  grant: {
    version: "0.1.0",
    grant_id: "grant_1",
    issued_at: "2026-01-01T00:00:00Z",
    subject: { id: "sub_1" },
    client: { client_id: "client_1" },
    source: { kind: "provider_native", id: "src_1" },
    source_declaration: { version: "1" },
    purpose_code: "test",
    access_mode: "continuous",
    streams: [{ name: "messages", instance_ids: ["inst_1"], fields: ["id"] }],
  },
};
const declaration = {
  name: "messages",
  requiredFields: ["id"],
  declaredFields: ["id", "content"],
} as never;

async function traced(run: () => void) {
  const recorder = createPdppLookupRecorder(true)!;
  const observation = recorder.start();
  await runWithLookupObservation(
    { observation, contractDigestFor: () => undefined },
    async () => run(),
  );
  observation.decide("refused", 403);
  observation.complete();
  return recorder.completedReceipt(observation.requestId)!.events;
}

const steps = (events: readonly object[]) =>
  events.filter((e) => "field" in e).map((e) => (e as { field: string }).field);

describe("lookup trace seams", () => {
  it("a field denial passes syntax, grant, stream and comparison, then stops before any declaration read", async () => {
    let reads = 0;
    const events = await traced(() => {
      parseRecordQuery(
        "http://x/v1/streams/messages/records?fields=content",
        "listRecords",
        "client",
      );
      try {
        resolveReadScope(
          context,
          "messages",
          () => {
            reads++;
            return declaration;
          },
          ["content"],
        );
      } catch {
        // field_not_granted is the point of the case
      }
    });
    expect(steps(events)).toEqual([
      "syntax",
      "active-grant",
      "stream-authorized",
      "field-comparison",
    ]);
    expect(reads).toBe(0);
  });

  it("a granted read names the declaration read after the comparison", async () => {
    const events = await traced(() => {
      parseRecordQuery(
        "http://x/v1/streams/messages/records?fields=id",
        "listRecords",
        "client",
      );
      resolveReadScope(context, "messages", () => declaration, ["id"]);
    });
    expect(steps(events)).toEqual([
      "syntax",
      "active-grant",
      "stream-authorized",
      "field-comparison",
      "source-schema",
    ]);
  });

  it("outside a traced request nothing is recorded and the wrapped dependency behaves as before", () => {
    const dependency = traceLookups(
      { find: (key: string) => `found ${key}` },
      "record",
    );
    expect(dependency.find("a")).toBe("found a");
    const reader = traceLookups(
      (kind: string) => ({ read: () => kind }),
      "replica",
    );
    expect(reader("owner").read()).toBe("owner");
  });

  it("each call into a wrapped dependency is one lookup of its kind, including what a wrapped function returns", async () => {
    const recorder = createPdppLookupRecorder(true)!;
    const observation = recorder.start();
    const dependency = traceLookups({ find: () => "x" }, "record");
    const reader = traceLookups(
      (kind: string) => ({ read: () => kind }),
      "replica",
    );
    await runWithLookupObservation(
      { observation, contractDigestFor: () => undefined },
      async () => {
        dependency.find();
        reader("owner").read();
      },
    );
    observation.decide("proceeded", 200);
    observation.complete();
    expect(
      recorder
        .completedReceipt(observation.requestId)!
        .events.filter((e) => "kind" in e)
        .map((e) => (e as { kind: string }).kind),
    ).toEqual(["record", "replica", "replica"]);
  });
  it("records asynchronous success and failure only after settlement, while synchronous work stays synchronous", async () => {
    const recorder = createPdppLookupRecorder(true)!;
    const observation = recorder.start();
    const lookup = vi.spyOn(observation, "lookup");
    let resolve!: (value: object) => void;
    let reject!: (error: Error) => void;
    const value = { found: true };
    const failure = new Error("fixture failure");
    const method = traceLookups(
      {
        find: () =>
          new Promise<object>((done) => {
            resolve = done;
          }),
        sync: () => value,
      },
      "record",
    );
    const func = traceLookups(
      () =>
        new Promise<never>((_done, refused) => {
          reject = refused;
        }),
      "replica",
    );
    await runWithLookupObservation(
      { observation, contractDigestFor: () => undefined },
      async () => {
        const pending = method.find();
        const failed = func();
        const rejection = expect(failed).rejects.toBe(failure);
        expect(lookup).not.toHaveBeenCalled();
        expect(method.sync()).toBe(value);
        expect(lookup).toHaveBeenCalledTimes(1);
        resolve(value);
        expect(await pending).toBe(value);
        expect(lookup.mock.calls.map(([kind]) => kind)).toEqual([
          "record",
          "record",
        ]);
        reject(failure);
        await rejection;
        expect(lookup.mock.calls.map(([kind]) => kind)).toEqual([
          "record",
          "record",
          "replica",
        ]);
      },
    );
    observation.decide("proceeded", 200);
    observation.complete();
  });
});
