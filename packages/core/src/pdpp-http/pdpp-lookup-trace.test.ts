import { describe, expect, it } from "vitest";
import { createPdppLookupRecorder } from "./pdpp-lookup-trace.js";

describe("PDPP lookup observation buffer", () => {
  it("distinguishes completed zero before decision from an absent or incomplete observation", () => {
    const traces = createPdppLookupRecorder(true)!;
    const ordinary = traces.start();
    const missing = traces.start();
    ordinary.decide("refused", 403);
    expect(traces.completed(ordinary.requestId)).toBeUndefined();
    ordinary.complete();
    missing.complete();
    expect(traces.completed(ordinary.requestId)).toEqual([
      { sequence: 0, decided: "refused", status: 403 },
      { sequence: 1, complete: true },
    ]);
    expect(traces.completed(missing.requestId)).toBeUndefined();
    expect(traces.completed("unrelated")).toBeUndefined();
  });

  it("preserves the explicit decision boundary and isolates interleaved ordinary requests", () => {
    const traces = createPdppLookupRecorder(true)!;
    const first = traces.start();
    const second = traces.start();
    first.lookup("record");
    second.lookup("grant");
    first.decide("proceeded", 200);
    first.lookup("replica");
    second.decide("refused", 403);
    second.complete();
    first.complete();
    first.lookup("blob");
    expect(traces.completed(first.requestId)).toEqual([
      { sequence: 0, kind: "record" },
      { sequence: 1, decided: "proceeded", status: 200 },
      { sequence: 2, kind: "replica" },
      { sequence: 3, complete: true },
    ]);
    expect(traces.completed(second.requestId)).toEqual([
      { sequence: 0, kind: "grant" },
      { sequence: 1, decided: "refused", status: 403 },
      { sequence: 2, complete: true },
    ]);
  });

  it("does not allocate on the disabled path or publish duplicate, invalid, or truncated decisions", () => {
    expect(createPdppLookupRecorder(false)).toBeUndefined();
    const traces = createPdppLookupRecorder(true)!;
    const duplicate = traces.start();
    const invalid = traces.start();
    const overlong = traces.start();
    duplicate.decide("refused", 403);
    duplicate.decide("proceeded", 200);
    invalid.lookup("bad-kind" as never);
    invalid.decide("proceeded", 200);
    for (let i = 0; i < 2048; i++) overlong.lookup("record");
    overlong.decide("proceeded", 200);
    for (const row of [duplicate, invalid, overlong]) {
      row.complete();
      expect(traces.completed(row.requestId)).toBeUndefined();
    }
  });

  it("keeps only the latest 1000 completed observations", () => {
    const traces = createPdppLookupRecorder(true)!;
    const done = () => {
      const row = traces.start();
      row.decide("proceeded", 200);
      row.complete();
      return row.requestId;
    };
    const previous = done();
    for (let i = 0; i < 999; i++) done();
    expect(traces.completed(previous)).toBeDefined();
    const latest = done();
    expect(traces.completed(previous)).toBeUndefined();
    expect(traces.completed(latest)).toHaveLength(2);
  });
});
