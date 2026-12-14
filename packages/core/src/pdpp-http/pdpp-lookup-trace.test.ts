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

  it("keeps selected, explicitly no selection, and unobserved contract evidence distinct", () => {
    const traces = createPdppLookupRecorder(true)!;
    const selected = traces.start();
    const refused = traces.start();
    const missing = traces.start();
    selected.recordContractAttempt("a".repeat(64));
    refused.recordNoContractSelected();
    selected.decide("proceeded", 200);
    refused.decide("refused", 400);
    missing.decide("refused", 400);
    expect(traces.completedReceipt(selected.requestId)).toBeUndefined();
    for (const row of [selected, refused, missing]) row.complete();
    expect(
      traces.completedReceipt(selected.requestId)?.contractAttempts,
    ).toEqual(["a".repeat(64)]);
    expect(
      traces.completedReceipt(refused.requestId)?.contractAttempts,
    ).toEqual([]);
    expect(
      traces.completedReceipt(missing.requestId)?.contractAttempts,
    ).toBeUndefined();
    expect(traces.completedReceipt("outside")).toBeUndefined();
  });

  it("does not report an ambiguous, invalid or late selection as a selected or empty list", () => {
    const traces = createPdppLookupRecorder(true)!;
    const ambiguous = traces.start();
    const invalid = traces.start();
    const late = traces.start();
    ambiguous.recordNoContractSelected();
    ambiguous.recordContractAttempt("a".repeat(64));
    invalid.recordContractAttempt("not a digest");
    ambiguous.decide("refused", 400);
    invalid.decide("refused", 400);
    late.decide("refused", 400);
    late.recordNoContractSelected();
    for (const row of [ambiguous, invalid, late]) {
      row.complete();
      expect(traces.completed(row.requestId)).toHaveLength(2);
      expect(
        traces.completedReceipt(row.requestId)?.contractAttempts,
      ).toBeUndefined();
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
