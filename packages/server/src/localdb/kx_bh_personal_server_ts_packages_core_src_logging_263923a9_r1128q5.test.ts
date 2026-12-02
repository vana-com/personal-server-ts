import { expect, it } from "vitest";
import { ACCESS_ACTIVITY_DESCRIPTOR } from "../../../core/src/logging/activity-stream.js";

it("requires the expected own enumerable keys on access activity events", () => {
  const body = {
    schemaVersion: 1,
    eventId: "00000000-0000-4000-8000-000000000001",
    instanceId: "00000000-0000-4000-8000-000000000002",
    occurredAt: "2026-01-02T03:04:05.000Z",
    action: "read",
    scope: "fixture.scope",
    grantId: "fixture-grant",
    builder: "fixture-builder",
  };
  expect(() =>
    ACCESS_ACTIVITY_DESCRIPTOR.validate({ ...body, phase: "served-start" }),
  ).not.toThrow();
  const projected = Object.assign(
    Object.create({ phase: "served-start" }),
    body,
    {
      note: "ordinary application note",
    },
  );
  expect(() => ACCESS_ACTIVITY_DESCRIPTOR.validate(projected)).toThrow(
    "Invalid access activity event",
  );
});
