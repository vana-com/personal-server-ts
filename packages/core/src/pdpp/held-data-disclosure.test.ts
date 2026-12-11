import { describe, expect, it } from "vitest";
import {
  DURABILITY_STATEMENT,
  PENDING_HISTORY_STATEMENT,
  RECOVERY_STATEMENT,
} from "./held-data-statements.js";

describe("owner-facing held-data disclosures", () => {
  it("states the limits of the default authorization-history durability", () => {
    const disclosure = DURABILITY_STATEMENT.join(" ");
    expect(disclosure).toContain("does not acknowledge the event");
    expect(disclosure).toContain("live on one disk by default");
    expect(disclosure).toContain(
      "does not claim that any record survives loss of that disk",
    );
    expect(disclosure).toMatch(
      /rollback that restores the anchor together with the database is not detected/i,
    );
  });

  it("explains the original cache bound while an owner action is pending", () => {
    expect(PENDING_HISTORY_STATEMENT).toContain("recorded and pending");
    expect(PENDING_HISTORY_STATEMENT).toContain(
      "issues no tokens or processing authority and returns no positive assessments or answers",
    );
    expect(PENDING_HISTORY_STATEMENT).toContain(
      "Read access ends within 60 seconds",
    );
    expect(PENDING_HISTORY_STATEMENT).toContain(
      "only within that answer's original cache lifetime and the read deadline that applies to it",
    );
  });

  it("states what lifecycle recovery permits without granting data access or processing", () => {
    expect(RECOVERY_STATEMENT).toContain("the grants listed");
    expect(RECOVERY_STATEMENT).toContain(
      "received and completed deletion requests",
    );
    expect(RECOVERY_STATEMENT).toContain("pass on deletion requests");
    expect(RECOVERY_STATEMENT).toContain(
      "no access to read your data and no processing authority",
    );
  });
});
