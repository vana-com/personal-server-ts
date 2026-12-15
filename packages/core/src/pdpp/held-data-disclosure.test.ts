import { describe, expect, it } from "vitest";
import {
  DURABILITY_STATEMENT,
  PENDING_HISTORY_STATEMENT,
  RECOVERY_STATEMENT,
} from "./held-data-statements.js";

describe("owner-facing held-data disclosures", () => {
  it("states the limits of the default authorization-history durability", () => {
    const disclosure = DURABILITY_STATEMENT.join(" ");
    expect(disclosure).toContain("your server does not confirm the change");
    expect(disclosure).toContain("are on one disk");
    expect(disclosure).toContain(
      "does not promise that any record survives the loss of that disk",
    );
    expect(disclosure).toMatch(
      /cannot notice a rollback that puts the checkpoint back together with the database/i,
    );
  });

  it("explains the original cache bound while an owner action is pending", () => {
    expect(PENDING_HISTORY_STATEMENT).toContain("recorded and pending");
    expect(PENDING_HISTORY_STATEMENT).toContain(
      "issues no tokens, tells no service that the access is still valid, and tells no app that it may keep using data from that access",
    );
    expect(PENDING_HISTORY_STATEMENT).toContain(
      "Read access ends within 60 seconds",
    );
    // The two bounds on an earlier answer: its own cache lifetime, and the read deadline.
    expect(PENDING_HISTORY_STATEMENT).toContain(
      "only within that answer's original cache lifetime and the read deadline that applies to it",
    );
  });

  it("states what lifecycle recovery permits without granting data access or processing", () => {
    expect(RECOVERY_STATEMENT).toContain("the access listed");
    expect(RECOVERY_STATEMENT).toContain(
      "received deletion requests and finished deleting",
    );
    expect(RECOVERY_STATEMENT).toContain("pass on deletion requests");
    expect(RECOVERY_STATEMENT).toContain(
      "does not let the app read your data, and it gives the app no permission to process it",
    );
  });
});
