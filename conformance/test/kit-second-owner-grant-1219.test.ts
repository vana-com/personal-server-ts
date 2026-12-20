// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// AS-47 different-owner grant: the lifecycle fixture maps a second owner label to the kit's secondOwner identity,
// GrantRequest carries it, and the pushed staging forwards it so that owner's own session reads and decides.

import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

const read = (path: string) => readFileSync(new URL(path, import.meta.url), "utf8");

describe("second-owner grant threading", () => {
  it("carries owner on GrantRequest and maps the second label", () => {
    expect(read("../_suite/src/harness/adapter.ts")).toContain('readonly owner?: "owner" | "secondOwner"');
    const life = read("../_suite/src/harness/families/flip-life-members.ts");
    expect(life).toContain("run.parameters.identities?.secondOwner === undefined");
    expect(life).toContain("...(owner !== undefined && { owner })");
  });
  it("forwards owner through approval staging to the pushed entry", () => {
    expect(read("../_suite/src/harness/journey/api-approval-members.ts")).toContain("owner: wanted.owner");
    expect(read("../_suite/src/harness/families/flip-auth-pushed-approval.ts")).toContain("ownerIdentity");
  });
  it("declares the second owner's session credential in pages launcher envNames", () => {
    const pages = JSON.parse(read("../v3/parts/pages.json")) as {
      launcher: { envNames: string[] };
      identities: { secondOwner: { pageSession: { credential: string } } };
    };
    expect(pages.identities.secondOwner.pageSession.credential).toBe("${SECOND_OWNER_SESSION}");
    expect(pages.launcher.envNames).toContain("SECOND_OWNER_SESSION");
  });
});
