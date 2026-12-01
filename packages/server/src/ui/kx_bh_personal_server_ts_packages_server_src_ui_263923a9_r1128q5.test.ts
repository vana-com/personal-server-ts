import { describe, expect, it } from "vitest";
import { renderAccountPage } from "./account-page.js";

describe("renderAccountPage description", () => {
  it("links the section to its description so it is announced with the page", () => {
    const html = renderAccountPage({
      title: "t",
      headingAccent: "a",
      heading: "h",
      description: "Why this failed, in plain words.",
    });

    expect(html).toContain('id="page-description"');
    expect(html.match(/<section[^>]*>/)?.[0]).toContain(
      'aria-describedby="page-description"',
    );
  });

  it("omits the description link when there is no description", () => {
    const html = renderAccountPage({
      title: "t",
      headingAccent: "a",
      heading: "h",
    });

    expect(html).not.toContain("aria-describedby");
  });
});
