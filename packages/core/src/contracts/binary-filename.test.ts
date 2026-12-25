import { describe, expect, it } from "vitest";
import { binaryFilename } from "./binary.js";

function name(disposition: string): string | undefined {
  return binaryFilename(
    new Request("https://ps.test/upload", {
      method: "POST",
      headers: { "content-disposition": disposition },
    }),
  );
}

describe("binaryFilename quoted values", () => {
  it("keeps leading and trailing spaces inside a quoted name", () => {
    expect(name('attachment; filename=" budget.pdf"')).toBe(" budget.pdf");
    expect(name('attachment; filename="budget.pdf "')).toBe("budget.pdf ");
  });

  it("reads an escaped double quote inside a quoted name", () => {
    expect(name('attachment; filename="budget\\"2026.pdf"')).toBe(
      'budget"2026.pdf',
    );
  });

  it("reads an escaped backslash inside a quoted name", () => {
    expect(name('attachment; filename="a\\\\b.pdf"')).toBe("a\\b.pdf");
  });

  it("still prefers the extended name and trims an unquoted name", () => {
    expect(
      name(
        "attachment; filename=\"budget report.pdf\"; filename*=UTF-8''budget%20%E2%82%AC%20report.pdf",
      ),
    ).toBe("budget € report.pdf");
    expect(name("attachment; filename=plain.pdf ")).toBe("plain.pdf");
  });

  it("falls back to the plain name when the extended name is malformed", () => {
    expect(
      name("attachment; filename=\"plain.pdf\"; filename*=UTF-8''100%.pdf"),
    ).toBe("plain.pdf");
  });
});
