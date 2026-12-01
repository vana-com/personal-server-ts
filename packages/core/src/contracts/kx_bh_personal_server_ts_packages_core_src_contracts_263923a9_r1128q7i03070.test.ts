import { expect, it } from "vitest";
import { binaryFilename } from "./binary.js";

const upload = (disposition: string) =>
  new Request("https://example.test/upload", {
    method: "POST",
    headers: { "content-disposition": disposition },
  });

it("keeps the literal percent sign in a plain upload filename", () => {
  expect(binaryFilename(upload('attachment; filename="budget-100%.pdf"'))).toBe(
    "budget-100%.pdf",
  );
});

it("still decodes an extended UTF-8 upload filename", () => {
  expect(
    binaryFilename(upload("attachment; filename*=UTF-8''caf%C3%A9.pdf")),
  ).toBe("café.pdf");
});
