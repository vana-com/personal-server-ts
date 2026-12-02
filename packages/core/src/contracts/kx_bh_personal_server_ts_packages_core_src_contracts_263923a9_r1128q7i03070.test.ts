import { expect, it } from "vitest";
import { binaryContentDisposition, binaryFilename } from "./binary.js";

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

it("prefers X-Filename over Content-Disposition", () => {
  const request = new Request("https://example.test/upload", {
    method: "POST",
    headers: {
      "x-filename": "signed.pdf",
      "content-disposition": "attachment; filename=other.pdf",
    },
  });
  expect(binaryFilename(request)).toBe("signed.pdf");
});

it("still decodes an extended UTF-8 upload filename", () => {
  expect(
    binaryFilename(upload("attachment; filename*=UTF-8''caf%C3%A9.pdf")),
  ).toBe("café.pdf");
});

it("falls back to the plain filename when filename* decodes to empty", () => {
  expect(
    binaryFilename(upload("attachment; filename=plain.pdf; filename*=UTF-8''")),
  ).toBe("plain.pdf");
});

it("emits a safe ASCII fallback and an RFC 5987 UTF-8 filename", () => {
  expect(binaryContentDisposition('budget € % "\\\n.pdf')).toBe(
    `attachment; filename="budget _ _ ___.pdf"; filename*=UTF-8''budget%20%E2%82%AC%20%25%20%22%5C%0A.pdf`,
  );
});

it("formats a stored filename containing a lone surrogate", () => {
  expect(binaryContentDisposition("bad\ud800name.pdf")).toBe(
    'attachment; filename="bad_name.pdf"',
  );
});

it("prefers filename* when plain and extended upload filenames are both present", () => {
  expect(
    binaryFilename(
      upload(
        `attachment; filename="budget report.pdf"; filename*=UTF-8''budget%20%E2%82%AC%20report.pdf`,
      ),
    ),
  ).toBe("budget € report.pdf");
});
