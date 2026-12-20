import { describe, expect, it } from "vitest";
import { validatePublicDetail } from "./public-validation.js";
import {
  PDPP_DATA_ACCESS_TYPE,
  PDPP_DATA_ACCESS_TYPE_CANDIDATE,
} from "./types.js";

function detail(
  fields: readonly string[],
  type: string = PDPP_DATA_ACCESS_TYPE,
) {
  return {
    type,
    source: { id: "https://fixture.invalid/source" },
    purpose_code: "https://pdpp.dev/purpose/personalization",
    access_mode: "single_use",
    streams: [{ name: "items", fields }],
  };
}

describe("locked Core public field selection", () => {
  it("refuses a non-top-level selector with the public detail error", () => {
    expect(validatePublicDetail(detail(["outer.leaf"]))).toEqual({
      ok: false,
      failure: {
        code: "invalid_authorization_details",
        message: "stream 'items' fields must use top-level names",
      },
    });
  });

  it("applies the same rule to the explicitly enabled candidate alias", () => {
    expect(
      validatePublicDetail(
        detail(["outer.leaf"], PDPP_DATA_ACCESS_TYPE_CANDIDATE),
        { candidateEnabled: true },
      ),
    ).toMatchObject({
      ok: false,
      failure: { code: "invalid_authorization_details" },
    });
  });

  it("keeps named top-level fields and a standalone wildcard valid", () => {
    expect(validatePublicDetail(detail(["outer", "title"]))).toEqual({
      ok: true,
    });
    expect(validatePublicDetail(detail(["*"]))).toEqual({ ok: true });
  });
});
