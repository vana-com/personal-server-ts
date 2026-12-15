import { describe, expect, it } from "vitest";
import { pdppLookupTraceFromBoot } from "./pdpp-lookup-trace-boot.js";

const boot = (flag: string | undefined, token = "operator-secret") =>
  pdppLookupTraceFromBoot({
    flag,
    hasPdppAuth: true,
    operatorToken: token,
  });

describe("PDPP_LOOKUP_TRACE boot gate", () => {
  it("is on for exactly 1, with PDPP auth and an operator token", () => {
    expect(boot("1")?.operatorToken).toBe("operator-secret");
    expect(boot("1")?.recorder).toBeDefined();
  });

  it.each(["0", "false", "", "true", "yes", " 1", "1 "])(
    "is off for the flag value %j",
    (flag) => {
      expect(boot(flag)).toBeUndefined();
    },
  );

  it("is off when the flag is unset", () => {
    expect(boot(undefined)).toBeUndefined();
  });

  it("is off without an operator token", () => {
    expect(boot("1", "")).toBeUndefined();
    expect(
      pdppLookupTraceFromBoot({
        flag: "1",
        hasPdppAuth: true,
        operatorToken: undefined,
      }),
    ).toBeUndefined();
  });

  it("is off when the deployment does not speak PDPP", () => {
    expect(
      pdppLookupTraceFromBoot({
        flag: "1",
        hasPdppAuth: false,
        operatorToken: "operator-secret",
      }),
    ).toBeUndefined();
  });
});
