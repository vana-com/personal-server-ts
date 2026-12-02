import { homedir } from "node:os";
import { join } from "node:path";
import { expect, it } from "vitest";
import { resolveRootPath } from "./paths.js";

it("keeps a home-relative config root under home when a slash is repeated", () => {
  expect(resolveRootPath("~//local-config")).toBe(
    join(homedir(), "local-config"),
  );
  expect(resolveRootPath("~/local-config")).toBe(
    join(homedir(), "local-config"),
  );
});
