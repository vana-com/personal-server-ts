import { expect, it } from "vitest";
import { parsePosition } from "../contracts/person.js";
import { createPositions } from "./positions.js";

const at = (controlVersion: number, logPosition: number, more = {}) => ({
  connector: "github",
  namespace: "0123456789abcdef",
  controlVersion,
  logPosition,
  ...more,
});
const logHash = `0x${"1".repeat(64)}`;

it("keeps the furthest position of each source, by person and epoch", () => {
  const positions = createPositions();
  const position = at(2, 5, { logHash });
  expect(positions.save("a:1", position)).toEqual({ status: "ok" });
  for (const lower of [at(1, 9), at(2, 4)])
    expect(positions.save("a:1", lower)).toEqual({
      status: "behind",
      position,
    });
  expect(positions.save("a:1", at(2, 5))).toEqual({ status: "conflict" });
  expect(positions.load("a:1", at(1, 1))).toEqual(position);
  positions.save("a:1", at(3, 0));
  positions.save("a:1", { ...at(1, 1), connector: "spotify" });
  expect(positions.load("a:1", at(1, 1))).toEqual(at(3, 0));
  expect(positions.load("a:2", at(1, 1))).toBeNull();
});

it("takes only a position as the reader writes one", () => {
  expect(parsePosition(at(1, 2, { logHash }))).toEqual(at(1, 2, { logHash }));
  expect(parsePosition({ ...at(1, 2), namespace: "" })).not.toBeNull();
  for (const wrong of [
    null,
    [],
    { ...at(1, 2), more: 1 },
    at(-1, 2),
    at(1, 0.5),
    { ...at(1, 2), connector: "" },
    { ...at(1, 2), connector: "x".repeat(300) },
    { ...at(1, 2), namespace: "elsewhere" },
    at(1, 2, { logHash: "0x1" }),
  ])
    expect(parsePosition(wrong)).toBeNull();
});
