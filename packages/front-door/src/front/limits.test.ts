import { randomBytes } from "node:crypto";
import { expect, it } from "vitest";
import { createHostedSignIn, deriveSignInKeys } from "../state/index.js";
import { createMemoryStateTable } from "../state/memory-state-table.js";
import { createFakeKeyDeriver } from "../testing/fake-keys.js";
import { createFakeClock } from "./clock.test-utils.js";
import {
  createLimiter,
  LIMITS,
  MAX_AUTHORIZE_QUERY,
  MAX_REGISTER_BYTES,
} from "./limits.js";

const HOUR = 3_600_000;
const small = {
  source: { burst: 2, count: 1, perMs: 10_000 },
  total: { burst: 3, count: 1, perMs: 1_000 },
};
const many = (count: number, take: () => number) =>
  Array.from({ length: count }, take).filter((wait) => wait === 0).length;

it("lets each address do some at once, then evenly, and says how long to wait", async () => {
  const clock = createFakeClock();
  const limiter = createLimiter(small, clock);
  expect(many(5, () => limiter.take("192.0.2.1"))).toBe(2);
  expect(limiter.take("192.0.2.1")).toBe(10);
  expect(limiter.take("192.0.2.2")).toBe(0);
  await clock.advance(10_000);
  expect(many(5, () => limiter.take("192.0.2.1"))).toBe(1);
});

it("stops everyone together at the total, whatever addresses they use", async () => {
  const clock = createFakeClock();
  const limiter = createLimiter(small, clock);
  let n = 0;
  const next = () => limiter.take(`198.51.100.${n++}`);
  expect(many(50, next)).toBe(3);
  await clock.advance(1_000);
  expect(many(50, next)).toBe(1);
  // A refused address is not remembered, and the others not for long.
  expect(limiter.sources()).toBe(4);
  await clock.advance(20_000);
  next();
  expect(limiter.sources()).toBe(1);
});

it.each([
  ["2001:db8:1:2::1", "2001:db8:1:2:ffff::9", true],
  ["2001:DB8:1:2::1", "2001:0db8:0001:0002:0:0:0:5", true],
  ["2001:db8:1:2::1", "2001:db8:1:3::1", false],
  ["::ffff:192.0.2.1", "192.0.2.1", true],
  ["::1", "2001::1", false],
])("counts %s and %s as one: %s", (a, b, same) => {
  const limiter = createLimiter(
    { ...small, total: { burst: 99, count: 1, perMs: 1 } },
    createFakeClock(),
  );
  limiter.take(a);
  limiter.take(a);
  expect(limiter.take(b) > 0).toBe(same);
});

it("leaves more than half of the sign-in table to real sign-ins", async () => {
  // The most that strangers can have in the table at once.
  const live = (
    { total }: (typeof LIMITS)["register"] | (typeof LIMITS)["authorize"],
    lifeMs: number,
  ) => total.burst + Math.ceil((total.count * (lifeMs + 61_000)) / total.perMs);
  const clients = live(LIMITS.register, 24 * HOUR);
  const signIns = live(LIMITS.authorize, (70 / 60) * HOUR);
  expect(clients + 2 * signIns).toBeLessThan(50_000 / 2);

  // Include client metadata copied into a pending sign-in, the sweep delay,
  // and even six bytes of JSON per input byte for escaped characters.
  const table = createMemoryStateTable({ maxBytes: Infinity });
  let bytes = 0;
  const counted = {
    ...table,
    write: async (ops: Parameters<typeof table.write>[0]) => {
      bytes = ops.reduce(
        (sum, op) =>
          op.op === "put"
            ? sum + op.item.pk.length + op.item.sk.length + op.item.body.length
            : sum,
        0,
      );
      return table.write(ops);
    },
  };
  const keys = await deriveSignInKeys(createFakeKeyDeriver());
  const { raiseSignInEra, createRecordCodec } =
    await import("../state/index.js");
  const codec = createRecordCodec({ key: keys.state, table: "t" });
  await raiseSignInEra({ table, codec }, 1);
  const signIn = createHostedSignIn({
    table: counted,
    tableName: "t",
    keys,
    minimumEra: 1,
  });
  await signIn.clients.create({
    clientId: `mcp-client-${"0".repeat(36)}`,
    clientUri: "x".repeat(MAX_REGISTER_BYTES),
    createdAt: new Date().toISOString(),
  });
  const client = bytes;
  await signIn.createPending({
    clientId: "c",
    clientUri: "x".repeat(MAX_REGISTER_BYTES),
    clientName: "x".repeat(384),
    redirectUri: "https://claude.ai/cb",
    codeChallenge: randomBytes(32).toString("base64url"),
    codeChallengeMethod: "S256",
    state: "\0".repeat(MAX_AUTHORIZE_QUERY),
  });
  const pending = bytes;
  expect(client).toBeGreaterThan(MAX_REGISTER_BYTES);
  expect(pending).toBeGreaterThan(MAX_AUTHORIZE_QUERY);
  expect(clients * client + signIns * pending).toBeLessThan(
    (64 * 1024 * 1024) / 2,
  );
});
