import { expect, it } from "vitest";
import { createAccessLogMiddleware } from "./access-log.js";

it("does not wait for an audit write before completing a successful request", async () => {
  let releaseWrite!: () => void;
  let markWriteStarted!: () => void;
  const writePending = new Promise<void>((resolve) => {
    releaseWrite = resolve;
  });
  const writeStarted = new Promise<void>((resolve) => {
    markWriteStarted = resolve;
  });
  const middleware = createAccessLogMiddleware({
    write: () => {
      markWriteStarted();
      return writePending;
    },
  });
  const context = {
    get: (key: string) =>
      key === "auth"
        ? { signer: "0x1111111111111111111111111111111111111111" }
        : key === "grant"
          ? { id: "fixture-grant" }
          : undefined,
    req: { param: () => "fixture.records", header: () => undefined },
    res: new Response(null, { status: 200 }),
  } as unknown as Parameters<typeof middleware>[0];
  const complete = Promise.resolve(middleware(context, async () => {}));
  try {
    await writeStarted;
    const returned = await Promise.race([
      complete.then(() => true),
      new Promise<boolean>((resolve) => setImmediate(() => resolve(false))),
    ]);
    expect(returned).toBe(true);
  } finally {
    releaseWrite();
    await complete;
  }
});
