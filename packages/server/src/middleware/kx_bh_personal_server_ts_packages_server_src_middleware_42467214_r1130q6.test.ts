import { expect, it } from "vitest";
import { createAccessLogMiddleware } from "./access-log.js";

it("falls through blank address headers when recording a successful read", async () => {
  const ips: string[] = [];
  const audit = createAccessLogMiddleware({
    async write(entry) {
      ips.push(entry.ipAddress);
    },
  } as Parameters<typeof createAccessLogMiddleware>[0]);
  const record = (headers: Readonly<Record<string, string>>) =>
    audit(
      {
        res: { status: 200 },
        get: (key: string) =>
          key === "auth"
            ? { signer: "synthetic" }
            : key === "grant"
              ? { id: "synthetic" }
              : undefined,
        req: {
          param: () => "fixture.records",
          header: (key: string) => headers[key],
        },
      } as unknown as Parameters<typeof audit>[0],
      async () => {},
    );
  await record({ "x-forwarded-for": "", "x-real-ip": "192.0.2.4" });
  await record({ "x-forwarded-for": "  ", "x-real-ip": " " });
  await record({ "x-forwarded-for": "192.0.2.5", "x-real-ip": "192.0.2.4" });
  expect(ips).toEqual(["192.0.2.4", "unknown", "192.0.2.5"]);
});
