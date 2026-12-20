import { spawnSync } from "node:child_process";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { readFileSync, mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { expect, it } from "vitest";
import { createFakeKeyDeriver } from "../testing/fake-keys.js";
import { checkChain, openTlsKey } from "./tls.js";
import { settings } from "./oauth.test-utils.js";

it("matches the experimental image to the software KMS, Gateway and test certificate", async () => {
  const file = (name: string) =>
    readFileSync(new URL("../../image/test/" + name, import.meta.url), "utf8");
  const keys = createFakeKeyDeriver();
  expect(JSON.parse(file("keeper.json"))).toMatchObject({
    appId: keys.appId.slice(2),
    chainId: keys.chainId,
    seedCommitment: keys.seedCommitment.slice(2),
  });
  const { gatewayConfig, gatewayUrl, ...rest } = settings;
  expect(JSON.parse(file("settings.json"))).toEqual({
    ...rest,
    gateway: { ...gatewayConfig, url: gatewayUrl },
  });
  const hostname = new URL(settings.origin).hostname;
  const key = await openTlsKey(keys, hostname);
  checkChain({
    pem: file("chain.pem"),
    key,
    hostname,
    roots: [file("root.pem")],
    now: new Date(),
  });
});

it.each([
  ["front", 1],
  ["person", 1],
  ["front", 3],
  ["person", 3],
] as const)(
  "keeps bad %s settings out of startup logs on fd %i",
  (role, fd) => {
    const dir = mkdtempSync(join(tmpdir(), "bad-settings-"));
    try {
      const path = join(dir, "settings");
      writeFileSync(path, "MARKER-broken-settings");
      const child = spawnSync(
        process.execPath,
        ["--import", "tsx", "src/" + role + "/main.ts", path],
        {
          cwd: new URL("../../", import.meta.url),
          stdio: ["ignore", "pipe", "pipe", "pipe"],
          env: {
            ...process.env,
            GUEST_EVENT_FD: fd === 3 ? "3" : undefined,
            KEEPER_SOCKET: join(dir, "api"),
            HOST_CONTROL_URL: "http://127.0.0.1",
          },
          encoding: "utf8",
          timeout: 8000,
        },
      );
      expect(child.status).toBe(1);
      expect(child.stderr).toBe("");
      expect(child.output[fd === 3 ? 1 : 3]).toBe("");
      expect(JSON.parse(String(child.output[fd]))).toMatchObject({
        event: role === "front" ? "fatal" : "uncaught-SyntaxError",
      });
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  },
  10000,
);
