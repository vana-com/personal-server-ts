import { randomBytes, randomUUID } from "node:crypto";
import { rmSync, writeFileSync } from "node:fs";
import { request } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect, it, vi } from "vitest";
import type { HostEvent, Slot } from "../contracts/index.js";
import { createHostClient } from "../front/host-client.js";
import { createControlServer, type ControlServer } from "./control.js";
import type { LauncherConfig, LauncherDeps } from "./launcher.js";
import {
  createTestHost,
  isRunning,
  type TestHost,
} from "./launcher.test-utils.js";

let host: TestHost;
let control: ControlServer;
let url: string;

async function open(
  config: Partial<LauncherConfig> = {},
  deps: Partial<LauncherDeps> = {},
) {
  host = await createTestHost(config, deps);
  control = createControlServer(host.launcher, (e) => void host.logs.push(e));
  host.launcher.onFrontGone(() => control.dropConnections());
  await host.launcher.open(async () => {
    url = `http://127.0.0.1:${await control.listen(0, "127.0.0.1", join(host.runDir, "csr.sock"))}`;
  });
}
afterEach(async () => {
  await control.close();
  await host.cleanup();
});
const post = (path: string, body?: unknown) =>
  fetch(url + path, {
    method: "POST",
    body: body === undefined ? null : JSON.stringify(body),
  });
async function nextEvents(response: Response, count: number) {
  const reader = response.body!.getReader();
  let text = "";
  while (text.split("\n").length <= count)
    text += new TextDecoder().decode((await reader.read()).value);
  await reader.cancel();
  return text
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line) as HostEvent);
}

it("starts, lists and stops a sandbox, and reports each step", async () => {
  await open();
  const events = await fetch(`${url}/v1/events`);
  const started = await post("/v1/sandboxes");
  expect(started.status).toBe(201);
  const slot = (await started.json()) as Slot;
  const list = async () => (await fetch(`${url}/v1/sandboxes`)).json();
  expect(await list()).toEqual({ capacity: 2, slots: [slot] });
  for (let i = 0; i < 2; i++) {
    const stopped = await fetch(`${url}/v1/sandboxes/${slot.slotId}`, {
      method: "DELETE",
    });
    expect(stopped.status).toBe(204);
  }
  expect(await list()).toEqual({ capacity: 2, slots: [] });
  expect(await nextEvents(events, 2)).toEqual([
    { type: "ready", slotId: slot.slotId },
    { type: "dead", slotId: slot.slotId },
  ]);
});

it("answers with a fixed word when it cannot start one", async () => {
  await open({ capacity: 1 });
  await post("/v1/sandboxes");
  const refused = await post("/v1/sandboxes");
  expect(refused.status).toBe(503);
  expect(await refused.json()).toEqual({ error: "full" });
});

it("stops a sandbox when the caller hangs up", async () => {
  await open({}, { waitForPort: () => new Promise(() => undefined) });
  const caller = new AbortController();
  const started = fetch(`${url}/v1/sandboxes`, {
    method: "POST",
    signal: caller.signal,
  }).catch(() => undefined);
  await vi.waitFor(() => expect(host.pid("tap2")).toBeGreaterThan(0));
  caller.abort();
  await started;
  await vi.waitFor(() => expect(isRunning(host.pid("tap2"))).toBe(false));
});

it("drops the connections of a dead front door", async () => {
  await open();
  await vi.waitFor(() => expect(host.pid("tap1")).toBeGreaterThan(0));
  const events = await fetch(`${url}/v1/events`);
  process.kill(host.pid("tap1"), "SIGKILL");
  await expect(events.text()).rejects.toThrow();
});

it("relays to KMS without changing a byte", async () => {
  const sealed = randomBytes(700).toString("base64");
  const kms = vi.fn(async () => sealed);
  await open({}, { kms });
  const attestationDocument = randomBytes(5000).toString("base64");
  const body = { blob: "seed", attestationDocument };
  const answer = await post("/v1/kms/decrypt", body);
  const text = await answer.text();
  expect(JSON.parse(text)).toEqual({ ciphertextForRecipient: sealed });
  // The keeper reads the bytes after the header as they are.
  expect(answer.headers.get("content-length")).toBe(String(text.length));
  expect(kms).toHaveBeenCalledExactlyOnceWith(attestationDocument);
  for (const bad of [
    { ...body, blob: "state-credentials" },
    { ...body, attestationDocument: "not base64!" },
    { ...body, attestationDocument: "A".repeat(70_000) },
    [],
  ])
    expect((await post("/v1/kms/decrypt", bad)).status).toBe(400);
  expect(kms).toHaveBeenCalledOnce();
});

it("serves the newest certificate chain", async () => {
  await open();
  expect((await fetch(`${url}/v1/tls-chain`)).status).toBe(404);
  await control.close();
  await host.cleanup();

  const pem = (n: number) =>
    `-----BEGIN CERTIFICATE-----\n${n}\n-----END CERTIFICATE-----\n`;
  const tlsChainFile = join(tmpdir(), `chain-${randomUUID()}`);
  await open({ tlsChainFile });
  for (const n of [1, 2]) {
    writeFileSync(tlsChainFile, pem(n));
    expect(await (await fetch(`${url}/v1/tls-chain`)).text()).toBe(pem(n));
  }
  rmSync(tlsChainFile);
});

it("logs nothing that a caller wrote", async () => {
  const marker = "MARKER0x52908400098527886E0F7030069857D2E4169EE7";
  await open(
    {},
    {
      kms: async () => {
        throw new Error(marker);
      },
    },
  );
  await post("/v1/metrics", { requests: 3, "refusals:nonce": 1 });
  const refused = await Promise.all([
    post("/v1/metrics", { [marker]: 1 }),
    post("/v1/metrics", { requests: marker }),
    post(`/v1/${marker}`, {}),
    post("/v1/kms/decrypt", { blob: "seed", attestationDocument: marker }),
    fetch(`${url}/v1/sandboxes/${marker}`, { method: "DELETE" }),
    fetch(`${url}/v1/metrics`, { method: "POST", body: `{"${marker}` }),
  ]);
  expect(refused.map((r) => r.status)).toEqual([400, 400, 404, 500, 204, 400]);
  for (const response of refused)
    expect(await response.text()).not.toContain(marker);
  const person = (await (await post("/v1/sandboxes")).json()) as Slot;
  expect(person.state).toBe("ready");
  const log = JSON.stringify(host.logs);
  expect(log).toContain('"values":{"requests":3,"refusals:nonce":1}');
  expect(log).not.toContain(marker);
  expect(log).not.toContain("guest console text");
});

it.each([
  ["AccessDeniedException", 403],
  ["InvalidCiphertextException", 403],
  ["KMSInvalidStateException", 403],
  ["DisabledException", 403],
  ["ThrottlingException", 503],
  ["privateMarker", 503],
] as const)(
  "maps KMS %s without exposing command output",
  async (name, status) => {
    const { createRecordingSystem } = await import("./launcher.test-utils.js");
    const { CommandFailed } = await import("./system.js");
    const { system } = createRecordingSystem();
    const run = system.run;
    system.run = async (cmd, args) => {
      if (cmd === "aws")
        throw new CommandFailed(
          cmd,
          `An error occurred (${name}) when calling the Decrypt operation`,
        );
      return run(cmd, args);
    };
    await open(
      {
        seed: {
          ciphertext: "AAAA",
          keyId: "key",
          region: "region",
          encryptionContext: {},
        },
      },
      { system },
    );
    const response = await post("/v1/kms/decrypt", {
      blob: "seed",
      attestationDocument: "AAAA",
    });
    expect(response.status).toBe(status);
    expect(JSON.stringify(host.logs)).not.toContain("privateMarker");
  },
);

it("rejects excess KMS work until a request finishes", async () => {
  let release!: () => void;
  const wait = new Promise<void>((resolve) => {
    release = resolve;
  });
  const kms = vi.fn(async () => {
    await wait;
    return "AAAA";
  });
  await open({}, { kms });
  const send = () =>
    post("/v1/kms/decrypt", { blob: "seed", attestationDocument: "AAAA" });
  const first = [send(), send()];
  await vi.waitFor(() => expect(kms).toHaveBeenCalledTimes(2));
  const third = send();
  try {
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(kms).toHaveBeenCalledTimes(2);
  } finally {
    release();
    await Promise.all(first);
  }
  expect((await third).status).toBe(503);
  expect((await send()).status).toBe(200);
});

it("accepts repeat drain acknowledgement only after the last person stops", async () => {
  await open();
  await vi.waitFor(() =>
    expect(host.logs.some((e) => e.event === "ready")).toBe(true),
  );
  expect((await post("/v1/drained")).status).toBe(400);
  const slot = await host.launcher.start();
  const drain = host.launcher.drain(3000);
  expect((await post("/v1/drained")).status).toBe(400);
  await host.launcher.stop(slot.slotId);
  expect((await post("/v1/drained")).status).toBe(204);
  expect((await post("/v1/drained")).status).toBe(204);
  process.kill(host.pid("tap1"), "SIGTERM");
  await drain;
  expect(host.logs).toContainEqual({ event: "drained", acknowledged: true });
});

it("stand-in stops every person before acknowledging drain", async () => {
  const { execFile } = await import("node:child_process");
  const { promisify } = await import("node:util");
  await open();
  await Promise.all([host.launcher.start(), host.launcher.start()]);
  const drain = host.launcher.drain(5000);
  try {
    await promisify(execFile)(
      process.execPath,
      ["packages/front-door/image/stand-ins/app/main.mjs", "front"],
      {
        env: { HOST_CONTROL_URL: url },
        timeout: 3000,
      },
    );
    expect((await host.launcher.list()).slots).toEqual([]);
  } finally {
    process.kill(host.pid("tap1"), "SIGTERM");
    await drain;
  }
  expect(host.logs).toContainEqual({ event: "drained", acknowledged: true });
});

it("serves only the current front's CSR and proof on the private operator socket", async () => {
  await open();
  const read = (path = "/v1/tls-csr") =>
    new Promise<unknown>((resolve, reject) => {
      request({ socketPath: join(host.runDir, "csr.sock"), path }, (res) => {
        let data = "";
        res.on("data", (chunk) => (data += chunk));
        res.on("end", () => resolve([res.statusCode, JSON.parse(data)]));
      })
        .on("error", reject)
        .end();
    });
  await vi.waitFor(() =>
    expect(host.logs.some((e) => e.event === "ready")).toBe(true),
  );
  expect(await read()).toEqual([404, { error: "not-found" }]);
  expect(await read("/v1/sandboxes")).toEqual([404, { error: "not-found" }]);
  const client = createHostClient(url);
  const csr =
    "-----BEGIN CERTIFICATE REQUEST-----\nYWJj\n-----END CERTIFICATE REQUEST-----\n";
  for (const attestationDocument of ["ab12", "cd34"]) {
    const bundle = { csr, attestationDocument };
    await client.publishCsr(bundle);
    expect(await read()).toEqual([200, bundle]);
  }
  const gone = new Promise<void>((resolve) =>
    host.launcher.onFrontGone(resolve),
  );
  process.kill(host.pid("tap1"), "SIGKILL");
  await gone;
  await expect(
    host.launcher.publishCsr({ csr, attestationDocument: "cd34" }),
  ).rejects.toMatchObject({ code: "not-found" });
  expect(await read()).toEqual([404, { error: "not-found" }]);
});

it("rejects malformed or oversized CSR bundles without replacing the last one", async () => {
  await open();
  const csr =
    "-----BEGIN CERTIFICATE REQUEST-----\nYWJj\n-----END CERTIFICATE REQUEST-----\n";
  const bundle = { csr, attestationDocument: "00ff" };
  expect((await post("/v1/tls-csr", bundle)).status).toBe(204);
  for (const body of [
    { ...bundle, csr: "private bytes" },
    { ...bundle, csr: csr.repeat(2) },
    { ...bundle, attestationDocument: "0" },
    { ...bundle, attestationDocument: "00".repeat(16385) },
    { ...bundle, csr: "x".repeat(65537) },
  ])
    expect((await post("/v1/tls-csr", body)).status).toBe(400);
  expect(await (await fetch(url + "/v1/tls-csr")).json()).toEqual(bundle);
});

it("does not expose the chain commit to the guest on TCP", async () => {
  await open();
  const commit = vi.spyOn(host.launcher, "commitTlsChain");
  const response = await fetch(url + "/v1/tls-chain", {
    method: "PUT",
    body: JSON.stringify({ csr: "fixture", id: "1".repeat(32) }),
  });
  expect(response.status).toBe(404);
  expect(commit).not.toHaveBeenCalled();
});
