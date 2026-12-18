import { randomUUID, type KeyObject } from "node:crypto";
import { createServer } from "node:https";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { connect } from "node:tls";
import { afterAll, beforeAll, expect, it, vi } from "vitest";
import { createControlServer } from "../host/control.js";
import { createTestHost } from "../host/launcher.test-utils.js";
import { createFakeKeyDeriver } from "../testing/fake-keys.js";
import {
  createTestAuthority,
  type TestAuthority,
} from "./certificates.test-utils.js";
import { createFakeClock } from "./clock.test-utils.js";
import { createHostClient } from "./host-client.js";
import {
  checkChain,
  followChain,
  openTlsKey,
  signingRequest,
  type Certificate,
} from "./tls.js";

const HOST = "mcp.example.org";
const DAY = 86_400_000;
const keys = createFakeKeyDeriver();
let authority: TestAuthority;
let key: KeyObject;
let leaf: string;
let chain: string;

beforeAll(async () => {
  authority = createTestAuthority();
  key = await openTlsKey(keys, HOST);
  leaf = authority.issue(signingRequest(key, HOST), [HOST]);
  chain = leaf + authority.intermediate;
});
afterAll(() => authority.close());

const check = (over: Partial<Parameters<typeof checkChain>[0]> = {}) =>
  checkChain({
    pem: chain,
    key,
    hostname: HOST,
    now: new Date(),
    roots: [authority.root],
    ...over,
  });

it("asks for its one name with the key it has after every restart", async () => {
  const text = authority.read(signingRequest(key, HOST));
  expect(text).toContain(`DNS:${HOST}`);
  const again = await openTlsKey(keys, HOST);
  expect(again.equals(key)).toBe(true);
  const other = await openTlsKey(keys, "other.example.org");
  expect(other.equals(key)).toBe(false);
});

it("asks in a request that stays readable with a long name", () => {
  const name = `${"a".repeat(60)}.${"b".repeat(60)}.${"c".repeat(60)}.example`;
  expect(authority.read(signingRequest(key, name))).toContain(`DNS:${name}`);
});

it("serves the checked path only, its own certificate first", () => {
  expect(check()).toBe(chain);
  const extra = `${leaf}${authority.intermediate}${authority.root}`;
  expect(check({ pem: extra })).toBe(chain);
});

// Attack row 17.
it("refuses a chain for another key, also one that is valid by itself", async () => {
  const strangers = await openTlsKey(
    createFakeKeyDeriver({ seed: new Uint8Array(32).fill(7) }),
    HOST,
  );
  const theirs = authority.issue(signingRequest(strangers, HOST), [HOST]);
  const refused = expect.objectContaining({ fault: "chain-wrong-key" });
  expect(() => check({ pem: theirs + authority.intermediate })).toThrow(
    refused,
  );
  expect(() => check({ pem: theirs + chain })).toThrow(refused);
});

it("refuses what is missing, unreadable, misnamed, out of date or of no known root", () => {
  const fault = (over: Parameters<typeof check>[0]) => {
    try {
      check(over);
      return "accepted";
    } catch (error) {
      return (error as { fault: string }).fault;
    }
  };
  expect(fault({ pem: " \n" })).toBe("chain-missing");
  expect(fault({ pem: "hello" })).toBe("chain-not-readable");
  expect(fault({ pem: chain.replace(/[A-Z]{3}/g, "AAA") })).toMatch(
    /^chain-not-readable$/,
  );
  expect(fault({ pem: leaf.repeat(7) })).toBe("chain-not-readable");
  const misnamed = authority.issue(signingRequest(key, HOST), ["x.example"]);
  expect(fault({ pem: misnamed + authority.intermediate })).toBe(
    "chain-wrong-name",
  );
  const later = new Date(Date.now() + 91 * DAY);
  expect(fault({ now: later })).toBe("chain-wrong-dates");
  expect(fault({ now: new Date(Date.now() - DAY) })).toBe("chain-wrong-dates");
  expect(fault({ pem: leaf })).toBe("chain-not-trusted");
  expect(fault({ roots: undefined })).toBe("chain-not-trusted");
});

it("distinguishes a missing chain file from a launcher that cannot be reached", async () => {
  const host = await createTestHost({
    tlsChainFile: join(tmpdir(), randomUUID()),
  });
  const control = createControlServer(host.launcher, () => {});
  const port = await control.listen(0, "127.0.0.1");
  const clock = createFakeClock();
  const report = Object.assign(vi.fn(), { takeCounts: () => ({}) });
  const stop = followChain({
    host: createHostClient(`http://127.0.0.1:${port}`),
    key,
    hostname: HOST,
    clock,
    report,
    use: vi.fn(),
  });
  try {
    await vi.waitFor(() => expect(report).toHaveBeenCalled());
    expect(report).toHaveBeenCalledWith("chain-missing");
    await control.close();
    await clock.advance(30_000);
    await vi.waitFor(() =>
      expect(report).toHaveBeenLastCalledWith("host-unreachable"),
    );
  } finally {
    stop();
    await control.close();
    await host.cleanup();
  }
});

it("waits for the first chain, and swaps in a renewed one without a restart", async () => {
  const clock = createFakeClock();
  const report = Object.assign(vi.fn(), { takeCounts: () => ({}) });
  let pem = "";
  let server: ReturnType<typeof createServer> | undefined;
  const used: Certificate[] = [];
  const stop = followChain({
    host: { tlsChain: async () => pem },
    key,
    hostname: HOST,
    roots: [authority.root],
    clock,
    report,
    use(certificate) {
      used.push(certificate);
      if (server) server.setSecureContext(certificate);
      else server = createServer(certificate, (_, res) => res.end("ok"));
    },
  });
  await clock.advance(60_000);
  expect(report.mock.calls).toEqual([["chain-missing"]]);
  expect(server).toBeUndefined();

  pem = chain;
  await clock.advance(30_000);
  expect(used).toHaveLength(1);
  await new Promise<void>((resolve) => server!.listen(0, "127.0.0.1", resolve));
  const { port } = server!.address() as AddressInfo;
  const serial = () =>
    new Promise<string>((resolve, reject) => {
      const socket = connect(
        { port, host: "127.0.0.1", servername: HOST, ca: authority.root },
        () => {
          resolve(socket.getPeerCertificate().serialNumber);
          socket.destroy();
        },
      );
      socket.on("error", reject);
    });
  const first = await serial();

  // Neither a bad chain nor silence takes away the one in use.
  pem = "broken";
  await clock.advance(3_600_000);
  expect(await serial()).toBe(first);
  pem =
    authority.issue(signingRequest(key, HOST), [HOST]) + authority.intermediate;
  await clock.advance(3_600_000);
  expect(used).toHaveLength(2);
  expect(await serial()).not.toBe(first);
  expect(report.mock.calls.flat()).toEqual([
    "chain-missing",
    "chain-loaded",
    "chain-not-readable",
    "chain-loaded",
  ]);
  stop();
  server!.close();
});

it("retries a silent certificate fetch and cancels its timer on shutdown", async () => {
  const clock = createFakeClock();
  let asked = 0;
  const use = vi.fn();
  const stop = followChain({
    clock,
    host: {
      tlsChain: async () =>
        ++asked === 1 ? new Promise<string>(() => {}) : chain,
    },
    key,
    hostname: HOST,
    roots: [authority.root],
    report: Object.assign(vi.fn(), { takeCounts: () => ({}) }),
    use,
  });
  await clock.advance(41000);
  expect(use).toHaveBeenCalledOnce();
  stop();
  expect(clock.pending()).toBe(0);
});
