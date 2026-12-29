import { afterEach, describe, expect, it, vi } from "vitest";
import type * as fsPromises from "node:fs/promises";
import type * as localState from "./mcp/local-state.js";
import { access, mkdtemp, readdir, rm } from "node:fs/promises";
import { dirname } from "node:path";
import { join } from "node:path";
import { tmpdir } from "node:os";
import type { Builder, GatewayClient } from "@opendatalabs/vana-sdk/node";
import { ServerConfigSchema } from "@opendatalabs/personal-server-ts-core/schemas";
import {
  buildWeb3SignedHeader,
  createTestWallet,
} from "@opendatalabs/personal-server-ts-core/test-utils";
import { createTestReplicaRoster } from "@opendatalabs/personal-server-ts-core/replication/writer-identity.test-utils";
import Database from "better-sqlite3";
import {
  startPersonalServer,
  type StartPersonalServerNodeOptions,
} from "./client.js";
import type { PersonalServerHandle } from "@opendatalabs/personal-server-ts-core/client";
import {
  enableReplicaTestIdentity,
  replicaTestAuthority,
} from "./storage/pdpp-replica-writer-identity.test-utils.js";
import {
  currentReplicaWriterIdentity,
  enableReplicaWriterIdentity,
} from "./storage/pdpp-replica-writer-identity.js";

// Holds one real MCP atomic write before its temp file is created.
// Unarmed, filesystem operations pass straight through.
const heldWrite = vi.hoisted(() => {
  const gate: {
    armed: boolean;
    target?: string;
    reached: Promise<void>;
    release: () => void;
    reachedNow: () => void;
    closeAwaited: Promise<void>;
    closeAwaitedNow: () => void;
    closeSettled: boolean;
    temporaryOpens: number;
    updateAfterClose?: (id: string) => Promise<unknown>;
  } = {
    armed: false,
    reached: Promise.resolve(),
    release: () => undefined,
    reachedNow: () => undefined,
    closeAwaited: Promise.resolve(),
    closeAwaitedNow: () => undefined,
    closeSettled: false,
    temporaryOpens: 0,
  };
  return gate;
});
// A pass-through around the real MCP state's close(). It runs the real drain
// and hands back a thenable that reports when a caller awaits it, so a test
// can tell a stop that waits for the drain from one that only calls it.
vi.mock("./mcp/local-state.js", async (importOriginal) => {
  const actual = await importOriginal<typeof localState>();
  return {
    ...actual,
    openLocalMcpState: async (
      ...args: Parameters<typeof actual.openLocalMcpState>
    ) => {
      const state = await actual.openLocalMcpState(...args);
      const close = state.close.bind(state);
      heldWrite.updateAfterClose = (id) =>
        state.connections.update(id, { lastUsedAt: new Date().toISOString() });
      state.close = () => {
        const drained = close();
        const settled = () => {
          heldWrite.closeSettled = true;
        };
        drained.then(settled, settled);
        return {
          then: (
            onFulfilled?: (value: void) => unknown,
            onRejected?: (reason: unknown) => unknown,
          ) => {
            heldWrite.closeAwaitedNow();
            return drained.then(onFulfilled, onRejected);
          },
        } as Promise<void>;
      };
      return state;
    },
  };
});
vi.mock("node:fs/promises", async (importOriginal) => {
  const actual = await importOriginal<typeof fsPromises>();
  return {
    ...actual,
    open: async (...args: Parameters<typeof actual.open>) => {
      const path = typeof args[0] === "string" ? args[0] : "";
      const temporary = /mcp-state\.json\.[a-f0-9]+\.tmp$/.test(path);
      if (temporary && heldWrite.armed) {
        heldWrite.armed = false;
        heldWrite.target = path.replace(/\.[a-f0-9]+\.tmp$/, "");
        const released = new Promise<void>((resolve) => {
          heldWrite.release = resolve;
        });
        heldWrite.reachedNow();
        await released;
      }
      if (temporary) heldWrite.temporaryOpens++;
      return actual.open(...args);
    },
  };
});

const ownerWallet = createTestWallet(8);
let cleanupFns: Array<() => Promise<void>> = [];

afterEach(async () => {
  await Promise.all(cleanupFns.map((cleanup) => cleanup()));
  cleanupFns = [];
});

function createGateway(overrides: Partial<GatewayClient> = {}): GatewayClient {
  return {
    isRegisteredBuilder: vi.fn().mockResolvedValue(false),
    getBuilder: vi.fn().mockResolvedValue(null),
    getGrant: vi.fn().mockResolvedValue(null),
    listGrantsByUser: vi.fn().mockResolvedValue([]),
    getSchemaForScope: vi.fn().mockResolvedValue({
      id: "0xschema1",
      ownerAddress: ownerWallet.address,
      name: "instagram.profile",
      definitionUrl: "https://ipfs.io/ipfs/QmTestSchema",
      scope: "instagram.profile",
      addedAt: "2026-05-08T00:00:00.000Z",
    }),
    getServer: vi.fn().mockResolvedValue(null),
    getFile: vi.fn().mockResolvedValue(null),
    listFilesSince: vi.fn().mockResolvedValue({ files: [], cursor: null }),
    getSchema: vi.fn().mockResolvedValue(null),
    registerServer: vi.fn().mockResolvedValue({
      alreadyRegistered: false,
      serverId: "server-1",
    }),
    registerFile: vi.fn().mockResolvedValue({ fileId: "file-1" }),
    createGrant: vi.fn().mockResolvedValue({ grantId: "grant-1" }),
    revokeGrant: vi.fn().mockResolvedValue(undefined),
    ...overrides,
  };
}

async function createOwnerSignature(): Promise<`0x${string}`> {
  return ownerWallet.signMessage("vana-master-key-v1");
}

async function startTestServer(
  gateway = createGateway(),
  declareUnswitched = true,
  options: Partial<StartPersonalServerNodeOptions> = {},
) {
  const rootPath = await mkdtemp(join(tmpdir(), "ps-client-"));
  const config = ServerConfigSchema.parse({
    gateway: { url: "https://gateway.test" },
    logging: { level: "fatal", pretty: false },
    devUi: { enabled: false },
    sync: { enabled: false, lastProcessedTimestamp: null },
    tunnel: { enabled: false },
  });
  // The listener binds port 0 once; every URL below derives from its address.
  const ps = await startPersonalServer({
    rootPath,
    config,
    port: 0,
    ownerSignature: await createOwnerSignature(),
    gatewayClient: gateway,
    localApproval: false,
    startBackgroundServices: false,
    ...options,
  });
  const port = await boundPort(ps);
  cleanupFns.push(async () => {
    await ps.stop();
    await rm(rootPath, { recursive: true, force: true });
  });
  if (declareUnswitched) await declareOff(ps);
  return { ps, gateway, port, rootPath };
}

async function boundPort(ps: PersonalServerHandle): Promise<number> {
  return Number(new URL((await ps.info()).urls.local).port);
}

/** The Account's explicit Off for this server's owner, as a host forwards it. */
async function declareOff(ps: PersonalServerHandle) {
  const owner = (await ps.info()).ownerAddress;
  if (!owner) throw new Error("the test server has no owner");
  await ps.submitAccountModeEvidence?.({
    owner,
    state: "off",
  });
}

describe("startPersonalServer node handle", () => {
  it("starts on port 0 and derives its URLs from the bound address", async () => {
    const { ps, port } = await startTestServer();
    expect(Number.isInteger(port)).toBe(true);
    expect(port).toBeGreaterThan(0);
    expect(port).toBeLessThanOrEqual(65535);
    const info = await ps.ready();
    expect(info.status).toBe("ready");
    expect(info.urls).toMatchObject({
      local: `http://127.0.0.1:${port}`,
      apiOrigin: `http://localhost:${port}`,
      registration: `http://localhost:${port}`,
    });
    const registration = await ps.prepareRegistration();
    expect(registration.candidate.serverUrl).toBe(info.urls.registration);
    const health = await fetch(`${info.urls.local}/health`);
    expect(health.status).toBe(200);
    await health.json();
    const handledHealth = await ps.fetch("/health");
    expect(handledHealth.status).toBe(200);
    await handledHealth.json();

    const stopped = ps.stop();
    expect(ps.stop()).toBe(stopped);
    await stopped;
    await expect(ps.stop()).resolves.toBeUndefined();
    await expect(ps.info()).resolves.toMatchObject({ status: "stopped" });
  });

  it.each([-1, 1.5, 65536, Number.NaN, Number.POSITIVE_INFINITY])(
    "rejects port %s, which cannot yield a concrete URL",
    async (port) => {
      await expect(startPersonalServer({ port })).rejects.toThrow(
        "port must be an integer from 0 to 65535",
      );
    },
  );

  it.each([
    "x".repeat(201),
    "review\nthere",
    "review\u0000there",
    "\treview",
    "review\u0085there",
  ])(
    "rejects an invalid review hint at startup: %j",
    async (mcpScopeRequestReviewHint) => {
      await expect(
        startPersonalServer({ mcpScopeRequestReviewHint }),
      ).rejects.toThrow(
        /mcpScopeRequestReviewHint must (?:be at most 200 characters|not contain control characters)/,
      );
    },
  );

  it.each([
    undefined,
    "   ",
    "  In Vana, open Settings → Server and choose Review next to this client.  ",
    "x".repeat(200),
  ])(
    "carries the normalized review hint from startup to MCP: %j",
    async (hint) => {
      const { ps, port } = await startTestServer(createGateway(), true, {
        mcpScopeRequestReviewHint: hint,
        mcpScopeRequestApprovalUrl: () => "vana://approve",
      });
      const ownerPost = async (path: string, body: unknown) => {
        const bytes = new TextEncoder().encode(JSON.stringify(body));
        const auth = await buildWeb3SignedHeader({
          wallet: ownerWallet,
          aud: `http://localhost:${port}`,
          method: "POST",
          uri: path,
          body: bytes,
        });
        return ps.fetch(path, {
          method: "POST",
          headers: { Authorization: auth, "Content-Type": "application/json" },
          body: bytes,
        });
      };
      const created = await ownerPost("/v1/mcp/connections", {
        displayName: "Test client",
      });
      expect(created.status).toBe(201);
      const { connectionId, connectionToken } = await created.json();
      const approved = await ownerPost(
        `/v1/mcp/connections/${connectionId}/approve`,
        {
          grants: [{ grantId: "grant-1", scopes: ["instagram.profile"] }],
        },
      );
      expect(approved.status).toBe(200);
      const response = await ps.fetch(`/mcp/${connectionToken}`, {
        method: "POST",
        headers: {
          Accept: "application/json, text/event-stream",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: {
            name: "request_scope_access",
            arguments: { scopes: ["chatgpt.conversations"] },
          },
        }),
      });
      expect(response.status).toBe(200);
      const { result } = await response.json();
      const body = JSON.parse(result.content[0].text);
      const original =
        "Show the user this link to review the request: vana://approve . Ask them to approve or decline it there and to tell you when they are done, then call list_granted_scopes to see what was granted. Access remains unchanged until the owner approves.";
      expect(body.requestRecorded).toBe(true);
      expect(body.nextAction).toBe(
        original + (hint?.trim() ? ` ${hint.trim()}` : ""),
      );
    },
  );

  it("passes mcpGrantTtlSeconds to the server and rejects a bad one at startup", async () => {
    const rootPath = await mkdtemp(join(tmpdir(), "ps-client-"));
    cleanupFns.push(() => rm(rootPath, { recursive: true, force: true }));
    const config = ServerConfigSchema.parse({
      logging: { level: "fatal", pretty: false },
      devUi: { enabled: false },
      sync: { enabled: false, lastProcessedTimestamp: null },
      tunnel: { enabled: false },
    });
    await expect(
      startPersonalServer({
        config,
        port: 0,
        rootPath,
        ownerSignature: await createOwnerSignature(),
        gatewayClient: createGateway(),
        localApproval: false,
        startBackgroundServices: false,
        mcpGrantTtlSeconds: -1,
      }),
    ).rejects.toThrow(/mcpGrantTtlSeconds/);
  });

  it("starts, reports identity, and prepares registration", async () => {
    const { ps, port } = await startTestServer();

    const info = await ps.ready();
    expect(info).toMatchObject({
      kind: "node",
      status: "ready",
      ownerAddress: ownerWallet.address,
      urls: {
        local: `http://127.0.0.1:${port}`,
        apiOrigin: `http://localhost:${port}`,
        registration: `http://localhost:${port}`,
        loopback: null,
      },
    });
    expect(info.server?.address).toMatch(/^0x[0-9a-fA-F]{40}$/);
    expect(info.server?.publicKey).toMatch(/^0x04/);

    // The main port is what the tunnel forwards, so a request there gets no
    // owner, also when it claims to be local.
    for (const headers of [{}, { "x-forwarded-for": "127.0.0.1" }]) {
      const response = await fetch(`${info.urls.local}/health`, { headers });
      const health = await response.text();
      expect(JSON.parse(health).registration).toMatchObject({
        serverAddress: info.server?.address,
        registered: false,
      });
      expect(health.toLowerCase()).not.toContain(
        ownerWallet.address.toLowerCase(),
      );
    }

    const registration = await ps.prepareRegistration();
    expect(registration.candidate).toMatchObject({
      ownerAddress: ownerWallet.address,
      serverAddress: info.server?.address,
      publicKey: info.server?.publicKey,
      serverUrl: `http://localhost:${port}`,
    });
  });

  it("refuses to prepare a registration when no Gateway is set", async () => {
    const { ps } = await startTestServer(undefined, true, {
      config: ServerConfigSchema.parse({
        logging: { level: "fatal", pretty: false },
        devUi: { enabled: false },
        tunnel: { enabled: false },
      }),
    });

    await expect(ps.prepareRegistration()).rejects.toThrow(
      "Set gateway.url and gateway.chainId",
    );
  });

  it("submits registration through the configured gateway", async () => {
    const gateway = createGateway();
    const { ps } = await startTestServer(gateway);
    const registration = await ps.prepareRegistration();

    await expect(
      ps.submitRegistration({ signature: "0xregistration" }),
    ).resolves.toEqual({ alreadyRegistered: false, serverId: "server-1" });
    expect(gateway.registerServer).toHaveBeenCalledWith({
      ...registration.candidate,
      signature: "0xregistration",
    });
  });

  it("submits the exact prepared registration request when a public server URL is provided", async () => {
    const gateway = createGateway();
    const { ps, port } = await startTestServer(gateway);
    const registration = await ps.prepareRegistration({
      serverUrl: "https://node-public.example",
    });

    await expect(
      ps.submitRegistration({
        request: registration,
        signature: "0xregistration",
      }),
    ).resolves.toEqual({ alreadyRegistered: false, serverId: "server-1" });
    expect(registration.candidate.serverUrl).toBe(
      "https://node-public.example",
    );
    expect(registration.candidate.serverUrl).not.toBe(
      `http://localhost:${port}`,
    );
    expect(gateway.registerServer).toHaveBeenCalledWith({
      ...registration.candidate,
      signature: "0xregistration",
    });
  });

  it("submits the most recently prepared registration request when no request is passed", async () => {
    const gateway = createGateway();
    const { ps } = await startTestServer(gateway);
    const registration = await ps.prepareRegistration({
      serverUrl: "https://node-public.example",
    });

    await expect(
      ps.submitRegistration({ signature: "0xregistration" }),
    ).resolves.toEqual({ alreadyRegistered: false, serverId: "server-1" });
    expect(gateway.registerServer).toHaveBeenCalledWith({
      ...registration.candidate,
      signature: "0xregistration",
    });
  });

  it("posts data through the public handle", async () => {
    const { ps } = await startTestServer();

    await expect(
      ps.postData(
        "instagram.profile",
        { username: "vana_debug" },
        { signMessage: ownerWallet.signMessage },
      ),
    ).resolves.toMatchObject({
      scope: "instagram.profile",
      status: "stored",
    });
  });

  // UNKNOWN_AS_OFF, NEVER_SEEN_OWNER_ADMITS
  it("refuses a legacy write with a retryable 503 until the host forwards the Account's answer", async () => {
    const { ps } = await startTestServer(createGateway(), false);
    const write = () =>
      ps.postData(
        "instagram.profile",
        { username: "vana_debug" },
        { signMessage: ownerWallet.signMessage },
      );

    await expect(write()).rejects.toMatchObject({ status: 503 });
    await declareOff(ps);
    await expect(write()).resolves.toMatchObject({ status: "stored" });
  });

  it("exposes typed data and sync helpers through the public handle", async () => {
    const { ps } = await startTestServer();
    const auth = { signMessage: ownerWallet.signMessage };

    await ps.postData("instagram.profile", { username: "vana_debug" }, auth);

    await expect(ps.listData({ auth, limit: 10 })).resolves.toMatchObject({
      scopes: [{ scope: "instagram.profile" }],
    });
    await expect(
      ps.listVersions("instagram.profile", { auth, limit: 1 }),
    ).resolves.toMatchObject({
      scope: "instagram.profile",
      versions: [{ fileId: null }],
    });
    await expect(
      ps.readData("instagram.profile", { auth }),
    ).resolves.toMatchObject({
      scope: "instagram.profile",
      data: { username: "vana_debug" },
    });
    await expect(ps.syncStatus({ auth })).resolves.toMatchObject({
      enabled: false,
      running: false,
    });
    await expect(ps.syncNow({ auth })).resolves.toMatchObject({
      status: "disabled",
    });
  });

  it("exposes grant helpers through the public handle", async () => {
    const builderAddress = createTestWallet(9).address;
    const grantId =
      "0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef";
    const gateway = createGateway({
      getBuilder: vi.fn().mockResolvedValue({
        id: `0x${"bb".repeat(32)}`,
        ownerAddress: "0xOwner",
        granteeAddress: builderAddress,
        publicKey: "0x04key",
        appUrl: "https://app.example.com",
        addedAt: "2026-01-21T10:00:00.000Z",
      } satisfies Builder),
      createGrant: vi.fn().mockResolvedValue({ grantId }),
      listGrantsByUser: vi.fn().mockResolvedValue([
        {
          id: grantId,
          grantorAddress: ownerWallet.address,
          granteeId: `0x${"bb".repeat(32)}`,
          scopes: ["instagram.*"],
          status: "confirmed",
          addedAt: "2026-01-21T10:00:00.000Z",
          expiresAt: null,
          expired: false,
          revokedAt: null,
          revocationSignature: null,
          paymentStatus: "paid",
          paidAt: "2026-01-21T10:00:05.000Z",
          paidBy: ownerWallet.address,
          grantVersion: "1",
          settleTxHash: null,
          settleSubmittedAt: null,
          revocationTxHash: null,
          revocationSubmittedAt: null,
          fee: {
            asset: "0x0000000000000000000000000000000000000000",
            registrationFee: "0",
            dataAccessFee: "0",
            totalDue: "0",
          },
        },
      ]),
      // revokeGrantContract reads the live grantVersion before signing.
      getGrant: vi.fn().mockResolvedValue({
        id: grantId,
        grantorAddress: ownerWallet.address,
        granteeId: `0x${"bb".repeat(32)}`,
        scopes: ["instagram.*"],
        status: "confirmed",
        addedAt: "2026-01-21T10:00:00.000Z",
        expiresAt: null,
        expired: false,
        revokedAt: null,
        revocationSignature: null,
        paymentStatus: "paid",
        paidAt: "2026-01-21T10:00:05.000Z",
        paidBy: ownerWallet.address,
        grantVersion: "1",
        settleTxHash: null,
        settleSubmittedAt: null,
        revocationTxHash: null,
        revocationSubmittedAt: null,
        fee: {
          asset: "0x0000000000000000000000000000000000000000",
          registrationFee: "0",
          dataAccessFee: "0",
          totalDue: "0",
        },
      }),
    });
    const { ps } = await startTestServer(gateway);
    const auth = { signMessage: ownerWallet.signMessage };

    await expect(
      ps.createGrant({
        auth,
        granteeAddress: builderAddress,
        scopes: ["instagram.*"],
      }),
    ).resolves.toEqual({ grantId });
    await expect(ps.listGrants({ auth })).resolves.toMatchObject({
      grants: [{ id: grantId }],
    });
    await expect(ps.revokeGrant(grantId, { auth })).resolves.toEqual({
      status: "revoked",
      grantId,
    });
    expect(gateway.revokeGrant).toHaveBeenCalledWith(
      expect.objectContaining({
        grantorAddress: ownerWallet.address,
        grantId,
      }),
    );
  });

  it("preserves Request method and body when fetch applies init overrides", async () => {
    const { ps, port } = await startTestServer();
    const origin = `http://localhost:${port}`;
    const body = new TextEncoder().encode(
      JSON.stringify({ username: "vana_debug" }),
    );
    const auth = await buildWeb3SignedHeader({
      wallet: ownerWallet,
      aud: origin,
      method: "POST",
      uri: "/v1/data/instagram.profile",
      body,
    });

    const response = await ps.fetch(
      new Request("https://ignored.example/v1/data/instagram.profile", {
        method: "POST",
        body,
      }),
      {
        headers: {
          Authorization: auth,
          "Content-Type": "application/json",
        },
      },
    );

    expect(response.status).toBe(201);
    await expect(response.json()).resolves.toMatchObject({
      scope: "instagram.profile",
    });
  });

  it("reports the replication door at ready, and a refused boot is still ready", async () => {
    const rootPath = await mkdtemp(join(tmpdir(), "ps-client-"));
    cleanupFns.push(() => rm(rootPath, { recursive: true, force: true }));
    const boot = async (enabled: boolean) => {
      const ps = await startPersonalServer({
        rootPath,
        port: 0,
        config: ServerConfigSchema.parse({
          logging: { level: "fatal", pretty: false },
          devUi: { enabled: false },
          sync: { enabled: false, lastProcessedTimestamp: null },
          tunnel: { enabled: false },
          replication: { enabled },
        }),
        ownerSignature: await createOwnerSignature(),
        gatewayClient: createGateway(),
        localApproval: false,
        startBackgroundServices: false,
      });
      try {
        await expect(ps.ready()).resolves.toMatchObject({ status: "ready" });
        const port = await boundPort(ps);
        expect((await fetch(`http://127.0.0.1:${port}/health`)).status).toBe(
          200,
        );
        return ps.replication?.status();
      } finally {
        await ps.stop();
      }
    };

    expect(await boot(false)).toEqual({ state: "never" });
    expect(await boot(true)).toEqual({ state: "on" });
    expect(await boot(true)).toEqual({ state: "on" });
    expect(await boot(false)).toEqual({ state: "off" });
    expect(await boot(true)).toEqual({
      state: "refused",
      refusal: "reenable_refused",
    });
  }, 30_000);

  it("rotates the writer identity at boot only when the host asks and replication runs", async () => {
    const rootPath = await mkdtemp(join(tmpdir(), "ps-client-"));
    cleanupFns.push(() => rm(rootPath, { recursive: true, force: true }));
    const boot = async (enabled: boolean, rotate?: boolean) => {
      const ps = await startPersonalServer({
        rootPath,
        port: 0,
        config: ServerConfigSchema.parse({
          logging: { level: "fatal", pretty: false },
          devUi: { enabled: false },
          sync: { enabled: false, lastProcessedTimestamp: null },
          tunnel: { enabled: false },
          replication: { enabled },
        }),
        ownerSignature: await createOwnerSignature(),
        gatewayClient: createGateway(),
        localApproval: false,
        startBackgroundServices: false,
        ...(rotate !== undefined && { rotateReplicaWriterIdentity: rotate }),
      });
      try {
        return ps.replication?.writerRotation?.();
      } finally {
        await ps.stop();
      }
    };
    const identities = () => {
      const db = new Database(join(rootPath, "index.db"));
      try {
        const rows = db
          .prepare("SELECT COUNT(*) AS n FROM pdpp_replica_writer_identity")
          .get() as { n: number };
        return { rows: rows.n, current: currentReplicaWriterIdentity(db) };
      } finally {
        db.close();
      }
    };

    // First enable: no identity yet, so a rotation request has nothing to do.
    expect(await boot(true, true)).toBe("no_identity");
    expect(identities().rows).toBe(0);

    // The worker's first enable establishes the identity.
    const db = new Database(join(rootPath, "index.db"));
    const original = enableReplicaTestIdentity(db, {
      owner: ownerWallet.address.toLowerCase(),
      roster: createTestReplicaRoster(),
      authority: replicaTestAuthority(createTestReplicaRoster()),
    });
    db.close();

    // A normal restart keeps it.
    expect(await boot(true)).toBe("not_requested");
    expect(await boot(true, false)).toBe("not_requested");
    expect(identities().current).toEqual(original);

    // A host that suspects a copy: same registration, new nonce.
    expect(await boot(true, true)).toBe("rotated");
    const rotated = identities().current!;
    expect(rotated.incarnation).toBe(original.incarnation + 1);
    expect(rotated.seed).toEqual({
      ...original.seed,
      writerNonce: rotated.seed.writerNonce,
    });
    expect(rotated.seed.writerNonce).not.toBe(original.seed.writerNonce);
    expect(rotated.transportWriter).not.toBe(original.transportWriter);
    expect(rotated.operationWriter).not.toBe(original.operationWriter);

    // The runtime's first step after that boot reads the same registration
    // from the roster and keeps the rotated identity.
    const stepDb = new Database(join(rootPath, "index.db"));
    try {
      const { owner, server, serverId } = original.seed;
      await expect(
        enableReplicaWriterIdentity({
          db: stepDb,
          owner,
          server,
          roster: {
            server: async () => ({ owner, id: serverId, revokedAt: null }),
          },
        }),
      ).resolves.toEqual({ tag: "ready", identity: rotated });
    } finally {
      stepDb.close();
    }

    // Flag off, then a refused re-enable: nothing to rotate, nothing written.
    expect(await boot(false, true)).toBe("replication_off");
    expect(await boot(true, true)).toBe("replication_off");
    expect(identities()).toEqual({ rows: 2, current: rotated });
  }, 30_000);

  it("shares one stop promise across concurrent and repeated calls", async () => {
    const { ps } = await startTestServer();
    const first = ps.stop();
    expect(ps.stop()).toBe(first);
    await first;
    expect(ps.stop()).toBe(first);
  });

  it("stop waits for an MCP lastUsedAt write before its temp file is created", async () => {
    const { ps, port, rootPath } = await startTestServer();
    const ownerPost = async (path: string, body: unknown) => {
      const bytes = new TextEncoder().encode(JSON.stringify(body));
      const auth = await buildWeb3SignedHeader({
        wallet: ownerWallet,
        aud: `http://localhost:${port}`,
        method: "POST",
        uri: path,
        body: bytes,
      });
      return ps.fetch(path, {
        method: "POST",
        headers: { Authorization: auth, "Content-Type": "application/json" },
        body: bytes,
      });
    };
    const created = await ownerPost("/v1/mcp/connections", {
      displayName: "Test client",
    });
    const { connectionId, connectionToken } = await created.json();
    const approved = await ownerPost(
      `/v1/mcp/connections/${connectionId}/approve`,
      { grants: [{ grantId: "grant-1", scopes: ["instagram.profile"] }] },
    );
    expect(approved.status).toBe(200);

    // The next state write is the request's lastUsedAt update.
    heldWrite.reached = new Promise<void>((resolve) => {
      heldWrite.reachedNow = resolve;
    });
    heldWrite.closeAwaited = new Promise<void>((resolve) => {
      heldWrite.closeAwaitedNow = resolve;
    });
    heldWrite.closeSettled = false;
    const opensBefore = heldWrite.temporaryOpens;
    heldWrite.armed = true;
    let stopping: Promise<void> | undefined;
    try {
      const response = await ps.fetch(`/mcp/${connectionToken}`, {
        method: "POST",
        headers: {
          Accept: "application/json, text/event-stream",
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      });
      expect(response.status).toBe(200);
      await heldWrite.reached;
      const directory = dirname(heldWrite.target ?? "");
      expect(heldWrite.temporaryOpens).toBe(opensBefore);
      expect(
        (await readdir(directory)).filter((name) => name.endsWith(".tmp")),
      ).toEqual([]);

      stopping = ps.stop();
      // Stop awaits the MCP state's drain while the write is still held. A
      // stop that dropped the drain's promise would settle without awaiting it.
      const first = await Promise.race([
        heldWrite.closeAwaited.then(() => "awaited"),
        stopping.then(() => "stop"),
      ]);
      expect(first).toBe("awaited");
      expect(heldWrite.closeSettled).toBe(false);
      expect(ps.stop()).toBe(stopping);
      expect(heldWrite.temporaryOpens).toBe(opensBefore);

      expect(heldWrite.updateAfterClose).toBeTypeOf("function");
      await expect(heldWrite.updateAfterClose!(connectionId)).rejects.toThrow(
        "MCP state is closed",
      );
      heldWrite.release();
      await stopping;
      expect(heldWrite.closeSettled).toBe(true);
      await expect(heldWrite.updateAfterClose!(connectionId)).rejects.toThrow(
        "MCP state is closed",
      );
      // The write landed before stop resolved, and no temp file is left.
      const after = await readdir(directory);
      expect(after).toContain("mcp-state.json");
      expect(after.filter((name) => name.endsWith(".tmp"))).toEqual([]);
      expect(heldWrite.temporaryOpens).toBe(opensBefore + 1);
      await rm(rootPath, { recursive: true, force: true });
      await ps.stop();
      expect(heldWrite.temporaryOpens).toBe(opensBefore + 1);
      await expect(access(rootPath)).rejects.toMatchObject({ code: "ENOENT" });
    } finally {
      heldWrite.armed = false;
      heldWrite.release();
      await stopping;
    }
  }, 30_000);

  it("treats a throwing status observer as non-fatal and still cleans up on stop", async () => {
    const seen: string[] = [];
    heldWrite.closeSettled = false;
    const { ps, port } = await startTestServer(createGateway(), true, {
      onStatus: (status) => {
        seen.push(status);
        throw new Error(`observer failed at ${status}`);
      },
    });
    // The throw at "ready" did not abort startup: the handle works.
    expect(seen).toContain("ready");
    expect((await fetch(`http://127.0.0.1:${port}/health`)).status).toBe(200);

    await ps.stop();
    // The throw at "stopped" did not skip cleanup: the listener is closed and
    // the MCP state's drain ran to completion.
    expect(seen).toContain("stopped");
    expect(heldWrite.closeSettled).toBe(true);
    await expect(fetch(`http://127.0.0.1:${port}/health`)).rejects.toThrow();
  });

  it("stops idempotently", async () => {
    const { ps } = await startTestServer();

    await ps.stop();
    await ps.stop();

    await expect(ps.info()).resolves.toMatchObject({ status: "stopped" });
  });
});
