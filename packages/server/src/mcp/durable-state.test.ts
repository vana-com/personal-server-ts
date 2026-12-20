import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createCipheriv, randomBytes } from "node:crypto";
import { afterEach, describe, expect, it } from "vitest";
import {
  approveMcpOAuthAuthorization,
  createMcpConnection,
  createMcpOAuthAuthorization,
  MAX_MCP_OAUTH_CLIENTS,
} from "@opendatalabs/personal-server-ts-core/mcp";
import {
  openMcpDurableState,
  McpStateRequiredError,
  McpStateRequirement,
} from "./durable-state.js";

const OWNER = "0x1111111111111111111111111111111111111111";
const directories: string[] = [];

afterEach(async () => {
  await Promise.all(
    directories
      .splice(0)
      .map((path) => rm(path, { recursive: true, force: true })),
  );
});

describe("MCP durable state", () => {
  it("keeps one pending OAuth connection under concurrent registration and preserves approval", async () => {
    const directory = await mkdtemp(join(tmpdir(), "mcp-oauth-replace-"));
    directories.push(directory);
    const state = await openMcpDurableState({
      path: join(directory, "state.sealed"),
      key: randomBytes(32),
    });
    const authorize = () =>
      createMcpOAuthAuthorization(
        {
          clientId: "same-client",
          redirectUri: "https://claude.ai/api/mcp/auth_callback",
          codeChallenge: "challenge",
          codeChallengeMethod: "S256",
        },
        {
          connectionStore: state.connections,
          authorizationStore: state.authorizations,
          publicOrigin: "https://mcp.example.test",
        },
      );

    const registrations = await Promise.all(
      Array.from({ length: 100 }, authorize),
    );
    const connections = await state.connections.list();
    expect(
      connections.filter(
        (connection) =>
          connection.clientId === "same-client" &&
          connection.status === "pending",
      ),
    ).toHaveLength(1);

    const pendingConnection = connections.find(
      (connection) =>
        connection.clientId === "same-client" &&
        connection.status === "pending",
    );
    const pendingAuthorization = (
      await Promise.all(
        registrations.map(({ authorizationId }) =>
          state.authorizations.getById(authorizationId),
        ),
      )
    ).find(
      (authorization) =>
        authorization?.connectionId === pendingConnection?.id &&
        authorization.status === "pending",
    );
    expect(pendingAuthorization).toBeDefined();
    await approveMcpOAuthAuthorization(
      {
        authorizationId: pendingAuthorization!.id,
        grants: [{ grantId: "grant-1", scopes: ["chatgpt.history"] }],
      },
      {
        connectionStore: state.connections,
        authorizationStore: state.authorizations,
      },
    );

    await authorize();
    expect(
      await state.connections.getById(pendingAuthorization!.connectionId),
    ).toMatchObject({ status: "approved" });
    expect(
      (await state.connections.list()).filter(
        (connection) =>
          connection.clientId === "same-client" &&
          connection.status === "pending",
      ),
    ).toHaveLength(1);
  });

  it("restores an approved connection and owner after restart without plaintext grantee material on disk", async () => {
    const directory = await mkdtemp(join(tmpdir(), "mcp-durable-"));
    directories.push(directory);
    const path = join(directory, "state.sealed");
    const key = randomBytes(32);
    const state = await openMcpDurableState({ path, key });
    const created = await createMcpConnection(
      { displayName: "Claude demo" },
      {
        store: state.connections,
        publicOrigin: "https://mcp-dev.vana.org",
      },
    );
    await state.bindOwner(created.connectionId, {
      owner: OWNER,
      chainId: 14800,
    });
    await state.connections.update(created.connectionId, {
      status: "approved",
      grants: [{ grantId: "0xabc", scopes: ["spotify.profile"] }],
    });
    const before = await state.connections.getById(created.connectionId);
    const stored = await readFile(path, "utf8");
    expect(stored).not.toContain("Claude demo");
    expect(stored).not.toContain(OWNER);
    expect(stored).not.toContain(
      JSON.stringify(before?.encryptedGranteePrivateKey),
    );
    const reopened = await openMcpDurableState({ path, key });
    expect(await reopened.connections.getById(created.connectionId)).toEqual(
      before,
    );
    expect(await reopened.getOwner(created.connectionId)).toEqual({
      owner: OWNER,
      chainId: 14800,
    });
    await reopened.connections.update(created.connectionId, {
      status: "revoked",
    });
    const restarted = await openMcpDurableState({ path, key });
    expect(
      await restarted.connections.getByTokenHash(before!.tokenHash),
    ).toBeNull();
  });
});

describe("MCP_STATE_REQUIRED", () => {
  it("fails closed instead of starting fresh when the sealed file is missing", async () => {
    const directory = await mkdtemp(join(tmpdir(), "mcp-state-required-"));
    directories.push(directory);
    const path = join(directory, "missing.sealed");
    await expect(
      openMcpDurableState({
        path,
        key: randomBytes(32),
        requirement: McpStateRequirement.Required,
      }),
    ).rejects.toThrow(McpStateRequiredError);
  });

  it("loads normally when the sealed file is present", async () => {
    const directory = await mkdtemp(join(tmpdir(), "mcp-state-required-"));
    directories.push(directory);
    const path = join(directory, "state.sealed");
    const key = randomBytes(32);
    const seeded = await openMcpDurableState({ path, key });
    const { connectionId } = await createMcpConnection(
      { displayName: "Claude" },
      { store: seeded.connections, publicOrigin: "https://mcp.example" },
    );
    const reopened = await openMcpDurableState({
      path,
      key,
      requirement: McpStateRequirement.Required,
    });
    expect(await reopened.connections.getById(connectionId)).toMatchObject({
      id: connectionId,
    });
  });

  it("refuses an unsupported envelope version even when a missing file would be allowed", async () => {
    const directory = await mkdtemp(join(tmpdir(), "mcp-state-version-"));
    directories.push(directory);
    const path = join(directory, "future.sealed");
    const contents = JSON.stringify({ v: 999 });
    await writeFile(path, contents);

    await expect(
      openMcpDurableState({ path, key: randomBytes(32) }),
    ).rejects.toThrow("Unsupported MCP state version");
    expect(await readFile(path, "utf8")).toBe(contents);
  });

  it("reports required-state failure while retaining the version rejection as the cause", async () => {
    const directory = await mkdtemp(join(tmpdir(), "mcp-state-version-"));
    directories.push(directory);
    const path = join(directory, "future.sealed");
    await writeFile(path, JSON.stringify({ v: 999 }));

    await expect(
      openMcpDurableState({
        path,
        key: randomBytes(32),
        requirement: McpStateRequirement.Required,
      }),
    ).rejects.toMatchObject({
      name: "McpStateRequiredError",
      cause: { message: "Unsupported MCP state version" },
    });
  });

  it("still starts fresh on a missing file when unset, unchanged from today", async () => {
    const directory = await mkdtemp(join(tmpdir(), "mcp-state-required-"));
    directories.push(directory);
    const path = join(directory, "missing.sealed");
    const state = await openMcpDurableState({ path, key: randomBytes(32) });
    expect(await state.connections.list()).toEqual([]);
  });
});

describe("MCP OAuth clients", () => {
  /** Seals `state` the way a server from before client records wrote it. */
  async function sealLegacyState(
    path: string,
    key: Buffer,
    state: object,
  ): Promise<void> {
    const iv = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", key, iv);
    cipher.setAAD(Buffer.from("vana.mcp.tee-state.v1"));
    const ciphertext = Buffer.concat([
      cipher.update(JSON.stringify(state)),
      cipher.final(),
    ]);
    await writeFile(
      path,
      JSON.stringify({
        v: 1,
        iv: iv.toString("base64"),
        tag: cipher.getAuthTag().toString("base64"),
        ciphertext: ciphertext.toString("base64"),
      }),
    );
  }

  const client = {
    clientId: "mcp-client-1",
    clientName: "Maple AI",
    clientUri: "https://trymaple.ai/",
    createdAt: "2026-10-23T00:00:00.000Z",
  };

  it("keeps a registered client across a restart", async () => {
    const directory = await mkdtemp(join(tmpdir(), "mcp-clients-"));
    directories.push(directory);
    const path = join(directory, "state.sealed");
    const key = randomBytes(32);

    await (await openMcpDurableState({ path, key })).clients.create(client);
    const reopened = await openMcpDurableState({ path, key });

    expect(await reopened.clients.getById(client.clientId)).toEqual(client);
  });

  it("opens a file sealed before clients were kept, connections intact", async () => {
    const directory = await mkdtemp(join(tmpdir(), "mcp-clients-legacy-"));
    directories.push(directory);
    const path = join(directory, "state.sealed");
    const key = randomBytes(32);
    const connection = { id: "connection-1", status: "approved" };
    await sealLegacyState(path, key, {
      connections: { [connection.id]: connection },
      authorizations: {},
      owners: {},
      identities: {},
    });

    const state = await openMcpDurableState({ path, key });

    expect(await state.connections.getById(connection.id)).toEqual(connection);
    expect(await state.clients.getById(client.clientId)).toBeNull();
    await state.clients.create(client);
    expect(await state.clients.getById(client.clientId)).toEqual(client);
  });

  it("persists at most the newest MAX_MCP_OAUTH_CLIENTS clients", async () => {
    const directory = await mkdtemp(join(tmpdir(), "mcp-clients-cap-"));
    directories.push(directory);
    const path = join(directory, "state.sealed");
    const key = randomBytes(32);
    const base = Date.parse(client.createdAt);
    const nth = (i: number) => ({
      clientId: `mcp-client-${i}`,
      createdAt: new Date(base + i).toISOString(),
    });
    // A full store, sealed directly: one encrypted write per client is slow.
    const full = Array.from({ length: MAX_MCP_OAUTH_CLIENTS }, (_, i) =>
      nth(i),
    );
    await sealLegacyState(path, key, {
      connections: {},
      authorizations: {},
      clients: Object.fromEntries(full.map((c) => [c.clientId, c])),
      owners: {},
      identities: {},
    });

    const state = await openMcpDurableState({ path, key });
    await state.clients.create(nth(MAX_MCP_OAUTH_CLIENTS));
    const reopened = await openMcpDurableState({ path, key });

    expect(await reopened.clients.getById(nth(0).clientId)).toBeNull();
    expect(await reopened.clients.getById(nth(1).clientId)).toEqual(nth(1));
    const last = nth(MAX_MCP_OAUTH_CLIENTS);
    expect(await reopened.clients.getById(last.clientId)).toEqual(last);
  });
});
