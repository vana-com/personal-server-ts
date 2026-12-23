import { describe, it, expect } from "vitest";
import { join } from "node:path";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import {
  DEFAULTS,
  ServerConfigSchema,
  SUPERSEDED_INFERENCE_MODELS,
  withCurrentInferenceModel,
} from "./server-config.js";
import {
  DEFAULT_INFERENCE_BASE_URL,
  DEFAULT_INFERENCE_MODEL,
} from "../derivatives/inference.js";
import { loadConfig, saveConfig } from "../../../server/src/config/loader.js";

async function withTempDir(fn: (dir: string) => Promise<void>): Promise<void> {
  const dir = await mkdtemp(join(process.cwd(), ".server-config-test-"));
  try {
    await fn(dir);
  } finally {
    await rm(dir, { recursive: true });
  }
}

describe("ServerConfigSchema — streamSync.retireLegacy", () => {
  it("retire-legacy-default-off", () => {
    expect(DEFAULTS.streamSync.retireLegacy).toBe(false);
    expect(ServerConfigSchema.parse({ streamSync: {} }).streamSync).toEqual({
      retireLegacy: false,
      progressiveFirstLoad: false,
      changeProbeMs: 5_000,
      changePush: true,
    });
  });

  it("retire-legacy-explicit-true-only", () => {
    expect(
      ServerConfigSchema.parse({ streamSync: { retireLegacy: true } })
        .streamSync.retireLegacy,
    ).toBe(true);
    expect(
      ServerConfigSchema.parse({ streamSync: { retireLegacy: false } })
        .streamSync.retireLegacy,
    ).toBe(false);

    for (const retireLegacy of ["true", "false", "", 1, 0, null, {}, []]) {
      expect(
        ServerConfigSchema.safeParse({ streamSync: { retireLegacy } }).success,
      ).toBe(false);
    }
  });

  it("retire-legacy-absent-host-option-off", () => {
    for (const hostOptions of [
      {},
      { streamSync: undefined },
      { streamSync: { retireLegacy: undefined } },
      {
        streamSync: { write: true, read: true, refuseLegacyWrites: true },
      },
    ]) {
      expect(
        ServerConfigSchema.parse(hostOptions).streamSync.retireLegacy,
      ).toBe(false);
    }
  });
});

describe("ServerConfigSchema — streamSync.write, read, refuseLegacyWrites (removed)", () => {
  it("a saved config that still names them parses, and the keys are dropped", () => {
    const parsed = ServerConfigSchema.parse({
      streamSync: { write: true, read: true, refuseLegacyWrites: true },
    });
    expect(parsed.streamSync).toEqual({
      retireLegacy: false,
      progressiveFirstLoad: false,
      changeProbeMs: 5_000,
      changePush: true,
    });
    for (const key of ["write", "read", "refuseLegacyWrites"]) {
      expect(key in DEFAULTS.streamSync).toBe(false);
      expect(key in parsed.streamSync).toBe(false);
    }
  });
});

describe("ServerConfigSchema — streamSync.changeProbeMs", () => {
  it("is the registry change probe period: 5 s by default, 0 turns it off", () => {
    expect(DEFAULTS.streamSync.changeProbeMs).toBe(5_000);
    expect(
      ServerConfigSchema.parse({ streamSync: { changeProbeMs: 0 } }).streamSync
        .changeProbeMs,
    ).toBe(0);
    expect(
      ServerConfigSchema.parse({ streamSync: { changeProbeMs: 15_000 } })
        .streamSync.changeProbeMs,
    ).toBe(15_000);
  });

  it("refuses a negative or fractional period", () => {
    for (const changeProbeMs of [-1, 2.5, "5000"]) {
      expect(
        ServerConfigSchema.safeParse({ streamSync: { changeProbeMs } }).success,
      ).toBe(false);
    }
  });
});

describe("ServerConfigSchema — streamSync registry change push", () => {
  it("is on by default", () => {
    const parsed = ServerConfigSchema.parse({});
    expect(parsed.streamSync.changePush).toBe(true);
  });

  it("can be switched off, which keeps the 5 s probe alone", () => {
    expect(
      ServerConfigSchema.parse({ streamSync: { changePush: false } }).streamSync
        .changePush,
    ).toBe(false);
  });

  it("refuses a non-boolean setting", () => {
    expect(
      ServerConfigSchema.safeParse({ streamSync: { changePush: "yes" } })
        .success,
    ).toBe(false);
  });
});

describe("ServerConfigSchema — sync fields", () => {
  it("default config has sync.enabled: false and sync.lastProcessedTimestamp: null", () => {
    const config = ServerConfigSchema.parse({});

    expect(config.sync.enabled).toBe(false);
    expect(config.sync.lastProcessedTimestamp).toBeNull();
  });

  it("sync.enabled: true parses correctly", () => {
    const config = ServerConfigSchema.parse({
      sync: { enabled: true },
    });

    expect(config.sync.enabled).toBe(true);
    expect(config.sync.lastProcessedTimestamp).toBeNull();
  });

  it("sync.lastProcessedTimestamp with valid ISO 8601 parses correctly", () => {
    const config = ServerConfigSchema.parse({
      sync: { lastProcessedTimestamp: "2026-01-21T10:00:00Z" },
    });

    expect(config.sync.lastProcessedTimestamp).toBe("2026-01-21T10:00:00Z");
  });

  it("storage.config.vana.apiUrl defaults to https://storage.vana.org", () => {
    const config = ServerConfigSchema.parse({
      storage: { config: { vana: {} } },
    });

    expect(config.storage.config.vana?.apiUrl).toBe("https://storage.vana.org");
  });
});

describe("PDPP registered client display", () => {
  const registration = {
    clientId: "fixture-client",
    redirectUris: ["https://example.test/cb"],
  };

  it("accepts only explicitly configured display and operator approval", () => {
    const display = {
      client_name: "Registered Notebook",
      client_uri: "https://example.test/notebook",
      logo_uri: "https://example.test/notebook.png",
      app_approved: true,
    };
    expect(
      ServerConfigSchema.parse({
        pdpp: { clients: [{ ...registration, ...display }] },
      }).pdpp.clients,
    ).toEqual([{ ...registration, ...display }]);
    expect(
      ServerConfigSchema.parse({ pdpp: { clients: [registration] } }).pdpp
        .clients,
    ).toEqual([registration]);
  });

  it("rejects blank display names, non-HTTPS and credential-bearing links, and non-boolean approval", () => {
    for (const invalid of [
      { client_name: " " },
      { client_uri: "http://example.test" },
      { logo_uri: "data:image/png,fixture" },
      { logo_uri: "https://user:example@example.test/logo" },
      { app_approved: "true" },
    ]) {
      expect(
        ServerConfigSchema.safeParse({
          pdpp: { clients: [{ ...registration, ...invalid }] },
        }).success,
      ).toBe(false);
    }
  });
});

describe("pdpp.defaultGrantLifetimeSeconds", () => {
  it("defaults to 180 days", () => {
    expect(ServerConfigSchema.parse({}).pdpp.defaultGrantLifetimeSeconds).toBe(
      15_552_000,
    );
  });

  it("accepts another positive integer, or null for no expiry", () => {
    for (const value of [3, 86_400, null]) {
      const config = ServerConfigSchema.parse({
        pdpp: { defaultGrantLifetimeSeconds: value },
      });
      expect(config.pdpp.defaultGrantLifetimeSeconds).toBe(value);
    }
  });

  it("rejects zero, negative, non-integer and overflow-sized values", () => {
    for (const value of [0, -1, 1.5, Number.MAX_SAFE_INTEGER]) {
      expect(() =>
        ServerConfigSchema.parse({
          pdpp: { defaultGrantLifetimeSeconds: value },
        }),
      ).toThrow();
    }
  });
});

describe("pdpp.clients[].grantLifetimeSeconds", () => {
  it("is unset by default, preserving no-expiry behavior", () => {
    const config = ServerConfigSchema.parse({
      pdpp: {
        clients: [{ clientId: "c1", redirectUris: ["https://app.example/cb"] }],
      },
    });
    expect(config.pdpp.clients[0].grantLifetimeSeconds).toBeUndefined();
  });

  it("accepts a positive integer", () => {
    const config = ServerConfigSchema.parse({
      pdpp: {
        clients: [
          {
            clientId: "c1",
            redirectUris: ["https://app.example/cb"],
            grantLifetimeSeconds: 3,
          },
        ],
      },
    });
    expect(config.pdpp.clients[0].grantLifetimeSeconds).toBe(3);
  });

  it("rejects zero, negative, and non-integer durations", () => {
    for (const grantLifetimeSeconds of [0, -1, 1.5]) {
      expect(() =>
        ServerConfigSchema.parse({
          pdpp: {
            clients: [
              {
                clientId: "c1",
                redirectUris: ["https://app.example/cb"],
                grantLifetimeSeconds,
              },
            ],
          },
        }),
      ).toThrow();
    }
  });

  it("rejects a duration that could overflow a computed expiry instant", () => {
    // Well beyond the 100-year policy ceiling — this is the boundary that
    // stops an operator config from producing `Date.now() + n * 1000`
    // overflowing into an invalid or wrapped Date.
    expect(() =>
      ServerConfigSchema.parse({
        pdpp: {
          clients: [
            {
              clientId: "c1",
              redirectUris: ["https://app.example/cb"],
              grantLifetimeSeconds: Number.MAX_SAFE_INTEGER,
            },
          ],
        },
      }),
    ).toThrow();
  });
});

describe("pdpp.accessTokenTtlSeconds", () => {
  it("defaults to one hour, preserving today's token lifetime", () => {
    const config = ServerConfigSchema.parse({});
    expect(config.pdpp.accessTokenTtlSeconds).toBe(3600);
  });

  it("accepts a positive integer", () => {
    const config = ServerConfigSchema.parse({
      pdpp: { accessTokenTtlSeconds: 120 },
    });
    expect(config.pdpp.accessTokenTtlSeconds).toBe(120);
  });

  it("rejects zero, negative, below-minimum, and fractional durations", () => {
    for (const accessTokenTtlSeconds of [0, -1, 59, 60.5]) {
      expect(() =>
        ServerConfigSchema.parse({ pdpp: { accessTokenTtlSeconds } }),
      ).toThrow();
    }
  });

  it("accepts both bounds and rejects longer token lifetimes", () => {
    for (const accessTokenTtlSeconds of [60, 86_400]) {
      const result = ServerConfigSchema.parse({
        pdpp: { accessTokenTtlSeconds },
      });
      expect(result.pdpp.accessTokenTtlSeconds).toBe(accessTokenTtlSeconds);
    }
    expect(() =>
      ServerConfigSchema.parse({ pdpp: { accessTokenTtlSeconds: 86_401 } }),
    ).toThrow(/at most 86400 seconds/);
  });
});

describe("pdpp.clients[].clientSecret", () => {
  it("is unset by default (public client) and accepts a secret", () => {
    const pub = ServerConfigSchema.parse({
      pdpp: {
        clients: [{ clientId: "c1", redirectUris: ["https://app.example/cb"] }],
      },
    });
    expect(pub.pdpp.clients[0].clientSecret).toBeUndefined();
    const conf = ServerConfigSchema.parse({
      pdpp: {
        clients: [
          {
            clientId: "c1",
            redirectUris: ["https://app.example/cb"],
            clientSecret: "s3cret-value",
          },
        ],
      },
    });
    expect(conf.pdpp.clients[0].clientSecret).toBe("s3cret-value");
    expect(() =>
      ServerConfigSchema.parse({
        pdpp: {
          clients: [
            {
              clientId: "c1",
              redirectUris: ["https://app.example/cb"],
              clientSecret: "",
            },
          ],
        },
      }),
    ).toThrow();
  });
});

describe("pdpp.connectionMethods", () => {
  it("parses source and method entries without record declarations", () => {
    const config = ServerConfigSchema.parse({
      pdpp: {
        connectionMethods: [
          {
            source_id: "https://registry.pdpp.dev/sources/oura",
            method_id: "oura",
          },
        ],
      },
    });

    expect(config.pdpp.declarationPaths).toEqual([]);
    expect(config.pdpp.methods).toEqual([]);
    expect(config.pdpp.connectionMethods).toEqual([
      {
        source_id: "https://registry.pdpp.dev/sources/oura",
        method_id: "oura",
      },
    ]);
  });
});

describe("withCurrentInferenceModel", () => {
  it("moves a superseded default forward", () => {
    const stored = ServerConfigSchema.parse({
      inference: { model: SUPERSEDED_INFERENCE_MODELS[0] },
    });

    const next = withCurrentInferenceModel(stored);

    expect(next.inference.model).toBe(DEFAULTS.inference.model);
    expect(next).not.toBe(stored);
  });

  it("carries every other field through untouched", () => {
    const stored = ServerConfigSchema.parse({
      server: { origin: "https://lite.example" },
      inference: {
        model: SUPERSEDED_INFERENCE_MODELS[0],
        maxSourceItems: 7,
        e2ee: false,
      },
      sync: { lastProcessedTimestamp: "2026-08-31T09:12:44.000Z" },
    });

    const next = withCurrentInferenceModel(stored);

    expect(next.inference.maxSourceItems).toBe(7);
    expect(next.inference.e2ee).toBe(false);
    expect(next.server.origin).toBe("https://lite.example");
    expect(next.sync.lastProcessedTimestamp).toBe("2026-08-31T09:12:44.000Z");
    // The input is not mutated: the caller decides whether to persist.
    expect(stored.inference.model).toBe(SUPERSEDED_INFERENCE_MODELS[0]);
  });

  it("returns the same object for the current default and for a chosen model", () => {
    const current = ServerConfigSchema.parse({});
    expect(withCurrentInferenceModel(current)).toBe(current);

    const chosen = ServerConfigSchema.parse({
      inference: { model: "openai/gpt-4o-mini" },
    });
    expect(withCurrentInferenceModel(chosen)).toBe(chosen);
    expect(withCurrentInferenceModel(chosen).inference.model).toBe(
      "openai/gpt-4o-mini",
    );
  });

  it("never supersedes the current default", () => {
    expect(SUPERSEDED_INFERENCE_MODELS).not.toContain(DEFAULTS.inference.model);
  });

  it("keeps the schema default and the provider default in step", () => {
    // Two definitions, one choice: a config without an `inference.model` and a
    // provider built without one must reach the same model.
    expect(DEFAULTS.inference.model).toBe(DEFAULT_INFERENCE_MODEL);
    expect(DEFAULTS.inference.baseUrl).toBe(DEFAULT_INFERENCE_BASE_URL);
  });
});

describe("saveConfig", () => {
  it("writes JSON file that loadConfig reads back identically", async () => {
    await withTempDir(async (dir) => {
      const configPath = join(dir, "config.json");

      // Load default config (creates file)
      const original = await loadConfig({ configPath });

      // Modify sync fields
      original.sync.enabled = true;
      original.sync.lastProcessedTimestamp = "2026-01-21T10:00:00Z";

      // Save modified config
      await saveConfig(original, { configPath });

      // Load it back
      const reloaded = await loadConfig({ configPath });

      expect(reloaded.sync.enabled).toBe(true);
      expect(reloaded.sync.lastProcessedTimestamp).toBe("2026-01-21T10:00:00Z");
      expect(reloaded.server.port).toBe(original.server.port);
      expect(reloaded.logging.level).toBe(original.logging.level);
    });
  });

  it("creates parent directory if missing", async () => {
    await withTempDir(async (dir) => {
      const configPath = join(dir, "nested", "deep", "config.json");

      const config = ServerConfigSchema.parse({});
      await saveConfig(config, { configPath });

      const raw = await readFile(configPath, "utf-8");
      const parsed = JSON.parse(raw);
      expect(parsed.server.port).toBe(8080);
      expect(parsed.sync.enabled).toBe(false);
    });
  });
});

describe("pdpp.protocolProfile", () => {
  it("defaults existing deployments to current behavior", () => {
    expect(ServerConfigSchema.parse({}).pdpp.protocolProfile).toBe("current");
    expect(
      ServerConfigSchema.parse({ pdpp: { enabled: true } }).pdpp
        .protocolProfile,
    ).toBe("current");
  });
  it("accepts only an explicit known candidate profile", () => {
    expect(
      ServerConfigSchema.parse({ pdpp: { protocolProfile: "candidate-0.1.0" } })
        .pdpp.protocolProfile,
    ).toBe("candidate-0.1.0");
    expect(
      ServerConfigSchema.safeParse({ pdpp: { protocolProfile: "candidate" } })
        .success,
    ).toBe(false);
  });
});

describe("ServerConfigSchema — server.port", () => {
  it.each([-1, 1.5, 65536, Number.NaN, Number.POSITIVE_INFINITY])(
    "rejects invalid configured port %s",
    (port) => {
      expect(ServerConfigSchema.safeParse({ server: { port } }).success).toBe(
        false,
      );
    },
  );

  it("keeps configured ports concrete; ephemeral binding is a node handle option", () => {
    expect(ServerConfigSchema.safeParse({ server: { port: 0 } }).success).toBe(
      false,
    );
    for (const port of [1, 65535]) {
      expect(ServerConfigSchema.parse({ server: { port } }).server.port).toBe(
        port,
      );
    }
  });
});

describe("accountUrl", () => {
  it("is optional and accepts a bare HTTPS origin", () => {
    expect(ServerConfigSchema.parse({}).accountUrl).toBeUndefined();
    expect(
      ServerConfigSchema.parse({ accountUrl: "https://account.example.com" })
        .accountUrl,
    ).toBe("https://account.example.com");
  });
  it.each([
    "http://127.0.0.1:3084",
    "http://localhost:3084",
    "http://[::1]:3084",
  ])(
    "accepts the loopback origin %s only with allowLoopbackAccountUrl",
    (value) => {
      expect(
        ServerConfigSchema.parse({
          accountUrl: value,
          allowLoopbackAccountUrl: true,
        }).accountUrl,
      ).toBe(value);
      // Off by default: a production config keeps refusing plain http.
      expect(ServerConfigSchema.safeParse({ accountUrl: value }).success).toBe(
        false,
      );
      expect(
        ServerConfigSchema.safeParse({
          accountUrl: value,
          allowLoopbackAccountUrl: false,
        }).success,
      ).toBe(false);
    },
  );
  it("leaves allowLoopbackAccountUrl off by default", () => {
    expect(ServerConfigSchema.parse({}).allowLoopbackAccountUrl).toBe(false);
  });
  it.each(["http://account.example.com", "http://127.0.0.1.evil.example.com"])(
    "refuses the non-loopback http origin %s even with allowLoopbackAccountUrl",
    (value) => {
      expect(
        ServerConfigSchema.safeParse({
          accountUrl: value,
          allowLoopbackAccountUrl: true,
        }).success,
      ).toBe(false);
    },
  );
  it.each([
    "http://account.example.com",
    "http://127.0.0.1.evil.example.com",
    "https://account.example.com/app",
    "https://u:p@account.example.com",
    "https://account.example.com/?x=1",
  ])("rejects %s", (value) => {
    expect(ServerConfigSchema.safeParse({ accountUrl: value }).success).toBe(
      false,
    );
  });
});
