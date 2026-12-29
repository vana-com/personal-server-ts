import { describe, it, expect } from "vitest";
import { join } from "node:path";
import {
  access,
  mkdir,
  mkdtemp,
  readFile,
  writeFile,
  rm,
  stat,
  utimes,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { loadConfig, parseConfigJson } from "./loader.js";
import {
  DEFAULTS,
  ServerConfigSchema,
  SUPERSEDED_INFERENCE_MODELS,
  UNSET_GATEWAY_URL,
} from "@opendatalabs/personal-server-ts-core/schemas";

describe("parseConfigJson", () => {
  it("accepts one leading UTF-8 BOM without changing JSON strings", () => {
    expect(parseConfigJson("\uFEFF{}")).toEqual({});
    expect(parseConfigJson("{}")).toEqual({});
    expect(parseConfigJson('\uFEFF{"note":"\uFEFFinside"}')).toEqual({
      note: "\uFEFFinside",
    });
  });

  it("still rejects malformed JSON and leaves schema validation intact", () => {
    for (const raw of ["\uFEFF{", "\uFEFF\uFEFF{}", " \uFEFF{}"]) {
      expect(() => parseConfigJson(raw)).toThrow(SyntaxError);
    }
    const parsed = parseConfigJson('\uFEFF{"server":{"port":-1}}');
    expect(ServerConfigSchema.safeParse(parsed).success).toBe(false);
  });
});

async function withTempDir(fn: (dir: string) => Promise<void>): Promise<void> {
  const dir = await mkdtemp(join(tmpdir(), "config-test-"));
  try {
    await fn(dir);
  } finally {
    await rm(dir, { recursive: true });
  }
}

describe("loadConfig", () => {
  it("loads an on-disk config that starts with a UTF-8 BOM", async () => {
    await withTempDir(async (dir) => {
      const configPath = join(dir, "config.json");
      const configuredPort = DEFAULTS.server.port + 1;
      const raw =
        "\uFEFF" + JSON.stringify({ server: { port: configuredPort } });
      await writeFile(configPath, raw, "utf-8");
      const config = await loadConfig({ configPath });
      expect(config.server.port).toBe(configuredPort);
    });
  });

  it("returns defaults when file is missing", async () => {
    const config = await loadConfig({
      configPath: "/tmp/nonexistent-config-path/config.json",
    });

    expect(config.server.port).toBe(8080);
    expect(config.gateway.url).toBe(UNSET_GATEWAY_URL);
    expect(config.logging.level).toBe("info");
    expect(config.logging.pretty).toBe(false);
    expect(config.storage.backend).toBe("local");
  });

  it("parses valid config", async () => {
    await withTempDir(async (dir) => {
      const configPath = join(dir, "config.json");
      await writeFile(
        configPath,
        JSON.stringify({
          server: { port: 3000 },
          gateway: { url: "https://custom.rpc.org" },
          logging: { level: "debug", pretty: true },
          storage: { backend: "vana" },
        }),
      );

      const config = await loadConfig({ configPath });

      expect(config.server.port).toBe(3000);
      expect(config.gateway.url).toBe("https://custom.rpc.org");
      expect(config.logging.level).toBe("debug");
      expect(config.logging.pretty).toBe(true);
      expect(config.storage.backend).toBe("vana");
    });
  });

  it("merges partial config with defaults", async () => {
    await withTempDir(async (dir) => {
      const configPath = join(dir, "config.json");
      await writeFile(
        configPath,
        JSON.stringify({
          server: { port: 9090 },
        }),
      );

      const config = await loadConfig({ configPath });

      expect(config.server.port).toBe(9090);
      // Defaults fill in the rest
      expect(config.gateway.url).toBe(UNSET_GATEWAY_URL);
      expect(config.logging.level).toBe("info");
      expect(config.storage.backend).toBe("local");
    });
  });

  it("throws ZodError for invalid config", async () => {
    await withTempDir(async (dir) => {
      const configPath = join(dir, "config.json");
      await writeFile(
        configPath,
        JSON.stringify({
          server: { port: -1 },
        }),
      );

      await expect(loadConfig({ configPath })).rejects.toThrow();
    });
  });

  it("throws for malformed JSON", async () => {
    await withTempDir(async (dir) => {
      const configPath = join(dir, "config.json");
      const malformed = "{ invalid json }}}";
      await writeFile(configPath, malformed);

      await expect(loadConfig({ configPath })).rejects.toThrow(SyntaxError);
      expect(await readFile(configPath, "utf-8")).toBe(malformed);
    });
  });

  it("writes defaults to disk when file is missing", async () => {
    await withTempDir(async (dir) => {
      const configPath = join(dir, "subdir", "config.json");
      await loadConfig({ configPath });

      // File should now exist with defaults
      await expect(access(configPath)).resolves.toBeUndefined();
      const contents = JSON.parse(await readFile(configPath, "utf-8"));
      expect(contents.server.port).toBe(8080);
      expect(contents.gateway.url).toBe(UNSET_GATEWAY_URL);
    });
  });

  it("writes missing defaults back to existing partial file", async () => {
    await withTempDir(async (dir) => {
      const configPath = join(dir, "config.json");
      await writeFile(configPath, JSON.stringify({ server: { port: 9090 } }));

      await loadConfig({ configPath });

      const onDisk = JSON.parse(await readFile(configPath, "utf-8"));
      // User's value preserved
      expect(onDisk.server.port).toBe(9090);
      // Defaults filled in
      expect(onDisk.gateway.url).toBe(UNSET_GATEWAY_URL);
      expect(onDisk.logging.level).toBe("info");
      expect(onDisk.storage.backend).toBe("local");
    });
  });

  it("treats the deleted old default Gateway in a saved config as not set", async () => {
    await withTempDir(async (dir) => {
      const configPath = join(dir, "config.json");
      await writeFile(
        configPath,
        JSON.stringify({
          gateway: {
            url: "https://data-gateway-env-dev-opendatalabs.vercel.app",
            chainId: 1480,
          },
        }),
      );

      const config = await loadConfig({ configPath });

      expect(config.gateway.url).toBe(UNSET_GATEWAY_URL);
      expect(config.gateway.chainId).toBe(1480);
      const onDisk = JSON.parse(await readFile(configPath, "utf-8"));
      expect(onDisk.gateway.url).toBe(UNSET_GATEWAY_URL);
    });
  });

  it("does not rewrite file when config already has all defaults", async () => {
    await withTempDir(async (dir) => {
      const configPath = join(dir, "config.json");

      // First load writes defaults
      await loadConfig({ configPath });
      const firstWrite = await readFile(configPath, "utf-8");
      const sentinelTime = new Date("2000-01-01T00:00:00Z");
      await utimes(configPath, sentinelTime, sentinelTime);
      const before = await stat(configPath);

      // Identical bytes alone would also pass if the loader rewrote the file.
      await loadConfig({ configPath });
      const secondRead = await readFile(configPath, "utf-8");

      expect(secondRead).toBe(firstWrite);
      expect((await stat(configPath)).mtimeMs).toBe(before.mtimeMs);
    });
  });

  it("accepts custom configPath", async () => {
    await withTempDir(async (dir) => {
      const customPath = join(dir, "custom-config.json");
      await writeFile(
        customPath,
        JSON.stringify({
          logging: { level: "warn" },
        }),
      );

      const config = await loadConfig({ configPath: customPath });

      expect(config.logging.level).toBe("warn");
      expect(config.server.port).toBe(8080);
    });
  });

  it.skipIf(process.platform === "freebsd")(
    "rejects a directory in place of config without changing its contents",
    async () => {
      await withTempDir(async (dir) => {
        const configPath = join(dir, "config.json");
        await mkdir(configPath);
        const sentinel = join(configPath, "existing.txt");
        await writeFile(sentinel, "leave this alone");
        await expect(loadConfig({ configPath })).rejects.toMatchObject({
          code: "EISDIR",
        });
        expect(await readFile(sentinel, "utf-8")).toBe("leave this alone");
      });
    },
  );

  it("rejects a non-directory config parent without writing defaults elsewhere", async () => {
    await withTempDir(async (dir) => {
      const parent = join(dir, "not-a-directory");
      await writeFile(parent, "unchanged");
      await expect(
        loadConfig({ configPath: join(parent, "config.json") }),
      ).rejects.toMatchObject({
        code: expect.stringMatching(/^(ENOTDIR|EEXIST)$/),
      });
      expect(await readFile(parent, "utf-8")).toBe("unchanged");
    });
  });

  it("uses rootPath when configPath is not provided", async () => {
    await withTempDir(async (dir) => {
      const rootPath = join(dir, "personal-server-root");
      const config = await loadConfig({ rootPath });

      expect(config.server.port).toBe(8080);

      const configPath = join(rootPath, "config.json");
      await expect(access(configPath)).resolves.toBeUndefined();
      const onDisk = JSON.parse(await readFile(configPath, "utf-8"));
      expect(onDisk.server.port).toBe(8080);
    });
  });

  describe("env var overrides", () => {
    function withEnv(
      vars: Record<string, string>,
      fn: () => Promise<void>,
    ): Promise<void> {
      const originals: Record<string, string | undefined> = {};
      for (const key of Object.keys(vars)) {
        originals[key] = process.env[key];
        process.env[key] = vars[key];
      }
      return fn().finally(() => {
        for (const [key, val] of Object.entries(originals)) {
          if (val === undefined) delete process.env[key];
          else process.env[key] = val;
        }
      });
    }

    it("SERVER_PORT overrides config file value", async () => {
      await withTempDir(async (dir) => {
        const configPath = join(dir, "config.json");
        await writeFile(configPath, JSON.stringify({ server: { port: 3000 } }));

        await withEnv({ CLOUD_MODE: "true", SERVER_PORT: "9999" }, async () => {
          const config = await loadConfig({ configPath });
          expect(config.server.port).toBe(9999);
        });
      });
    });

    it.each([
      ["null", "SERVER_PORT", "9999"],
      ['{"server":false}', "SERVER_PORT", "9999"],
      ['{"tunnel":5}', "TUNNEL_ENABLED", "false"],
      ['{"devUi":"off"}', "DEV_UI_ENABLED", "false"],
    ] as const)(
      "reports invalid cloud config through the schema: %s",
      async (raw, name, value) => {
        await withTempDir(async (dir) => {
          const configPath = join(dir, "config.json");
          await writeFile(configPath, raw);
          await withEnv({ CLOUD_MODE: "true", [name]: value }, async () => {
            await expect(loadConfig({ configPath })).rejects.toMatchObject({
              name: "ZodError",
            });
            expect(await readFile(configPath, "utf-8")).toBe(raw);
          });
        });
      },
    );

    it("leaves a valid file unchanged when a cloud port override is invalid", async () => {
      await withTempDir(async (dir) => {
        const configPath = join(dir, "config.json");
        const raw = '{"server":{"port":3017}}\n';
        await writeFile(configPath, raw);

        await withEnv(
          { CLOUD_MODE: "true", SERVER_PORT: "not-a-port" },
          async () => {
            await expect(loadConfig({ configPath })).rejects.toMatchObject({
              name: "ZodError",
            });
            expect(await readFile(configPath, "utf8")).toBe(raw);
          },
        );
      });
    });

    it("SERVER_ORIGIN overrides default", async () => {
      await withTempDir(async (dir) => {
        const configPath = join(dir, "config.json");
        await writeFile(configPath, JSON.stringify({}));

        await withEnv(
          { CLOUD_MODE: "true", SERVER_ORIGIN: "https://ps.example.com" },
          async () => {
            const config = await loadConfig({ configPath });
            expect(config.server.origin).toBe("https://ps.example.com");
          },
        );
      });
    });

    it("TUNNEL_BINARY_PATH names a preinstalled frpc", async () => {
      await withTempDir(async (dir) => {
        const configPath = join(dir, "config.json");
        await writeFile(configPath, JSON.stringify({}));

        await withEnv(
          { CLOUD_MODE: "true", TUNNEL_BINARY_PATH: "/opt/frp/frpc" },
          async () => {
            const config = await loadConfig({ configPath });
            expect(config.tunnel.binaryPath).toBe("/opt/frp/frpc");
            // Other tunnel fields keep their defaults.
            expect(config.tunnel.enabled).toBe(true);
          },
        );
      });
    });

    it("TUNNEL_ENABLED overrides default", async () => {
      await withTempDir(async (dir) => {
        const configPath = join(dir, "config.json");
        await writeFile(configPath, JSON.stringify({}));

        await withEnv(
          { CLOUD_MODE: "true", TUNNEL_ENABLED: "false" },
          async () => {
            const config = await loadConfig({ configPath });
            expect(config.tunnel.enabled).toBe(false);
          },
        );
      });
    });

    it("DEV_UI_ENABLED overrides default", async () => {
      await withTempDir(async (dir) => {
        const configPath = join(dir, "config.json");
        await writeFile(configPath, JSON.stringify({}));

        await withEnv(
          { CLOUD_MODE: "true", DEV_UI_ENABLED: "false" },
          async () => {
            const config = await loadConfig({ configPath });
            expect(config.devUi.enabled).toBe(false);
          },
        );
      });
    });

    it.each(["true", "TRUE", "True", "1"] as const)(
      "accepts %s as enabled for TUNNEL_ENABLED and DEV_UI_ENABLED",
      async (value) => {
        await withTempDir(async (dir) => {
          const configPath = join(dir, "config.json");
          await writeFile(
            configPath,
            JSON.stringify({
              tunnel: { enabled: false },
              devUi: { enabled: false },
            }),
          );

          await withEnv(
            {
              CLOUD_MODE: "true",
              TUNNEL_ENABLED: value,
              DEV_UI_ENABLED: value,
            },
            async () => {
              const config = await loadConfig({ configPath });
              expect(config.tunnel.enabled).toBe(true);
              expect(config.devUi.enabled).toBe(true);
            },
          );
        });
      },
    );

    it.each(["false", "FALSE", "False", "0", ""] as const)(
      "accepts %s as disabled for TUNNEL_ENABLED and DEV_UI_ENABLED",
      async (value) => {
        await withTempDir(async (dir) => {
          const configPath = join(dir, "config.json");
          await writeFile(
            configPath,
            JSON.stringify({
              tunnel: { enabled: true },
              devUi: { enabled: true },
            }),
          );

          await withEnv(
            {
              CLOUD_MODE: "true",
              TUNNEL_ENABLED: value,
              DEV_UI_ENABLED: value,
            },
            async () => {
              const config = await loadConfig({ configPath });
              expect(config.tunnel.enabled).toBe(false);
              expect(config.devUi.enabled).toBe(false);
            },
          );
        });
      },
    );

    it.each(["TUNNEL_ENABLED", "DEV_UI_ENABLED"] as const)(
      "rejects an invalid %s value, naming the variable and allowed values",
      async (name) => {
        await withTempDir(async (dir) => {
          const configPath = join(dir, "config.json");
          const raw = '{"tunnel":{"enabled":true},"devUi":{"enabled":true}}\n';
          await writeFile(configPath, raw);

          for (const value of ["yes", "ture", "2"]) {
            await withEnv({ CLOUD_MODE: "true", [name]: value }, async () => {
              await expect(loadConfig({ configPath })).rejects.toThrow(
                `${name} is set to "${value}", which is not a valid value, so Personal Server did not start. Write ${name}=true (or 1) to turn it on, or ${name}=false (or 0) to turn it off.`,
              );
              // The bad value stops the start before any write-back.
              expect(await readFile(configPath, "utf-8")).toBe(raw);
            });
          }
        });
      },
    );

    it("ignores env vars when CLOUD_MODE is not set", async () => {
      await withTempDir(async (dir) => {
        const configPath = join(dir, "config.json");
        await writeFile(configPath, JSON.stringify({ server: { port: 3000 } }));

        await withEnv({ SERVER_PORT: "9999" }, async () => {
          const config = await loadConfig({ configPath });
          expect(config.server.port).toBe(3000);
        });
      });
    });

    it("env vars override config file values", async () => {
      await withTempDir(async (dir) => {
        const configPath = join(dir, "config.json");
        await writeFile(
          configPath,
          JSON.stringify({
            server: { port: 3000 },
            tunnel: { enabled: true },
            devUi: { enabled: true },
          }),
        );

        await withEnv(
          {
            CLOUD_MODE: "true",
            SERVER_PORT: "4000",
            SERVER_ORIGIN: "https://cloud.example.com",
            TUNNEL_ENABLED: "false",
            DEV_UI_ENABLED: "false",
          },
          async () => {
            const config = await loadConfig({ configPath });
            expect(config.server.port).toBe(4000);
            expect(config.server.origin).toBe("https://cloud.example.com");
            expect(config.tunnel.enabled).toBe(false);
            expect(config.devUi.enabled).toBe(false);
          },
        );
      });
    });
  });

  it("moves a persisted superseded inference model forward and writes it back", async () => {
    await withTempDir(async (dir) => {
      const configPath = join(dir, "config.json");
      // What an install that first booted on the previous default has on disk:
      // loadConfig itself wrote the model there.
      await writeFile(
        configPath,
        JSON.stringify({
          server: { port: 9090 },
          inference: {
            model: SUPERSEDED_INFERENCE_MODELS[0],
            maxSourceItems: 7,
          },
        }),
      );

      const config = await loadConfig({ configPath });

      expect(config.inference.model).toBe(DEFAULTS.inference.model);
      // Only the model moves; the rest of the file is untouched.
      expect(config.inference.maxSourceItems).toBe(7);
      expect(config.server.port).toBe(9090);

      // Written back, so Desktop hands the moved value to the runtime as an
      // explicit configDefaults entry instead of the pinned old one.
      const onDisk = JSON.parse(await readFile(configPath, "utf-8"));
      expect(onDisk.inference.model).toBe(DEFAULTS.inference.model);
    });
  });

  it("leaves a chosen inference model alone", async () => {
    await withTempDir(async (dir) => {
      const configPath = join(dir, "config.json");
      await writeFile(
        configPath,
        JSON.stringify({ inference: { model: "openai/gpt-4o-mini" } }),
      );

      const config = await loadConfig({ configPath });

      expect(config.inference.model).toBe("openai/gpt-4o-mini");
    });
  });

  it("prefers configPath over rootPath when both are provided", async () => {
    await withTempDir(async (dir) => {
      const rootPath = join(dir, "root-a");
      const configPath = join(dir, "root-b", "config.json");

      const config = await loadConfig({ rootPath, configPath });
      expect(config.server.port).toBe(8080);

      await expect(access(configPath)).resolves.toBeUndefined();
      await expect(access(join(rootPath, "config.json"))).rejects.toThrow();
    });
  });
});

describe("config storage and path formatting", () => {
  it("saves pretty JSON to a new nested config path and reloads the edited value", async () => {
    const { saveConfig } = await import("./loader.js");
    await withTempDir(async (dir) => {
      const original = await loadConfig({
        configPath: join(dir, "original.json"),
      });
      const edited = {
        ...original,
        logging: { ...original.logging, level: "debug" as const },
      };
      const configPath = join(dir, "nested", "config.json");
      await saveConfig(edited, { configPath });
      expect(await readFile(configPath, "utf8")).toBe(
        JSON.stringify(edited, null, 2) + "\n",
      );
      expect((await loadConfig({ configPath })).logging.level).toBe("debug");
    });
  });

  it("creates config.json under the supplied root when saving without configPath", async () => {
    const { saveConfig } = await import("./loader.js");
    await withTempDir(async (dir) => {
      const config = await loadConfig({
        configPath: join(dir, "initial.json"),
      });
      const rootPath = join(dir, "instance", "nested");
      await saveConfig(config, { rootPath });
      expect(await readFile(join(rootPath, "config.json"), "utf8")).toBe(
        JSON.stringify(config, null, 2) + "\n",
      );
    });
  });

  it("expands bare home shorthand but leaves a tilde in an ordinary label alone", async () => {
    const { homedir } = await import("node:os");
    const { expandHomePath } = await import("./paths.js");
    expect(expandHomePath("~")).toBe(homedir());
    expect(expandHomePath("fixture~backup")).toBe("fixture~backup");
  });
});

it("does not silently apply defaults when the config path is a directory", async () => {
  await withTempDir(async (dir) => {
    await expect(loadConfig({ configPath: dir })).rejects.toMatchObject({
      code: "EISDIR",
    });
    expect((await stat(dir)).isDirectory()).toBe(true);
  });
});

it("preserves the edited bytes when a malformed config cannot be parsed", async () => {
  await withTempDir(async (dir) => {
    const configPath = join(dir, "config.json");
    const edited = '{"server":\n';
    await writeFile(configPath, edited);
    await expect(loadConfig({ configPath })).rejects.toBeInstanceOf(
      SyntaxError,
    );
    expect(await readFile(configPath, "utf8")).toBe(edited);
  });
});
