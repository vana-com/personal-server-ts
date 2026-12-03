import { readFile, writeFile, mkdir } from "node:fs/promises";
import { dirname, join } from "node:path";
import {
  ServerConfigSchema,
  withCurrentInferenceModel,
  type ServerConfig,
} from "@opendatalabs/personal-server-ts-core/schemas";
import { resolveRootPath } from "./paths.js";

function isConfigObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

/**
 * Apply environment-variable overrides to the raw config object.
 *
 * Gated behind CLOUD_MODE=true so desktop users are never affected.
 *
 * Supported env vars (all optional, only read when CLOUD_MODE=true):
 *   SERVER_PORT          — server.port (integer)
 *   SERVER_ORIGIN        — server.origin (URL)
 *   TUNNEL_ENABLED       — tunnel.enabled (boolean: "true"/"false")
 *   TUNNEL_BINARY_PATH   — tunnel.binaryPath (a preinstalled frpc to run)
 *   DEV_UI_ENABLED       — devUi.enabled (boolean: "true"/"false")
 */
function applyEnvOverrides(obj: unknown): void {
  if (process.env.CLOUD_MODE !== "true" || !isConfigObject(obj)) return;

  const {
    SERVER_PORT,
    SERVER_ORIGIN,
    TUNNEL_ENABLED,
    TUNNEL_BINARY_PATH,
    DEV_UI_ENABLED,
  } = process.env;

  const server = obj.server ?? {};
  if (
    isConfigObject(server) &&
    (SERVER_PORT !== undefined || SERVER_ORIGIN !== undefined)
  ) {
    if (SERVER_PORT !== undefined) server.port = Number(SERVER_PORT);
    if (SERVER_ORIGIN !== undefined) server.origin = SERVER_ORIGIN;
    obj.server = server;
  }

  const tunnel = obj.tunnel ?? {};
  if (
    isConfigObject(tunnel) &&
    (TUNNEL_ENABLED !== undefined || TUNNEL_BINARY_PATH !== undefined)
  ) {
    if (TUNNEL_ENABLED !== undefined)
      tunnel.enabled = TUNNEL_ENABLED === "true";
    if (TUNNEL_BINARY_PATH) tunnel.binaryPath = TUNNEL_BINARY_PATH;
    obj.tunnel = tunnel;
  }

  const devUi = obj.devUi ?? {};
  if (isConfigObject(devUi) && DEV_UI_ENABLED !== undefined) {
    devUi.enabled = DEV_UI_ENABLED === "true";
    obj.devUi = devUi;
  }
}

/** Parse config file text after UTF-8 decoding, accepting one initial BOM. */
export function parseConfigJson(raw: string) {
  return JSON.parse(raw.startsWith("\uFEFF") ? raw.slice(1) : raw);
}

export interface LoadConfigOptions {
  configPath?: string;
  rootPath?: string;
}

export async function loadConfig(
  options?: LoadConfigOptions,
): Promise<ServerConfig> {
  const configPath =
    options?.configPath ??
    join(resolveRootPath(options?.rootPath), "config.json");

  let raw: string | undefined;
  try {
    raw = await readFile(configPath, "utf-8");
  } catch (err: unknown) {
    if (
      err instanceof Error &&
      "code" in err &&
      (err as NodeJS.ErrnoException).code === "ENOENT"
    ) {
      // File doesn't exist — will use empty object for defaults
    } else {
      throw err;
    }
  }

  const parsed = raw !== undefined ? parseConfigJson(raw) : {};

  // Cloud environment settings apply to this process, not the file reused by
  // later starts. Keep the original parsed input for the defaults write-back.
  const cloudMode = process.env.CLOUD_MODE === "true";
  const runtimeInput = cloudMode ? structuredClone(parsed) : parsed;
  applyEnvOverrides(runtimeInput);

  // The write-back below materializes every schema default into the file, so
  // the model this install first ran is pinned on disk from then on. Move a
  // superseded default forward before it is written and before Desktop reads
  // it back out as an explicit `configDefaults` entry.
  const config = withCurrentInferenceModel(
    ServerConfigSchema.parse(runtimeInput),
  );

  // Write back so that defaults are visible and editable in config.json
  const diskInput = cloudMode
    ? ServerConfigSchema.safeParse(parsed)
    : undefined;
  // An environment override can make the runtime config valid even if the
  // file alone is not. In that case retain the file rather than baking in the
  // temporary override or changing the outcome of this load.
  if (diskInput && !diskInput.success) return config;
  const diskConfig = diskInput
    ? withCurrentInferenceModel(diskInput.data)
    : config;
  const serialized = JSON.stringify(diskConfig, null, 2) + "\n";
  if (serialized !== raw) {
    await mkdir(dirname(configPath), { recursive: true });
    await writeFile(configPath, serialized);
  }

  return config;
}

export async function saveConfig(
  config: ServerConfig,
  options?: LoadConfigOptions,
): Promise<void> {
  const configPath =
    options?.configPath ??
    join(resolveRootPath(options?.rootPath), "config.json");
  await mkdir(dirname(configPath), { recursive: true });
  await writeFile(configPath, JSON.stringify(config, null, 2) + "\n", "utf-8");
}
