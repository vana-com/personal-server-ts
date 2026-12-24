/** The launcher's settings: one JSON file, with no secret in it. */

import { readFile } from "node:fs/promises";
import { dynamoHost } from "../contracts/dynamo.js";
import type { LauncherConfig } from "./launcher.js";

type Json = Record<string, unknown>;

/** Throws an error that names the setting. */
export function parseConfig(text: string): LauncherConfig {
  const root = object(JSON.parse(text), "the file");
  if (root.runDir !== "/run/front-door") throw new Error("invalid runDir");
  const firecracker = string(root.firecracker, "firecracker");
  if (!firecracker.startsWith("/"))
    throw new Error("firecracker must be absolute");
  const dynamoRegion =
    root.dynamoRegion === undefined
      ? undefined
      : string(root.dynamoRegion, "dynamoRegion");
  if (dynamoRegion) dynamoHost(dynamoRegion);
  const size = (key: string) => {
    const value = object(root[key], key);
    return {
      memoryMib: integer(value.memoryMib, `${key}.memoryMib`, 128, 65_536),
      vcpus: integer(value.vcpus, `${key}.vcpus`, 1, 32),
    };
  };
  return {
    image: string(root.image, "image"),
    dynamoRegion,
    firecracker,
    runDir: root.runDir,
    // The place is one byte of the address, and place 1 is the front door.
    capacity: integer(root.capacity, "capacity", 1, 253),
    front: size("front"),
    person: size("person"),
    startTimeoutMs: integer(
      root.startTimeoutMs ?? 30_000,
      "startTimeoutMs",
      1_000,
      300_000,
    ),
    ...(root.seed === undefined ? {} : { seed: seed(root.seed) }),
    ...(root.tlsChainFile === undefined
      ? {}
      : { tlsChainFile: string(root.tlsChainFile, "tlsChainFile") }),
  };
}

export const readConfig = async (path: string) =>
  parseConfig(await readFile(path, "utf8"));

function seed(value: unknown): NonNullable<LauncherConfig["seed"]> {
  const o = object(value, "seed");
  const context = object(o.encryptionContext, "seed.encryptionContext");
  const field = "seed.encryptionContext.network";
  if (!/^[0-9]+$/.test(string(context.network, field)))
    throw new Error(`${field} must be a decimal string`);
  return {
    ciphertext: string(o.ciphertext, "seed.ciphertext"),
    keyId: string(o.keyId, "seed.keyId"),
    region: string(o.region, "seed.region"),
    encryptionContext: Object.fromEntries(
      Object.entries(context).map(([name, v]) => [
        name,
        string(v, `seed.encryptionContext.${name}`),
      ]),
    ),
  };
}
function object(value: unknown, name: string): Json {
  if (typeof value !== "object" || value === null || Array.isArray(value))
    throw new Error(`${name} must be an object`);
  return value as Json;
}
function string(value: unknown, name: string): string {
  if (typeof value !== "string" || value === "")
    throw new Error(`${name} must be a non-empty string`);
  return value;
}
function integer(value: unknown, name: string, min: number, max: number) {
  if (!Number.isInteger(value) || Number(value) < min || Number(value) > max)
    throw new Error(`${name} must be a whole number from ${min} to ${max}`);
  return Number(value);
}
