import type { Hex } from "viem";
import type { SyncStatus } from "./probes.js";

/**
 * Sandbox boundary (promoted from spike/sandbox launcher.ts):
 *
 * agent -> SandboxRuntime port -> docker CLI -> sandbox-runtime container
 *                                                     |
 *                                                     v
 *                                              gVisor sandbox
 */

export const SANDBOX_ENV_KEYS = [
  "CLOUD_MODE",
  "DEV_UI_ENABLED",
  "TUNNEL_ENABLED",
  "ENCLAVE_MODE",
  "PERSONAL_SERVER_ROOT_PATH",
  "SERVER_ORIGIN",
  "SYNC_ENABLED",
  "VANA_MASTER_KEY_SIGNATURE",
  "VANA_DRK",
  "VANA_DRK_CAPSULE",
  "VANA_DRK_ACTIVE",
  "VANA_STREAM_ROOT",
  "OWNER_ADDRESS",
  "PS_ACCESS_TOKEN",
  "PS_SERVER_ADDRESS",
  "PS_SERVER_PUBLIC_KEY",
  "PS_HYDRATE_SCOPES",
  "GATEWAY_URL",
  "CHAIN_ID",
  "DATA_REGISTRY_CONTRACT",
  "DATA_PORTABILITY_SERVER_CONTRACT",
  "DATA_PORTABILITY_GRANTEES_CONTRACT",
  "DATA_PORTABILITY_PERMISSIONS_CONTRACT",
  "STORAGE_API_URL",
  "HOSTED_STREAM_READS",
  "HOSTED_STREAM_MAX_SOURCE_BYTES",
  "HOSTED_STREAM_MAX_TOTAL_BYTES",
  "HOSTED_STREAM_WAIT_MS",
  "ENCLAVE_AGENT_URL",
  "JOB_RESULT_MAX_BYTES",
  "VERCEL_PROTECTION_BYPASS",
] as const;

export const SECRET_ENV_KEYS = [
  "VANA_MASTER_KEY_SIGNATURE",
  "VANA_DRK",
  "VANA_DRK_CAPSULE",
  "PS_ACCESS_TOKEN",
  "VERCEL_PROTECTION_BYPASS",
] as const;

export type SandboxEnvKey = (typeof SANDBOX_ENV_KEYS)[number];

export interface SandboxSpec {
  userPsId: Hex;
  epoch: number;
  image: string;
  env: Record<string, string>;
  onProgress?: (event: SandboxStartEvent) => void;
  onStatus?: (status: SandboxRuntimeStatus) => void;
}

export type SandboxStartEvent = "healthy" | "synced";

export interface SandboxRuntimeStatus {
  containerId: string;
  createdAt: string;
  lastSyncStatus: SyncStatus | null;
}

export interface SandboxHandle {
  id: string;
  origin: string;
}

export interface SandboxInspection {
  running: boolean;
  exitCode?: number;
  oomKilled?: boolean;
  finishedAt?: string;
}

export interface SandboxRuntime {
  reconcile(): Promise<void>;
  start(spec: SandboxSpec, signal?: AbortSignal): Promise<SandboxHandle>;
  stop(id: string): Promise<void>;
  inspect(id: string): Promise<SandboxInspection>;
  logs?(id: string, tail: number): Promise<string>;
}

const SANDBOX_ENV_KEY_SET = new Set<string>(SANDBOX_ENV_KEYS);

export function assertSandboxEnv(env: Record<string, string>): void {
  const unknownKey = Object.keys(env).find(
    (key) => !SANDBOX_ENV_KEY_SET.has(key),
  );
  if (unknownKey) {
    throw new Error(`Unknown sandbox environment key: ${unknownKey}`);
  }
}
