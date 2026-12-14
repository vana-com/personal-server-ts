// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import { createHash } from "node:crypto";

type JsonRecord = Record<string, unknown>;
type Role = "authorization_server" | "resource_server";
type Contract = { readonly digest: string; readonly version: string; readonly compatibleWithCore01: boolean };
type ApprovedRoute = {
  readonly requestAlias: string;
  readonly requestedVersion: string;
  readonly originalContractDigest: string | null;
};
type Approval = {
  readonly approvalId: string;
  readonly releaseDigest: string;
  readonly inventoryComplete: true;
  readonly contracts: readonly Contract[];
  readonly routes: readonly ApprovedRoute[];
};
type ReleaseContractReceipt = {
  readonly provenance: "independently-observed-release";
  readonly releaseDigest: string;
  readonly observationId: string;
  readonly inventoryComplete: true;
  readonly approved: Approval & { readonly provenance: "release-owner-approved-inventory" };
  readonly served: readonly Contract[];
};
type CaptureContext = {
  readonly buildDigest: string;
  readonly observationId: string;
  // The two already-read public JSON documents. A failed/missing read supplies undefined.
  readonly authorizationServer: unknown;
  readonly resourceServer: unknown;
  // A separate, already authenticated owner artifact. This helper only validates its contents.
  readonly ownerApprovedInventory?: unknown;
};

const digest = (value: unknown): value is string =>
  typeof value === "string" && /^[0-9a-f]{64}$/u.test(value);
const identifier = (value: unknown): value is string =>
  typeof value === "string" && /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u.test(value);
const selector = (value: unknown): value is string =>
  typeof value === "string" && /^[!-~]{1,256}$/u.test(value);

function object(value: unknown): JsonRecord | undefined {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return undefined;
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null ? (value as JsonRecord) : undefined;
}

function exact(record: JsonRecord, keys: readonly string[]): boolean {
  return Object.keys(record).length === keys.length && keys.every((key) => Object.hasOwn(record, key));
}

function canonicalString(value: string): string {
  // Invalid Unicode has no JCS representation. Valid supplementary characters are single code points in this regex.
  if (value.length > 4096 || /\p{Surrogate}/u.test(value)) throw new TypeError("Invalid descriptor text");
  const text = JSON.stringify(value);
  if (typeof text !== "string") throw new TypeError("Invalid descriptor text");
  return text;
}

// Independent JCS serialization of already parsed JSON, not the product's implementation.
// Bound traversal and reject non-JSON inputs rather than dropping unsupported members.
function canonical(value: unknown, budget = { remaining: 1024 }, depth = 0): string {
  if (--budget.remaining < 0 || depth > 16) throw new TypeError("Descriptor limit");
  if (value === null) return "null";
  if (typeof value === "string") return canonicalString(value);
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number" && Number.isFinite(value)) return String(value);
  if (Array.isArray(value)) {
    const items: readonly unknown[] = value;
    if (items.length > 128) throw new TypeError("Descriptor limit");
    const encoded: string[] = [];
    for (const item of items) encoded.push(canonical(item, budget, depth + 1));
    return `[${encoded.join(",")}]`;
  }
  const record = object(value);
  if (!record) throw new TypeError("Invalid descriptor JSON");
  const keys = Object.keys(record).sort();
  if (keys.length > 128) throw new TypeError("Descriptor limit");
  return `{${keys.map((key) => `${canonicalString(key)}:${canonical(record[key], budget, depth + 1)}`).join(",")}}`;
}

const sha256 = (value: string): string => createHash("sha256").update(value, "utf8").digest("hex");

function contractFields(record: JsonRecord): Contract | undefined {
  const { digest: hash, version, compatibleWithCore01 } = record;
  if (!digest(hash) || !identifier(version) || typeof compatibleWithCore01 !== "boolean") return undefined;
  return { digest: hash, version, compatibleWithCore01 };
}

function servedDocument(input: unknown, role: Role): readonly Contract[] | undefined {
  const document = object(input);
  const rows: unknown = document?.pdpp_served_contracts;
  if (!Array.isArray(rows) || rows.length === 0 || rows.length > 64) return undefined;
  const entries: readonly unknown[] = rows;
  const served: Contract[] = [];
  const seen = new Map<string, string>();
  for (const entry of entries) {
    const row = object(entry);
    if (!row || !selector(row.contract)) return undefined;
    const fields = contractFields(row);
    const descriptor = object(row.descriptor);
    if (!fields || !descriptor || descriptor.role !== role || descriptor.contract !== row.contract ||
        descriptor.selector !== (role === "authorization_server" ? "authorization_details.type" : "PDPP-Version") ||
        descriptor.version !== fields.version || descriptor.compatibleWithCore01 !== fields.compatibleWithCore01 ||
        sha256(canonical(descriptor)) !== fields.digest) return undefined;
    const previous = seen.get(row.contract);
    if (previous !== undefined && previous !== fields.digest) return undefined;
    seen.set(row.contract, fields.digest);
    served.push(fields);
  }
  return served;
}

function checkedApproval(input: unknown): Approval | undefined {
  const packet = object(input);
  if (!packet || !exact(packet, ["approvalId", "releaseDigest", "inventoryComplete", "contracts", "routes"])) {
    return undefined;
  }
  const { approvalId, releaseDigest, inventoryComplete, contracts: rawContracts, routes: rawRoutes } = packet;
  if (!identifier(approvalId) || !digest(releaseDigest) || inventoryComplete !== true ||
      !Array.isArray(rawContracts) || rawContracts.length !== 2 ||
      !Array.isArray(rawRoutes) || rawRoutes.length > 64) return undefined;
  const contracts: Contract[] = [];
  const hashes = new Set<string>();
  for (const entry of rawContracts as readonly unknown[]) {
    const row = object(entry);
    if (!row || !exact(row, ["digest", "version", "compatibleWithCore01"])) return undefined;
    const fields = contractFields(row);
    if (!fields || hashes.has(fields.digest)) return undefined;
    hashes.add(fields.digest);
    contracts.push(fields);
  }
  if (!contracts.some((row) => row.version === "0.1" && row.compatibleWithCore01) ||
      !contracts.some((row) => row.version !== "0.1" && !row.compatibleWithCore01)) return undefined;

  const routes: ApprovedRoute[] = [];
  const aliases = new Set<string>();
  for (const entry of rawRoutes as readonly unknown[]) {
    const row = object(entry);
    if (!row || !exact(row, ["requestAlias", "requestedVersion", "originalContractDigest"])) return undefined;
    const { requestAlias, requestedVersion, originalContractDigest } = row;
    if (!identifier(requestAlias) || aliases.has(requestAlias) || !selector(requestedVersion) ||
        (originalContractDigest !== null && (!digest(originalContractDigest) || !hashes.has(originalContractDigest)))) {
      return undefined;
    }
    aliases.add(requestAlias);
    routes.push({ requestAlias, requestedVersion, originalContractDigest });
  }
  return { approvalId, releaseDigest, inventoryComplete, contracts, routes };
}

/**
 * Assemble the suite's inventory receipt from two supplied observations and a separate approved packet.
 * Callers must establish the actual document reads, workload identity and owner approval. The binding here checks
 * their data, not their authenticity. No I/O, receipt wiring or routing observation is performed by this helper.
 */
export function captureContractInventory(ctx: CaptureContext): ReleaseContractReceipt | undefined {
  try {
    if (!digest(ctx.buildDigest) || !identifier(ctx.observationId)) return undefined;
    const approved = checkedApproval(ctx.ownerApprovedInventory);
    if (!approved || approved.approvalId === ctx.observationId) return undefined;
    const authorizationServer = servedDocument(ctx.authorizationServer, "authorization_server");
    const resourceServer = servedDocument(ctx.resourceServer, "resource_server");
    if (!authorizationServer || !resourceServer) return undefined;

    // Keep the entire observed inventory. The pinned suite's two-contract shape cannot review a larger release.
    const byDigest = new Map<string, Contract>();
    for (const row of [...authorizationServer, ...resourceServer]) byDigest.set(row.digest, row);
    if (byDigest.size !== 2) return undefined;
    const sortedDigests = [...byDigest.keys()].sort();
    // Draft framing for the independent owner packet: UTF-8 JCS [buildDigest, ...sorted descriptor digests].
    const releaseDigest = sha256(canonical([ctx.buildDigest, ...sortedDigests]));
    if (releaseDigest !== approved.releaseDigest || !approved.contracts.every((row) => {
      const served = byDigest.get(row.digest);
      return served !== undefined && served.version === row.version && served.compatibleWithCore01 === row.compatibleWithCore01;
    })) return undefined;
    return {
      provenance: "independently-observed-release",
      releaseDigest,
      observationId: ctx.observationId,
      inventoryComplete: true,
      approved: { provenance: "release-owner-approved-inventory", ...approved },
      served: [...byDigest.values()].sort((left, right) => left.digest < right.digest ? -1 : left.digest > right.digest ? 1 : 0),
    };
  } catch {
    return undefined;
  }
}
