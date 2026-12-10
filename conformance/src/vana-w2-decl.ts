// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// The published source declaration the declaration checks judge (wave 2, slice decl-a; extends f17).
//
// The Personal Server serves no source declaration of its own. The one declaration a publisher has really published
// for the Spotify source the launcher's seed is modelled on is the PDP-Connect/data-connectors release artifact:
// the source-declaration referrer of the signed connector image `ghcr.io/pdp-connect/connector/spotify:0.1.39`.
// This file pins that artifact by digest and fetches it once from the public registry into a cache directory
// outside the launcher's boot directory. Nothing here reads or writes the product, and nothing here answers a check:
// the suite judges the downloaded bytes, which are the registry's, verified against the pinned SHA-256.
//
// Provenance recorded at pin time (2026-12-09): the referrer manifest was verified with
//   cosign verify --certificate-identity-regexp 'https://github.com/PDP-Connect/data-connectors/.github/workflows/publish-polyfill-connectors.yml@.*'
//                  --certificate-oidc-issuer https://token.actions.githubusercontent.com <REFERRER_MANIFEST>
// (signed by that workflow at refs/heads/main, workflow sha ccdc95b4ab1a0864ae369268fd8718fa0a58653f).
// An operator who names their own file (f17's two variables) overrides this pin.

import { createHash } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, renameSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { homedir } from "node:os";
import { join } from "node:path";
import type { FamilyAdapters } from "@pdpp/conformance-suite";
import { PUBLISHED_DECLARATION_PATH, PUBLISHED_DECLARATION_SHA256, withPublishedDeclaration } from "./vana-fan-f17.ts";

export const PINNED_DECLARATION = {
  registry: "ghcr.io",
  repository: "pdp-connect/connector/spotify",
  connectorImage: "ghcr.io/pdp-connect/connector/spotify:0.1.39",
  connectorImageDigest: "sha256:b3027d9600fed30ff0662307ba0916afc1997f0900af2999cb49e85d15d6d0d8",
  referrerManifest: "ghcr.io/pdp-connect/connector/spotify@sha256:6841dcd27abfa1fdec37d5c7fa6512d3e13a2548a56b7dcb5af0446b8d6a78b7",
  referrerArtifactType: "application/vnd.pdpp.connector.source-declaration.v1+json",
  blobSha256: "8f397d02307b736f621ad7e12ed540958d4b8ca528cb4ea284d4f2b8f8d07d14",
  blobBytes: 13750,
} as const;

/** Download the pinned blob from the registry (anonymous pull token, then the blob by digest) to a path; true on success. */
export type FetchBlob = (pin: typeof PINNED_DECLARATION, to: string) => boolean;

const FETCH_SCRIPT = `
const [registry, repository, digest, out] = process.argv.slice(1);
const t = await (await fetch("https://" + registry + "/token?scope=repository:" + repository + ":pull")).json();
const r = await fetch("https://" + registry + "/v2/" + repository + "/blobs/sha256:" + digest, { headers: { authorization: "Bearer " + t.token } });
if (!r.ok) process.exit(2);
(await import("node:fs")).writeFileSync(out, Buffer.from(await r.arrayBuffer()));
`;

export const fetchBlobWithNode: FetchBlob = (pin, to) =>
  spawnSync(process.execPath, ["--input-type=module", "-e", FETCH_SCRIPT, pin.registry, pin.repository, pin.blobSha256, to], {
    stdio: "ignore",
    timeout: 30_000,
  }).status === 0;

function sha256(bytes: Buffer): string {
  return createHash("sha256").update(bytes).digest("hex");
}

/** The cached, digest-checked copy of the pinned artifact; downloads it once. Undefined when it cannot be had. */
export function pinnedDeclarationFile(
  cacheDir: string,
  fetchBlob: FetchBlob = fetchBlobWithNode,
  pin: typeof PINNED_DECLARATION = PINNED_DECLARATION,
): string | undefined {
  const file = join(cacheDir, `${pin.blobSha256}.source-declaration.json`);
  const good = (path: string): boolean => existsSync(path) && sha256(readFileSync(path)) === pin.blobSha256;
  if (good(file)) return file;
  mkdirSync(cacheDir, { recursive: true });
  const part = `${file}.${process.pid}.part`;
  if (!fetchBlob(pin, part) || !good(part)) return undefined;
  renameSync(part, file);
  return file;
}

/**
 * Use the operator's file when one is named (f17); otherwise the pinned published artifact. When neither can be had
 * the families are left as they were, so the declaration checks stop on the named input.
 */
export function withPinnedPublishedDeclaration(
  families: Partial<FamilyAdapters>,
  env: NodeJS.ProcessEnv,
  fetchBlob: FetchBlob = fetchBlobWithNode,
): Partial<FamilyAdapters> {
  if (env[PUBLISHED_DECLARATION_PATH]) return withPublishedDeclaration(families, env);
  const cacheDir = env.PDPP_VANA_PUBLISHED_DECLARATION_CACHE ?? join(homedir(), ".cache", "pdpp-conformance", "published-declarations");
  const file = pinnedDeclarationFile(cacheDir, fetchBlob);
  if (!file) return families;
  return withPublishedDeclaration(families, {
    ...env,
    [PUBLISHED_DECLARATION_PATH]: file,
    [PUBLISHED_DECLARATION_SHA256]: PINNED_DECLARATION.blobSha256,
  });
}
