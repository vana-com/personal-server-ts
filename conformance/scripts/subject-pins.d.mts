// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

export interface WorkloadDigest {
  readonly sha256: string;
  readonly commit: string;
  readonly tree: string;
  /** Present when the digest covers only these paths of the tree (the Personal Server's product). */
  readonly paths?: readonly string[];
  readonly files: number;
  readonly sourceSha256: string;
  readonly changesSha256: string;
  readonly dirty: boolean;
  readonly builtOutputSha256: string | null;
}
/** The Personal Server's product paths inside the tree a run executes. */
export const PRODUCT_PATHS: readonly string[];
export function workloadDigest(dir: string, options?: { builtDir?: string; paths?: readonly string[] }): Promise<WorkloadDigest>;
export function configDigest(files: Record<string, string>): { sha256: string; files: Record<string, string> };
export function sameSubject(
  pins: { artifactSha256: readonly string[]; configSha256: string },
  subject: { artifactSha256?: readonly string[]; configSha256?: string },
): boolean;
export function computePins(input: { personalServer: string; account: string; kit: string; pics: string }): Promise<unknown>;
