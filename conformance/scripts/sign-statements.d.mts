// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

import type { CitedRecord } from "./declaration-ties.mjs";

export function subjectDigest(subject: { party: unknown; artifactSha256: readonly string[]; configSha256: string }): string;
export function declarationPayload(item: Record<string, unknown>): string;
export function checkDeclarations(input: {
  items: readonly unknown[];
  subject: unknown;
  trustRoot: unknown;
  pins: unknown;
  now: Date;
  observedCaseIds?: Set<string>;
  testRecords: Map<string, readonly CitedRecord[]> | undefined;
}): { closed: Record<string, string>; refused: { feature: string; reason: string }[] };
