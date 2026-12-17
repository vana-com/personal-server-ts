// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

export interface CitedRecord {
  readonly id: string;
  readonly item: string;
  readonly condition?: string;
  readonly coreLine?: number;
}
export const FEATURE_ITEMS: Record<string, readonly string[]>;
export function loadTestRecords(load: (rel: string) => Promise<any>): Promise<Map<string, readonly CitedRecord[]>>;
export function tieRefusals(
  declaration: { feature: string; testIds: readonly string[] },
  testRecords: Map<string, readonly CitedRecord[]>,
  aliases?: Record<string, readonly string[]>,
): { test: string; reason: string }[];
