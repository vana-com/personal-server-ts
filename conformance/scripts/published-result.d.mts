// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

export type Verdict = "none" | "unsigned" | "expired" | "unknown" | "server-changed" | "pins-moved" | "current";
export interface Problem {
  readonly code: Exclude<Verdict, "current">;
  readonly message: string;
  readonly files?: readonly string[];
}
export interface Pins {
  readonly suite: string | undefined;
  readonly personalServer: string | undefined;
  readonly account: string | undefined;
}
export interface Decision {
  readonly verdict: Verdict;
  readonly headline: string;
  readonly problems: readonly Problem[];
  readonly published: Pins;
  readonly pinned: Pins;
  readonly signedStatements: number;
  readonly signedUntil: string | undefined;
  readonly changedFiles: readonly string[];
  readonly productPaths: readonly string[];
}
export function parseSuiteEnv(text: string): Record<string, string>;
export function publishedPins(provenance: unknown, assessment: unknown): Pins;
export function decide(input: { root: string; head?: string; now?: Date }): Decision;
export function render(result: Decision): string;
