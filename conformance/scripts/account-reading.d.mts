// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

export interface AccountReadingResult {
  readonly commit: string;
  readonly holds: boolean;
  readonly problems: readonly string[];
}
/** git blob of each Account file the evidence was read in; path -> blob ids. */
export const READ_BLOBS: Readonly<Record<string, readonly string[]>>;
export function readAccount(dir: string, options?: { rev?: string; read?: Readonly<Record<string, readonly string[]>> }): AccountReadingResult;
export function readingToken(reading: { commit: string; holds: boolean }): string;
export function parseReadingToken(token: string | undefined): { commit: string; holds: boolean } | null;
