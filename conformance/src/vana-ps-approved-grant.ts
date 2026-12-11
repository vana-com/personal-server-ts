// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0

/** Return only a single authoritative grant for this completed approval. */
export function completedApprovalGrant(answers: readonly unknown[], callback: string): string | undefined {
  const href = (value: unknown): string | undefined =>
    typeof value === "string" ? URL.parse(value)?.href : undefined;
  const completed = href(callback);
  if (completed === undefined) return undefined;
  const matches = new Set<string>();
  for (const answer of answers) {
    if (answer === null || typeof answer !== "object") continue;
    const { redirect_uri, grant_id } = answer as Record<string, unknown>;
    if (href(redirect_uri) === completed && typeof grant_id === "string" && grant_id.trim().length > 0) {
      matches.add(grant_id);
    }
  }
  return matches.size === 1 ? matches.values().next().value : undefined;
}
