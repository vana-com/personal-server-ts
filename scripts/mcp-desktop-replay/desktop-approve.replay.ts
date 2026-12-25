// Step 2 of the replay, run with the Desktop app's own client code (read-only
// from a unity-surfaces checkout): list the owner's scopes the way the MCP
// approval screen does, split them with `partitionMcpScopes`, and approve the
// pending authorization through `session.approveMcpOAuthAuthorization`.
// Run by replay.mjs through the Desktop checkout's Vitest; not a unit test.
import { writeFileSync } from "node:fs";
import { createDesktopPersonalServer } from "@/services/personalServerAdapter";
// Aliased by vitest.desktop.config.mjs to the checkout's app-runtime source.
import { partitionMcpScopes } from "replay:scope-readiness";

// Vitest globals of the Desktop checkout's own runner.
declare const it: (name: string, fn: () => Promise<void>) => void;
declare const expect: (value: unknown) => { toBeUndefined(): void };

const need = (name: string): string => {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is required`);
  return value;
};

it("approves the MCP authorization with the Desktop client", async () => {
  const port = Number(need("PS_PORT"));
  const session = createDesktopPersonalServer(port, {
    bearerToken: need("PS_OWNER_BEARER"),
  });
  const summaries = await session.listScopes();
  const { readyScopes, indexingScopes } = partitionMcpScopes(summaries);
  const pick = (re: RegExp) => readyScopes.find((scope) => re.test(scope));
  const chosen = [
    pick(/^pdpp\.chatgpt\.conversations$/),
    pick(/^pdpp\.github[-\w]*\.repositories$/),
    pick(/^pdpp\.(meta|instagram)\.profile$/),
  ].filter((scope): scope is string => Boolean(scope));
  const result: Record<string, unknown> = {
    listed: summaries.map((s) => ({
      scope: s.scope,
      dataStatus: s.dataStatus ?? null,
      records: (s as { records?: number | null }).records ?? null,
    })),
    readyScopes,
    indexingScopes,
    chosen,
  };
  try {
    if (chosen.length === 0)
      throw new Error("no ChatGPT/GitHub/Instagram scope is in readyScopes");
    const approval = await session.approveMcpOAuthAuthorization(
      need("MCP_AUTHORIZATION_ID"),
      chosen,
    );
    result.redirectTo = approval.redirectTo ?? null;
  } catch (error) {
    result.approveError =
      error instanceof Error ? error.message : String(error);
    result.approveStatus = (error as { status?: number }).status ?? null;
  }
  writeFileSync(need("REPLAY_OUT"), JSON.stringify(result));
  expect(result.approveError).toBeUndefined();
});
