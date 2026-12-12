import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ServerConfigSchema } from "@opendatalabs/personal-server-ts-core/schemas";
import { describe, expect, it } from "vitest";
import { createUnswitchedServer } from "./account-mode/unswitched-server.test-utils.js";
import type { ServerContext } from "./bootstrap.js";

// Public synthetic signature from the boot-journey fixture. No live login is used.
const FIXTURE_OWNER_SIGNATURE =
  "0xedbb7743cce459345238442dcfb291f234a321d253485eaa58251aa0f28ea8f1410ab988bae2657b689cd24417b41e315efc22ba333024f4a6269c424ded8d361b";
const ACCOUNT = "https://account.example.test";
const PAR_FLAG = "require_pushed_authorization_requests";
const PDPP_METADATA_PATHS = [
  "/.well-known/oauth-authorization-server/pdpp/v1",
  "/pdpp/v1/.well-known/oauth-authorization-server",
] as const;

async function readMetadata(
  app: ServerContext["app"],
  path: string,
): Promise<Record<string, unknown>> {
  const response = await app.request(path);
  expect(response.status, path).toBe(200);
  return (await response.json()) as Record<string, unknown>;
}

describe("published authorization-server metadata on a booted Personal Server", () => {
  it.each([
    ["Account configured", ACCOUNT],
    ["no Account origin", undefined],
  ] as const)("%s", async (_description, accountUrl) => {
    const serverDir = await mkdtemp(join(tmpdir(), "pdpp-as-metadata-mounts-"));
    let ctx: ServerContext | undefined;
    try {
      const declarationPath = join(serverDir, "spotify.json");
      await writeFile(
        declarationPath,
        JSON.stringify({
          source_id: "https://registry.pdpp.dev/connectors/spotify",
          source_kind: "connector",
          version: "2026-08-11",
          streams: [
            {
              name: "top_artists",
              fields: ["id", "source_updated_at"],
              required_fields: ["id"],
              consent_time_field: "source_updated_at",
              schema: {
                properties: {
                  id: { type: "string" },
                  source_updated_at: { type: "string", format: "date-time" },
                },
              },
              primary_key: ["id"],
            },
          ],
        }),
        "utf8",
      );
      const config = ServerConfigSchema.parse({
        tunnel: { enabled: false },
        ...(accountUrl === undefined ? {} : { accountUrl }),
        pdpp: {
          enabled: true,
          declarationPaths: [declarationPath],
          methods: [
            { method_id: "spotify", declaration_path: declarationPath },
          ],
        },
      });
      ctx = await createUnswitchedServer(config, {
        serverDir,
        dataDir: join(serverDir, "data"),
        ownerSignature: FIXTURE_OWNER_SIGNATURE,
        // The bare MCP discovery document is served only when the host names an approval page.
        mcpOAuthApprovalUrl: "https://approve.example.test/mcp",
      });
      for (const path of PDPP_METADATA_PATHS) {
        const metadata = await readMetadata(ctx.app, path);
        if (accountUrl) {
          expect(metadata[PAR_FLAG], path).toBe(true);
          expect(metadata.authorization_endpoint, path).toBe(
            `${accountUrl}/pdpp/authorize`,
          );
          expect(metadata.pushed_authorization_request_endpoint, path).toBe(
            `${accountUrl}/api/pdpp/par`,
          );
        } else {
          expect(Object.hasOwn(metadata, PAR_FLAG), path).toBe(false);
        }
      }
      const mcpPath = "/.well-known/oauth-authorization-server";
      const mcp = await readMetadata(ctx.app, mcpPath);
      expect(mcp.authorization_endpoint, mcpPath).toMatch(
        /\/mcp\/oauth\/authorize$/u,
      );
      expect(Object.hasOwn(mcp, PAR_FLAG), mcpPath).toBe(false);
    } finally {
      try {
        await ctx?.cleanup();
      } finally {
        await rm(serverDir, { recursive: true, force: true });
      }
    }
  });
});
