import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import ts from "typescript";
import { expect, it } from "vitest";

const here = dirname(fileURLToPath(import.meta.url));
const probe = join(here, "profile-contract.probe.ts");

/** The build leaves test files out, so this compiles a module of its own. */
function errorsOf(source: string): string[] {
  const options: ts.CompilerOptions = {
    strict: true,
    noEmit: true,
    target: ts.ScriptTarget.ES2022,
    module: ts.ModuleKind.Node16,
    moduleResolution: ts.ModuleResolutionKind.Node16,
    esModuleInterop: true,
    skipLibCheck: true,
    resolveJsonModule: true,
  };
  const host = ts.createCompilerHost(options);
  const readFile = host.readFile.bind(host);
  const fileExists = host.fileExists.bind(host);
  host.readFile = (name) => (name === probe ? source : readFile(name));
  host.fileExists = (name) => name === probe || fileExists(name);
  const program = ts.createProgram([probe], options, host);
  return ts
    .getPreEmitDiagnostics(program, program.getSourceFile(probe))
    .map((d) => ts.flattenDiagnosticMessageText(d.messageText, "\n"));
}

it("takes a profile where it is applied, and nowhere it would be ignored", () => {
  expect(
    errorsOf(
      `import { mcpStreamableHttpRoutes, type McpRouteDeps } from "../routes/mcp.js";
       import { createHostedMcpExecutor, type HostedMcpExecutorDeps } from "./hosted-execute.js";
       import type { McpProfile } from "@opendatalabs/personal-server-ts-core/mcp";
       declare const routes: McpRouteDeps;
       declare const hosted: HostedMcpExecutorDeps & { profile: McpProfile };
       createHostedMcpExecutor(hosted);
       mcpStreamableHttpRoutes(routes);
       // @ts-expect-error the routes offer every tool
       mcpStreamableHttpRoutes({ ...routes, profile: hosted.profile });
       // @ts-expect-error also when the options come from the executor
       mcpStreamableHttpRoutes(hosted);`,
    ),
  ).toEqual([]);
}, 60_000);
