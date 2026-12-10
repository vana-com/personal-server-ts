// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// A disposable Personal Server for the cases that change a declaration and then read what the product now publishes.
//
// The product reads its source declarations when it boots (records-bootstrap.ts), so a declaration published through
// POST /pdpp/declarations reaches the views and cursor fields the product answers with only after a restart. The
// measured server is never published to or restarted. A case that needs the change runs on a separate server the
// launcher builds: the case publishes through the product's own operator route, the server is restarted plainly (stop,
// start on the same state), and the case then reads the product's own metadata to see the change in effect.
//
// Nothing here forges product state. The wrapped `fetch` forwards every request and answer unchanged; after the
// product answers 200 to a declaration POST it restarts the disposable server, then reads the product's readiness
// document once so the restart appears among the case's exchanges. The owner's boot credential is new after each
// start, so a request that carries the previous one carries the current one instead; nothing else in a request changes.

import { readFileSync } from "node:fs";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { DisposableTarget, SeededStream, TargetAdapter } from "@pdpp/conformance-suite";
import { launchVanaClockProcess, type VanaClockProcess } from "./vana-ps-clock-process.ts";

type Fetch = typeof fetch;

/** The cases that publish a declaration and read the change in effect (legacy case ids and family case ids). */
export const DISPOSABLE_DECLARATION_CASES: ReadonlySet<string> = new Set([
  "8.L2253b/owner-sync-view-binding",
  "AS-13/view-evolution-does-not-widen-an-issued-grant",
  "8.12-29/owner-list-uses-current-cursor-field",
  "RS-7/owner-sync-eligibility-follows-session-fields-and-view",
  "7-1387-5/read-follows-issued-fields-after-preset-change",
]);

const urlOf = (input: Parameters<Fetch>[0]): string =>
  typeof input === "string" ? input : input instanceof URL ? input.href : input.url;

function replaceBearer(init: RequestInit | undefined, from: string, to: string): RequestInit | undefined {
  if (!init?.headers || from === to) return init;
  const headers = new Headers(init.headers);
  const value = headers.get("authorization");
  if (value !== `Bearer ${from}`) return init;
  headers.set("authorization", `Bearer ${to}`);
  return { ...init, headers };
}

/**
 * `base` with the restart-after-publish the disposable server needs. Requests to other origins pass through.
 * Exported for its unit test.
 */
export function restartAfterPublish(base: Fetch, proc: Pick<VanaClockProcess, "baseUrl" | "ownerBootstrapToken" | "restart">): Fetch {
  const origin = proc.baseUrl;
  const first = proc.ownerBootstrapToken;
  return async (input, init) => {
    const target = urlOf(input);
    const own = target === origin || target.startsWith(`${origin}/`);
    const sent = own && typeof input === "string" ? replaceBearer(init, first, proc.ownerBootstrapToken) : init;
    const reply = await base(input, sent);
    const method = (init?.method ?? (typeof input === "object" && "method" in input ? input.method : "GET")).toUpperCase();
    if (own && method === "POST" && new URL(target).pathname === "/pdpp/declarations" && reply.status === 200) {
      // The answer is read whole before the process stops, so the caller's body does not die with it.
      await reply.clone().arrayBuffer();
      await proc.restart();
      await base(`${origin}/.well-known/oauth-protected-resource`);
    }
    return reply;
  };
}

export interface DisposableTargetOptions {
  readonly bootPath: string;
  /** The measured target's configuration file; the disposable server's adapter is built from the same one. */
  readonly configPath: string;
  readonly env: NodeJS.ProcessEnv;
  readonly operatorToken: string;
  /** Builds a target adapter from a configuration file. */
  readonly create: (configPath: string, env: NodeJS.ProcessEnv) => TargetAdapter;
  readonly launch?: typeof launchVanaClockProcess;
  readonly cases?: ReadonlySet<string>;
}

/** The nested adapter's environment: no further disposable servers, no owner page, no run-wide tunnels. */
function nestedEnv(env: NodeJS.ProcessEnv): NodeJS.ProcessEnv {
  const next: NodeJS.ProcessEnv = { ...env };
  for (const name of [
    "PDPP_VANA_CLOCK_BOOT",
    "PDPP_VANA_ACCOUNT_URL",
    "PDPP_VANA_ACCOUNT_SESSION",
    "PDPP_VANA_ACCOUNT_CHECKOUT",
    "PDPP_VANA_OWNER_KEY",
    "PDPP_VANA_CLIENT_DOCUMENT_TUNNEL",
  ]) delete next[name];
  return next;
}

export function vanaDisposableTarget(options: DisposableTargetOptions): DisposableTarget {
  const cases = options.cases ?? DISPOSABLE_DECLARATION_CASES;
  const launch = options.launch ?? launchVanaClockProcess;
  return {
    matches: (caseId) => cases.has(caseId),
    open: async () => {
      const proc = await launch(options.bootPath, undefined, { operatorToken: options.operatorToken });
      const dir = await mkdtemp(join(tmpdir(), "pdpp-vana-disposable-"));
      const outerFetch = globalThis.fetch;
      let closed = false;
      const close = async (): Promise<void> => {
        if (closed) return;
        closed = true;
        globalThis.fetch = outerFetch;
        try {
          await adapter?.teardown?.();
        } finally {
          try {
            await proc.close();
          } finally {
            await rm(dir, { recursive: true, force: true });
          }
        }
      };
      let adapter: TargetAdapter | undefined;
      try {
        // Adapters take `fetch` when they are built, so the restarting one is in place first.
        globalThis.fetch = restartAfterPublish(outerFetch, proc);
        const raw = JSON.parse(readFileSync(options.configPath, "utf8")) as Record<
          string,
          unknown
        >;
        const { blobFixture: _blobs, ...rest } = raw;
        const configPath = join(dir, "target.json");
        await writeFile(
          configPath,
          JSON.stringify({
            ...rest,
            baseUrl: proc.baseUrl,
            ownerBootstrapToken: proc.ownerBootstrapToken,
            operatorToken: options.operatorToken,
            clientId: proc.clientId,
            redirectUri: proc.redirectUri,
            sourceId: proc.sourceId,
          }),
          { mode: 0o600 }
        );
        adapter = options.create(configPath, nestedEnv(options.env));
        const { streams } = (await adapter.setup()) as { streams: readonly SeededStream[] };
        return { adapter, streams, close };
      } catch (error) {
        await close();
        throw error;
      }
    },
  };
}
