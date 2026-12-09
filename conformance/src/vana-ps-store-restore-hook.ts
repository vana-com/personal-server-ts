// Copyright The PDP-Connect Contributors
// SPDX-License-Identifier: Apache-2.0
//
// TEST HOOK (lane h2): store snapshot restore. Active only when the launch sets VANA_TEST_HOOKS=1; the kit entry
// reads that and passes `testHooks` to the lifecycle fixtures. Nothing here touches product code.
//
// The launcher stops the throwaway Personal Server, copies the authorization store as it is, and starts the
// server again so the test goes on. Later it stops the server, puts the copy back and starts it again. Only the
// store file `pdpp-auth.db` and its sidecars move. The history anchor and the pending-owner-action journal sit
// beside it and are left as they are: that is the restore path the server's durability statement says it detects
// (docs/pdpp-durability-statement.md, "Paths the mechanism detects"). The clock file, the owner key and the
// port record are not touched, so the restarted server is the same owner at the same address.
//
// The hook arranges state and observes files. It never answers for the product: every verdict rests on what the
// restarted server says over its ordinary routes.

import { createHash } from "node:crypto";
import { copyFile, mkdir, readFile, rm } from "node:fs/promises";
import { join } from "node:path";
import type { CapturedRequest, LifecycleFixture } from "@pdpp/conformance-suite";
import { pdppRequest } from "@pdpp/conformance-suite";

/** The test hooks run only when the launch asks for them. */
export function testHooksEnabled(env: NodeJS.ProcessEnv): boolean {
  return env.VANA_TEST_HOOKS === "1";
}

/** The authorization store and the sidecars SQLite keeps beside it while the database is in WAL mode. */
const STORE_FILES = ["pdpp-auth.db", "pdpp-auth.db-wal", "pdpp-auth.db-shm"] as const;
const SNAPSHOT_DIR = "hook-snapshots";

/** A file the store keeps may be absent (no sidecar after a clean stop); any other failure is real. */
const missing = (error: unknown): boolean =>
  typeof error === "object" && error !== null && "code" in error && error.code === "ENOENT";

async function copyIfPresent(from: string, to: string): Promise<boolean> {
  try {
    await copyFile(from, to);
    return true;
  } catch (error) {
    if (missing(error)) return false;
    throw error;
  }
}

interface StoreRestoreProcess {
  restart(whileStopped?: (stateDir: string) => Promise<void>): Promise<void>;
}

/**
 * `captureMain` and `restoreMain` for one disposable server. A snapshot is a stop, a copy of the store files
 * while the server is not running, and a start. A restore is a stop, the store files put back (any file the
 * snapshot did not have is removed, so a later write-ahead log cannot be replayed onto the older database),
 * and a start. A snapshot can be restored more than once.
 */
export function storeSnapshotMembers(process: StoreRestoreProcess): Pick<LifecycleFixture, "captureMain" | "restoreMain"> {
  const taken = new Map<string, readonly string[]>();
  let counter = 0;
  return {
    captureMain: async () => {
      const id = `snapshot-${++counter}`;
      await process.restart(async (stateDir) => {
        const dir = join(stateDir, SNAPSHOT_DIR, id);
        await mkdir(dir, { recursive: true });
        const copied: string[] = [];
        for (const name of STORE_FILES) if (await copyIfPresent(join(stateDir, name), join(dir, name))) copied.push(name);
        if (!copied.includes("pdpp-auth.db")) throw new Error("The disposable server had no authorization store to copy");
        taken.set(id, copied);
      });
      return id;
    },
    restoreMain: async (snapshot) => {
      const names = taken.get(snapshot);
      if (!names) throw new Error("That snapshot was not taken from this disposable server");
      await process.restart(async (stateDir) => {
        const dir = join(stateDir, SNAPSHOT_DIR, snapshot);
        for (const name of STORE_FILES) await rm(join(stateDir, name), { force: true });
        for (const name of names) await copyFile(join(dir, name), join(stateDir, name));
      });
    },
  };
}

interface StagingDeps {
  readonly baseUrl: string;
  readonly clientId: string;
  readonly redirectUri: string;
  readonly ownerToken: () => Promise<string | null>;
  readonly detail: Readonly<Record<string, unknown>>;
  readonly pkce: { readonly verifier: string; readonly challenge: string };
}

type IssuanceAttempt = NonNullable<Awaited<ReturnType<NonNullable<LifecycleFixture["stageSingleUseCode"]>>>>;

const JSON_BODY = { "content-type": "application/json" } as const;

function object(value: unknown): Record<string, unknown> {
  return typeof value === "object" && value !== null ? value as Record<string, unknown> : {};
}

/**
 * `stageSingleUseCode`: the owner's ordinary authorize, review and approve for a single-use selection, stopping
 * before the code is exchanged. The returned attempt is the ordinary code exchange. Null when the server does not
 * take the request through approval (the case then reads Not run, naming that).
 */
export function stageSingleUseCode(deps: StagingDeps): NonNullable<LifecycleFixture["stageSingleUseCode"]> {
  return async (): Promise<IssuanceAttempt | null> => {
    const owner = await deps.ownerToken();
    if (!owner) return null;
    const opened = await pdppRequest(deps.baseUrl, "/pdpp/v1/authorize", {
      method: "POST",
      token: owner,
      headers: JSON_BODY,
      body: JSON.stringify({
        client_id: deps.clientId,
        redirect_uri: deps.redirectUri,
        code_challenge: deps.pkce.challenge,
        code_challenge_method: "S256",
        client_display: { name: "pdpp-conformance-suite" },
        authorization_details: [{ ...deps.detail, access_mode: "single_use" }],
      }),
    });
    const sessionId = object(opened.json).session_id;
    if (opened.status !== 201 || typeof sessionId !== "string") return null;
    const session = encodeURIComponent(sessionId);
    const reviewed = await pdppRequest(deps.baseUrl, `/pdpp/v1/authorize/${session}/review`, { token: owner });
    if (reviewed.status !== 200) return null;
    const review = object(reviewed.json);
    const digest = object(review.review ?? review.recovery).review_digest;
    const approved = await pdppRequest(deps.baseUrl, `/pdpp/v1/authorize/${session}/approve`, {
      method: "POST",
      token: owner,
      headers: JSON_BODY,
      body: JSON.stringify(typeof digest === "string" ? { review_digest: digest } : {}),
    });
    const redirect = object(approved.json).redirect_uri;
    const code = approved.status === 200 && typeof redirect === "string" ? new URL(redirect).searchParams.get("code") : null;
    if (!code) return null;
    return async () => {
      const reply = await pdppRequest(deps.baseUrl, "/pdpp/v1/token", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          code,
          client_id: deps.clientId,
          redirect_uri: deps.redirectUri,
          code_verifier: deps.pkce.verifier,
        }).toString(),
      });
      const request: CapturedRequest = reply.evidence.request;
      return { status: reply.status, body: reply.json, request };
    };
  };
}

/**
 * How the authorization store holds credentials the server really issued. The server is stopped, the store files
 * are read as bytes, and each credential's SHA-256 digest and its raw text are looked for. `digests-only` means
 * every issued credential was found by digest and none by its raw text. Returns null when no digest was found, so
 * the case stays unresolved rather than reading an absence as proof. (Also null when some credential has no digest in
 * the file and none is held raw.)
 */
export async function inspectCredentialStorage(
  process: StoreRestoreProcess,
  credentials: readonly string[],
): Promise<{ readonly inspected: number; readonly representation: "digests-only" | "raw-token-retained" } | null> {
  let result: Awaited<ReturnType<typeof inspectCredentialStorage>> = null;
  await process.restart(async (stateDir) => {
    const bytes = Buffer.concat(
      await Promise.all(STORE_FILES.map((name) => readFile(join(stateDir, name)).catch((error: unknown) => {
        if (missing(error)) return Buffer.alloc(0);
        throw error;
      }))),
    );
    let digests = 0;
    let raw = 0;
    for (const credential of credentials) {
      if (bytes.includes(createHash("sha256").update(credential).digest("hex"))) digests += 1;
      if (bytes.includes(credential)) raw += 1;
    }
    // Every issued credential must be accounted for, or the file says nothing certain about how they are held.
    if (raw === 0 && digests < credentials.length) return;
    if (raw === 0 && digests === 0) return;
    result = { inspected: Math.max(digests, raw), representation: raw > 0 ? "raw-token-retained" : "digests-only" };
  });
  return result;
}
