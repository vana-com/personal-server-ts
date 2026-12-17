import { afterEach, describe, expect, it, vi } from "vitest";
import { ServerConfigSchema } from "../../schemas/server-config.js";
import { AdditionsBudget } from "../../additions/budget.js";
import { createStorageStreamSyncBlobs } from "../../stream-sync/blobs.js";
import { createVanaSyncStorageAdapter } from "./vana.js";
import { StorageReadNotSignedError } from "./vana-read-claims.js";
import type { StorageReadAuthorizer } from "./vana-audience.js";

const OWNER = "0x1111111111111111111111111111111111111111";
const URL_PATH = `/v1/chains/14800/blobs/${OWNER}/scope.name/1`;
const BLOB_URL = `https://storage.test${URL_PATH}`;

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

function setup(
  authorizeRead: StorageReadAuthorizer,
  onSigningFailure?: "read-unsigned" | "refuse",
) {
  const sent: RequestInit[] = [];
  const fetchMock = vi.fn(async (_url: string, init: RequestInit) => {
    sent.push(init);
    return new Response(init.method === "HEAD" ? null : new Uint8Array([1]), {
      status: 200,
      headers: { "content-length": "1" },
    });
  });
  const warn = vi.fn();
  const adapter = createVanaSyncStorageAdapter({
    config: ServerConfigSchema.parse({
      gateway: { chainId: 14800 },
      storage: { config: { vana: { apiUrl: "https://storage.test" } } },
    }),
    serverOwner: OWNER,
    serverAccount: { address: OWNER, signMessage: vi.fn() },
    readOnly: { authorizeRead, onSigningFailure },
    logger: { warn },
    fetch: fetchMock as unknown as typeof fetch,
  });
  const reads = {
    download: () => adapter.download(BLOB_URL),
    downloadBounded: (signal?: AbortSignal) =>
      adapter.downloadBounded(
        BLOB_URL,
        new AdditionsBudget(1024, undefined, signal),
      ),
    exists: (signal?: AbortSignal) => adapter.exists(BLOB_URL, signal),
  };
  return { adapter, sent, warn, reads };
}

const authorization = (init: RequestInit) =>
  new Headers(init.headers).get("authorization");

describe("a read whose signing fails goes unsigned, as before read auth", () => {
  it.each([
    [
      "rejects",
      async () => {
        throw new Error("Storage read signing refused (403)");
      },
    ],
    [
      "answers 401",
      async () => {
        throw new Error("Storage read signing refused (401)");
      },
    ],
    [
      "times out",
      async () => {
        throw new DOMException("The operation timed out.", "TimeoutError");
      },
    ],
  ] as const)(
    "when the authorizer %s: one unsigned request each, the read succeeds, one warning",
    async (_name, authorize) => {
      const { sent, warn, reads } = setup(authorize);

      await expect(reads.download()).resolves.toEqual(new Uint8Array([1]));
      await expect(reads.downloadBounded()).resolves.toEqual(
        new Uint8Array([1]),
      );
      await expect(reads.exists()).resolves.toBe(true);

      expect(sent).toHaveLength(3);
      expect(sent.map(authorization)).toEqual([null, null, null]);
      expect(warn).toHaveBeenCalledTimes(1);
      expect(warn.mock.calls[0]![1]).toBe(
        "Storage read signing failed; reading without authorization",
      );
    },
  );

  it("does not wait past its deadline for a hung authorizer, and drops its late claim", async () => {
    vi.useFakeTimers();
    let release!: (claim: string) => void;
    const { sent, warn, reads } = setup(
      () => new Promise<string>((resolve) => (release = resolve)),
    );

    let settled = false;
    const read = reads.exists().finally(() => (settled = true));
    await vi.advanceTimersByTimeAsync(4_999);
    expect(settled).toBe(false);
    expect(sent).toEqual([]);
    await vi.advanceTimersByTimeAsync(1);
    await expect(read).resolves.toBe(true);
    release("Web3Signed late");
    await vi.advanceTimersByTimeAsync(0);

    expect(sent.map(authorization)).toEqual([null]);
    expect(warn).toHaveBeenCalledTimes(1);
  });

  it("suppresses by error name and HTTP status, not by message text, and logs the first message", async () => {
    let call = 0;
    const { warn, reads } = setup(async () => {
      call++;
      // The message varies on every failure (a path, a request id); the
      // status changes once, on the fourth.
      throw Object.assign(new Error(`refused for request ${call}`), {
        status: call < 4 ? 403 : 503,
      });
    });

    for (let i = 0; i < 5; i++) await reads.exists();

    expect(warn).toHaveBeenCalledTimes(2);
    expect(warn.mock.calls.map(([fields]) => fields)).toEqual([
      {
        reason: "Error 403",
        message: "refused for request 1",
        suppressedSinceLastWarning: 0,
      },
      {
        reason: "Error 503",
        message: "refused for request 4",
        suppressedSinceLastWarning: 0,
      },
    ]);
  });

  it("sends nothing when the caller cancels while signing, even from an authorizer that ignores the signal", async () => {
    const { sent, warn, reads } = setup(() => new Promise<string>(() => {}));
    const controller = new AbortController();
    const reason = new DOMException("stop", "AbortError");

    const bounded = reads.downloadBounded(controller.signal);
    const probe = reads.exists(controller.signal);
    controller.abort(reason);

    await expect(bounded).rejects.toBe(reason);
    await expect(probe).rejects.toBe(reason);
    expect(sent).toEqual([]);
    expect(warn).not.toHaveBeenCalled();
  });
});

const refusal = (status: number) =>
  Object.assign(new Error(`Storage read signing refused (${status})`), {
    status,
  });

describe("a read that must be signed is not sent when signing fails", () => {
  it.each<[string, StorageReadAuthorizer]>([
    ["refuses", () => Promise.reject(refusal(403))],
    ["fails", () => Promise.reject(new TypeError("fetch failed"))],
    [
      "throws at once",
      () => {
        throw new Error("no session");
      },
    ],
    ["gives an empty claim", async () => ""],
    ["gives a blank claim", async () => " \t\n"],
    ["gives no claim", async () => undefined as unknown as string],
    ["gives no text", async () => ({}) as unknown as string],
  ])("when the authorizer %s", async (_name, authorize) => {
    const { sent, warn, reads } = setup(authorize, "refuse");

    for (const read of [reads.download, reads.downloadBounded, reads.exists]) {
      await expect(read()).rejects.toBeInstanceOf(StorageReadNotSignedError);
      expect(sent).toEqual([]);
    }
    expect(warn.mock.calls[0]![1]).toBe(
      "Storage read signing failed; the read was not sent",
    );
  });

  it("nor when the signature comes too late", async () => {
    vi.useFakeTimers();
    let release!: (claim: string) => void;
    const { sent, reads } = setup(
      () => new Promise<string>((resolve) => (release = resolve)),
      "refuse",
    );
    const read = reads.downloadBounded().catch((error: unknown) => error);
    await vi.advanceTimersByTimeAsync(5_000);
    expect(await read).toMatchObject({
      name: "StorageReadNotSignedError",
      cause: { name: "TimeoutError" },
    });
    release("Web3Signed late");
    await vi.advanceTimersByTimeAsync(0);
    expect(sent).toEqual([]);
  });

  it("sends a signed read with its claim", async () => {
    const { sent, reads } = setup(async () => "Web3Signed ok", "refuse");
    await reads.download();
    await reads.downloadBounded();
    await reads.exists();
    expect(sent.map(authorization)).toEqual(Array(3).fill("Web3Signed ok"));
  });

  it.each([403, 404])(
    "and a signer's %i never reads as a missing object",
    async (status) => {
      const authorize = vi.fn(() => Promise.reject(refusal(status)));
      const { adapter, sent } = setup(authorize, "refuse");
      const blobs = createStorageStreamSyncBlobs(adapter);
      await expect(blobs.get("scope.name/1")).rejects.toBeInstanceOf(
        StorageReadNotSignedError,
      );
      expect(sent).toEqual([]);
      // Once for the read, once for its probe: a refusal is not retried.
      expect(authorize).toHaveBeenCalledTimes(2);
    },
  );
});
