import { afterEach, describe, expect, it, vi } from "vitest";
import { fixedModeAuthority } from "@opendatalabs/personal-server-ts-core/test-utils";
import { createBearerTokenPsLiteAuth, createPsLiteRuntime } from "./runtime.js";
import {
  createMemoryPsLiteAccessLogStore,
  createMemoryPsLiteStorage,
  createMemoryPsLiteTokenStore,
} from "./test-support/memory.js";
import { createMockPsLiteGateway } from "./test-support/gateway.js";
import {
  buildHttpResponse,
  createRelayDrainGatedReadFulfillmentReporter,
  decodeDataFrame,
  encodeDataFrame,
  psLiteRelayControlUrl,
  startPsLiteRelayClient,
  type PsLiteReadEvent,
  type PsLiteRelayClientOptions,
  type PsLiteRelayWebSocket,
} from "./relay.js";

type PsLiteRuntimeOptions = Parameters<typeof createPsLiteRuntime>[0];

function createTestRuntime(options: Partial<PsLiteRuntimeOptions> = {}) {
  const accessLogStore = createMemoryPsLiteAccessLogStore();
  const defaults: PsLiteRuntimeOptions = {
    storage: createMemoryPsLiteStorage(),
    gateway: createMockPsLiteGateway(),
    accessLogReader: accessLogStore,
    accessLogWriter: accessLogStore,
    tokenStore: createMemoryPsLiteTokenStore(),
    saveConfig: async () => {},
    stateCapabilities: { config: "memory" },
  };
  return createPsLiteRuntime({
    accountModeAuthority: fixedModeAuthority("unswitched"),
    ...defaults,
    ...options,
    storage: options.storage ?? defaults.storage,
    gateway: options.gateway ?? defaults.gateway,
    accessLogReader: options.accessLogReader ?? defaults.accessLogReader,
    accessLogWriter: options.accessLogWriter ?? defaults.accessLogWriter,
    tokenStore: options.tokenStore ?? defaults.tokenStore,
    saveConfig: options.saveConfig ?? defaults.saveConfig,
    stateCapabilities: {
      ...defaults.stateCapabilities,
      ...options.stateCapabilities,
    },
  });
}

class FakeRelayWebSocket implements PsLiteRelayWebSocket {
  binaryType = "arraybuffer";
  readyState = 1;
  readonly OPEN = 1;
  readonly CONNECTING = 0;
  bufferedAmount = 0;
  onopen: (() => void) | null = null;
  onmessage:
    ((event: { data: string | ArrayBuffer | Uint8Array }) => void) | null =
    null;
  onclose: ((event?: { code?: number; reason?: string }) => void) | null = null;
  onerror: (() => void) | null = null;
  readonly sent: Array<string | Uint8Array> = [];

  send(data: string | Uint8Array): void {
    this.sent.push(data);
  }

  close(code?: number, reason?: string): void {
    this.readyState = 3;
    this.onclose?.({ code, reason });
  }

  receive(data: string | Uint8Array): void {
    this.onmessage?.({ data });
  }
}

function httpRequest(
  method: string,
  target: string,
  headers: Record<string, string>,
  body = "",
): Uint8Array {
  const mergedHeaders = {
    host: "relay.test",
    ...headers,
    "content-length": String(new TextEncoder().encode(body).length),
  };
  const head = [
    `${method} ${target} HTTP/1.1`,
    ...Object.entries(mergedHeaders).map(([key, value]) => `${key}: ${value}`),
    "",
    "",
  ].join("\r\n");
  return new TextEncoder().encode(head + body);
}

function sentDataFrames(socket: FakeRelayWebSocket) {
  return socket.sent
    .filter((message): message is Uint8Array => message instanceof Uint8Array)
    .map((message) => decodeDataFrame(message))
    .filter((frame): frame is NonNullable<typeof frame> => frame !== null);
}

function concatBytes(chunks: Uint8Array[]): Uint8Array {
  const total = chunks.reduce((sum, chunk) => sum + chunk.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
}

async function flushRelayTasks() {
  await new Promise((resolve) => setTimeout(resolve, 0));
}

describe("relay stream lifetime", () => {
  afterEach(() => vi.useRealTimers());

  function deferred<T>() {
    let resolve!: (value: T) => void;
    const promise = new Promise<T>((done) => {
      resolve = done;
    });
    return { promise, resolve };
  }

  function fakeTls() {
    let freed = false;
    const assertLive = () => {
      if (freed) throw new Error("TLS use after free");
    };
    return {
      processTls: vi.fn((payload: Uint8Array) => {
        assertLive();
        return { plaintext: payload, tls: new Uint8Array() };
      }),
      writePlaintext: vi.fn((payload: Uint8Array) => {
        assertLive();
        return { plaintext: new Uint8Array(), tls: payload };
      }),
      close: vi.fn(() => {
        assertLive();
        freed = true;
      }),
    };
  }

  function setup(
    createStream: PsLiteRelayClientOptions["tls"],
    fetch = vi.fn(async () => new Response("ok")),
  ) {
    const sockets: FakeRelayWebSocket[] = [];
    const statuses: string[] = [];
    const logs: string[] = [];
    const client = startPsLiteRelayClient({
      sessionId: "lifetime",
      runtime: { fetch } as ReturnType<typeof createTestRuntime>,
      tls: createStream,
      logger: (line) => logs.push(line),
      onStatus: (status) => statuses.push(status),
      webSocketFactory() {
        const socket = new FakeRelayWebSocket();
        sockets.push(socket);
        return socket;
      },
    });
    return { client, sockets, statuses, logs };
  }

  it("drops completion of a cancelled pending fetch without touching freed TLS", async () => {
    const pending = deferred<Response>();
    const tls = fakeTls();
    const fetch = vi.fn(() => pending.promise);
    const { client, sockets, logs } = setup(
      { createStream: async () => tls },
      fetch,
    );
    const socket = sockets[0];
    socket.receive(JSON.stringify({ type: "stream.open", streamId: 1 }));
    await flushRelayTasks();
    socket.receive(encodeDataFrame(1, httpRequest("GET", "/pending", {})));
    await flushRelayTasks();
    expect(fetch).toHaveBeenCalledTimes(1);
    socket.receive(JSON.stringify({ type: "stream.close", streamId: 1 }));
    const sent = socket.sent.length;
    pending.resolve(new Response("late"));
    await flushRelayTasks();
    expect(tls.close).toHaveBeenCalledTimes(1);
    expect(tls.writePlaintext).not.toHaveBeenCalled();
    expect(socket.sent).toHaveLength(sent);
    expect(logs).not.toContain("TLS use after free");
    client.close();
    client.close();
    expect(tls.close).toHaveBeenCalledTimes(1);
  });

  it("disposes an asynchronously created stream cancelled before creation settles", async () => {
    const pending = deferred<ReturnType<typeof fakeTls>>();
    const tls = fakeTls();
    const { client, sockets } = setup({ createStream: () => pending.promise });
    const socket = sockets[0];
    socket.receive(JSON.stringify({ type: "stream.open", streamId: 1 }));
    socket.receive(encodeDataFrame(1, httpRequest("GET", "/pending", {})));
    socket.receive(JSON.stringify({ type: "stream.close", streamId: 1 }));
    pending.resolve(tls);
    await flushRelayTasks();
    expect(tls.close).toHaveBeenCalledTimes(1);
    expect(tls.processTls).not.toHaveBeenCalled();
    expect(socket.sent).toHaveLength(0);
    client.close();
    expect(tls.close).toHaveBeenCalledTimes(1);
  });

  it("drops old-generation creation and fetch completion without closing a reused stream ID", async () => {
    vi.useFakeTimers();
    const creating = deferred<ReturnType<typeof fakeTls>>();
    const fetching = deferred<Response>();
    const oldTls = fakeTls();
    const lateTls = fakeTls();
    const newTls = fakeTls();
    const createStream = vi
      .fn()
      .mockResolvedValueOnce(oldTls)
      .mockReturnValueOnce(creating.promise)
      .mockResolvedValue(newTls);
    const { client, sockets } = setup(
      { createStream },
      vi.fn(() => fetching.promise),
    );
    const old = sockets[0];
    old.receive(JSON.stringify({ type: "stream.open", streamId: 1 }));
    await vi.advanceTimersByTimeAsync(0);
    old.receive(encodeDataFrame(1, httpRequest("GET", "/pending", {})));
    await vi.advanceTimersByTimeAsync(0);
    old.receive(JSON.stringify({ type: "stream.open", streamId: 2 }));
    old.close();
    await vi.advanceTimersByTimeAsync(1_000);
    const replacement = sockets[1];
    replacement.receive(JSON.stringify({ type: "stream.open", streamId: 1 }));
    await vi.advanceTimersByTimeAsync(0);
    creating.resolve(lateTls);
    fetching.resolve(new Response("stale"));
    await vi.advanceTimersByTimeAsync(0);
    expect(oldTls.writePlaintext).not.toHaveBeenCalled();
    expect(oldTls.close).toHaveBeenCalledTimes(1);
    expect(lateTls.close).toHaveBeenCalledTimes(1);
    expect(newTls.close).not.toHaveBeenCalled();
    expect(replacement.sent).toHaveLength(0);
    client.close();
    expect(newTls.close).toHaveBeenCalledTimes(1);
  });

  it("ignores callbacks from a replaced socket", async () => {
    vi.useFakeTimers();
    const tls = fakeTls();
    const createStream = vi.fn(async () => tls);
    const { client, sockets, statuses } = setup({ createStream });
    const old = sockets[0];
    old.close();
    await vi.advanceTimersByTimeAsync(1_000);
    const current = sockets[1];
    current.onopen?.();
    current.receive(JSON.stringify({ type: "stream.open", streamId: 7 }));
    await vi.advanceTimersByTimeAsync(0);
    const statusCount = statuses.length;
    old.onopen?.();
    old.onerror?.();
    old.receive(JSON.stringify({ type: "stream.close", streamId: 7 }));
    old.receive(JSON.stringify({ type: "stream.open", streamId: 8 }));
    old.receive(encodeDataFrame(7, httpRequest("GET", "/stale", {})));
    old.close(1012, "stale takeover");
    await vi.advanceTimersByTimeAsync(0);
    expect(statuses).toHaveLength(statusCount);
    expect(createStream).toHaveBeenCalledTimes(1);
    expect(tls.close).not.toHaveBeenCalled();
    expect(tls.processTls).not.toHaveBeenCalled();
    expect(current.sent).toHaveLength(0);
    client.close();
  });

  it("detects a silent session and starts reconnect within 15 seconds by default", () => {
    vi.useFakeTimers();
    const { client, sockets } = setup(false);
    sockets[0].onopen?.();
    vi.advanceTimersByTime(2_000);
    expect(sockets[0].sent).toContain(JSON.stringify({ type: "ping" }));
    vi.advanceTimersByTime(13_000);
    expect(sockets).toHaveLength(2);
    client.close();
  });
});

describe("startPsLiteRelayClient", () => {
  it("closes the socket it opened when starting fails", () => {
    const failure = new Error("synthetic status handler failure");
    const socket = new FakeRelayWebSocket();

    expect(() =>
      startPsLiteRelayClient({
        sessionId: "session123",
        runtime: createTestRuntime(),
        tls: false,
        webSocketFactory: () => socket,
        onStatus: () => {
          throw failure;
        },
      }),
    ).toThrow(failure);
    expect(socket.readyState).toBe(3);
  });

  it("adapts PoC relay streams into the browser PS Lite API runtime", async () => {
    const sockets: FakeRelayWebSocket[] = [];
    const runtime = createTestRuntime({
      storage: createMemoryPsLiteStorage(),
      auth: createBearerTokenPsLiteAuth({
        ownerToken: "owner-token",
        builderToken: "builder-token",
      }),
      active: true,
      now: () => new Date("2026-05-08T00:00:00.000Z"),
    });

    const client = startPsLiteRelayClient({
      sessionId: "session123",
      runtime,
      controlUrl: "wss://relay.example",
      tls: false,
      webSocketFactory(url) {
        expect(url).toMatch(
          /^wss:\/\/relay\.example\/browser\/session123\?tag=[0-9a-f]{16}$/,
        );
        const socket = new FakeRelayWebSocket();
        sockets.push(socket);
        return socket;
      },
    });

    expect(client.url).toBe("wss://relay.example/browser/session123");
    const socket = sockets[0];
    socket.receive(JSON.stringify({ type: "session.ready" }));

    socket.receive(JSON.stringify({ type: "stream.open", streamId: 1 }));
    socket.receive(
      encodeDataFrame(
        1,
        httpRequest(
          "POST",
          "/v1/data/instagram.profile",
          {
            authorization: "Bearer owner-token",
            "content-type": "application/json",
          },
          JSON.stringify({ username: "relay_user" }),
        ),
      ),
    );
    await flushRelayTasks();

    socket.receive(JSON.stringify({ type: "stream.open", streamId: 2 }));
    socket.receive(
      encodeDataFrame(
        2,
        httpRequest("GET", "/v1/data/instagram.profile?grantId=grant-1", {
          authorization: "Bearer builder-token",
        }),
      ),
    );
    await flushRelayTasks();

    const frames = sentDataFrames(socket);
    expect(new TextDecoder().decode(frames[0].payload)).toContain(
      "HTTP/1.1 201 Created",
    );

    const readResponse = new TextDecoder().decode(frames[1].payload);
    expect(readResponse).toContain("HTTP/1.1 200 OK");
    expect(readResponse).toContain('"username":"relay_user"');
    expect(
      socket.sent.filter(
        (message) =>
          typeof message === "string" &&
          JSON.parse(message).type === "stream.close",
      ),
    ).toHaveLength(2);
  });

  it("chunks large relay responses instead of sending one oversized frame", async () => {
    const socket = new FakeRelayWebSocket();
    const body = JSON.stringify({ payload: "x".repeat(210_000) });

    startPsLiteRelayClient({
      sessionId: "large-response-session",
      runtime: {
        fetch: async () =>
          new Response(body, {
            status: 200,
            headers: { "content-type": "application/json" },
          }),
      } as ReturnType<typeof createTestRuntime>,
      tls: false,
      webSocketFactory: () => socket,
    });

    socket.receive(JSON.stringify({ type: "session.ready" }));
    socket.receive(JSON.stringify({ type: "stream.open", streamId: 1 }));
    socket.receive(encodeDataFrame(1, httpRequest("GET", "/large", {})));
    await flushRelayTasks();

    const frames = sentDataFrames(socket);
    expect(frames.length).toBeGreaterThan(1);
    for (const frame of frames) {
      expect(frame.payload.length).toBeLessThanOrEqual(16 * 1024);
    }

    const response = new TextDecoder().decode(
      concatBytes(frames.map((frame) => frame.payload)),
    );
    expect(response).toContain("HTTP/1.1 200 OK");
    expect(response).toContain(`content-length: ${body.length}`);
    expect(response.endsWith(body)).toBe(true);
  });

  it("chunks large TLS relay responses and closes only after the final chunk", async () => {
    const socket = new FakeRelayWebSocket();
    const body = JSON.stringify({ payload: "x".repeat(210_000) });
    const closeFlags: boolean[] = [];

    startPsLiteRelayClient({
      sessionId: "large-tls-response-session",
      runtime: {
        fetch: async () =>
          new Response(body, {
            status: 200,
            headers: { "content-type": "application/json" },
          }),
      } as ReturnType<typeof createTestRuntime>,
      webSocketFactory: () => socket,
      tls: {
        async createStream() {
          return {
            processTls(payload) {
              return { plaintext: payload, tls: new Uint8Array() };
            },
            writePlaintext(payload, endStream) {
              closeFlags.push(endStream);
              const expanded = new Uint8Array(payload.length + 1024);
              expanded.set(payload);
              return { plaintext: new Uint8Array(), tls: expanded };
            },
          };
        },
      },
    });

    socket.receive(JSON.stringify({ type: "session.ready" }));
    socket.receive(JSON.stringify({ type: "stream.open", streamId: 1 }));
    await flushRelayTasks();
    socket.receive(encodeDataFrame(1, httpRequest("GET", "/large", {})));
    await flushRelayTasks();

    const frames = sentDataFrames(socket);
    expect(frames.length).toBeGreaterThan(1);
    expect(frames.length).toBeGreaterThan(closeFlags.length);
    for (const frame of frames) {
      expect(frame.payload.length).toBeLessThanOrEqual(16 * 1024);
    }
    expect(closeFlags.length).toBeGreaterThan(1);
    expect(closeFlags.slice(0, -1).every((flag) => flag === false)).toBe(true);
    expect(closeFlags.at(-1)).toBe(true);
  });

  it("returns ps_unavailable over the relay when browser runtime is inactive", async () => {
    const socket = new FakeRelayWebSocket();
    startPsLiteRelayClient({
      sessionId: "session123",
      runtime: createTestRuntime({
        storage: createMemoryPsLiteStorage(),
        active: false,
      }),
      tls: false,
      webSocketFactory: () => socket,
    });

    socket.receive(JSON.stringify({ type: "session.ready" }));
    socket.receive(JSON.stringify({ type: "stream.open", streamId: 1 }));
    socket.receive(
      encodeDataFrame(1, httpRequest("GET", "/v1/data/instagram.profile", {})),
    );
    await flushRelayTasks();

    const [frame] = sentDataFrames(socket);
    const response = new TextDecoder().decode(frame.payload);
    expect(response).toContain("HTTP/1.1 503 Service Unavailable");
    expect(response).toContain("PS_UNAVAILABLE");
  });

  it("accepts an injected TLS adapter for public TCP relay streams", async () => {
    const socket = new FakeRelayWebSocket();
    let closed = false;
    const tlsInputs: unknown[] = [];
    const prepareInputs: unknown[] = [];

    startPsLiteRelayClient({
      sessionId: "session123",
      runtime: createTestRuntime({
        storage: createMemoryPsLiteStorage(),
        active: true,
      }),
      webSocketFactory: () => socket,
      tls: {
        async prepare(input) {
          prepareInputs.push(input);
        },
        async createStream(input) {
          tlsInputs.push(input);
          return {
            processTls(payload) {
              return { plaintext: payload, tls: new Uint8Array() };
            },
            writePlaintext(payload) {
              return { plaintext: new Uint8Array(), tls: payload };
            },
            close() {
              closed = true;
            },
          };
        },
      },
    });

    socket.receive(
      JSON.stringify({ type: "session.ready", issueToken: "issue-token" }),
    );
    await flushRelayTasks();
    socket.receive(JSON.stringify({ type: "stream.open", streamId: 7 }));
    await flushRelayTasks();
    socket.receive(encodeDataFrame(7, httpRequest("GET", "/health", {})));
    await flushRelayTasks();

    expect(prepareInputs).toEqual([
      {
        sessionId: "session123",
        issueToken: "issue-token",
      },
    ]);
    expect(tlsInputs).toEqual([
      {
        sessionId: "session123",
        streamId: 7,
        issueToken: "issue-token",
      },
    ]);
    const [frame] = sentDataFrames(socket);
    expect(new TextDecoder().decode(frame.payload)).toContain(
      "HTTP/1.1 200 OK",
    );
    expect(closed).toBe(true);
  });

  it("builds the same browser control URL as the PoC relay", () => {
    expect(psLiteRelayControlUrl("abc123")).toBe(
      "wss://control.34.16.49.200.sslip.io:8443/browser/abc123",
    );
  });
});

describe("buildHttpResponse binary safety", () => {
  // Regression: response bodies are emitted as a latin1 string (one char code
  // per byte) and the relay must turn them back into bytes via charCodeAt
  // (binaryToBytes), NOT TextEncoder. UTF-8 re-encoding expands every byte
  // >= 0x80 into a multi-byte sequence, corrupting binary payloads — e.g. an
  // OpenPGP-encrypted file then fails downstream with "not a valid OpenPGP
  // message". ASCII/JSON bodies are unaffected, which masked the bug.
  function base64(bytes: Uint8Array): string {
    let binary = "";
    for (const byte of bytes) binary += String.fromCharCode(byte);
    return Buffer.from(binary, "binary").toString("base64");
  }
  function bodyOf(wire: Uint8Array): Uint8Array {
    let head = "";
    for (const byte of wire) head += String.fromCharCode(byte);
    const sep = head.indexOf("\r\n\r\n");
    return wire.slice(sep + 4);
  }

  it("round-trips a binary body through charCodeAt conversion intact", () => {
    // Bytes >= 0x80 incl. an OpenPGP SKESK header (0xc3) and a NUL.
    const body = new Uint8Array([
      0xc3, 0x2e, 0x04, 0x09, 0xff, 0x80, 0x00, 0xfe,
    ]);
    const responseString = buildHttpResponse({
      status: 200,
      headers: { "content-type": "application/octet-stream" },
      body: base64(body),
    });

    // The fixed conversion (binaryToBytes / charCodeAt).
    const wire = Uint8Array.from(responseString, (char) => char.charCodeAt(0));
    expect(Array.from(bodyOf(wire))).toEqual(Array.from(body));

    // The previous buggy conversion (textToBytes / TextEncoder) corrupts it:
    // high bytes balloon into multi-byte UTF-8, so the body no longer matches.
    const corrupted = new TextEncoder().encode(responseString);
    expect(corrupted.length).toBeGreaterThan(wire.length);
    expect(Array.from(bodyOf(corrupted))).not.toEqual(Array.from(body));
  });

  it("round-trips a JSON/text body intact (the conversion supports both)", () => {
    const json = '{"username":"relay_user","emoji_free":true}';
    const body = new TextEncoder().encode(json);
    const responseString = buildHttpResponse({
      status: 200,
      headers: { "content-type": "application/json" },
      body: base64(body),
    });

    const wire = Uint8Array.from(responseString, (char) => char.charCodeAt(0));
    expect(Array.from(bodyOf(wire))).toEqual(Array.from(body));
    expect(new TextDecoder().decode(bodyOf(wire))).toBe(json);
    // content-length must match the actual body bytes for both text and binary.
    const headText = responseString.slice(
      0,
      responseString.indexOf("\r\n\r\n"),
    );
    expect(headText).toContain(`content-length: ${body.length}`);
  });

  it("uses the pre-encoded body override and emits content-encoding + matching content-length (BUI-591 gzip path)", () => {
    const original = new TextEncoder().encode(
      JSON.stringify({
        conversations: Array.from({ length: 50 }, (_, i) => i),
      }),
    );
    // Stand-in for the gzipped body the relay produces (gzip magic + high bytes).
    const encoded = new Uint8Array([
      0x1f, 0x8b, 0x08, 0x00, 0xde, 0xad, 0xbe, 0xef,
    ]);
    const responseString = buildHttpResponse(
      {
        status: 200,
        headers: { "content-type": "application/json" },
        body: base64(original),
      },
      { bodyOverride: encoded, contentEncoding: "gzip" },
    );

    const headText = responseString.slice(
      0,
      responseString.indexOf("\r\n\r\n"),
    );
    expect(headText.toLowerCase()).toContain("content-encoding: gzip");
    // content-length must reflect the encoded body, not the original.
    expect(headText).toContain(`content-length: ${encoded.length}`);
    const wire = Uint8Array.from(responseString, (char) => char.charCodeAt(0));
    expect(Array.from(bodyOf(wire))).toEqual(Array.from(encoded));
  });

  it("drops the upstream content-length so the gzip response carries exactly one, matching the compressed body (BUI-591)", () => {
    const original = new TextEncoder().encode(
      JSON.stringify({
        conversations: Array.from({ length: 50 }, (_, i) => i),
      }),
    );
    const encoded = new Uint8Array([
      0x1f, 0x8b, 0x08, 0x00, 0xde, 0xad, 0xbe, 0xef,
    ]);
    const responseString = buildHttpResponse(
      {
        status: 200,
        headers: {
          "content-type": "application/json",
          // The core raw-data path sets Content-Length; the bridge lowercases it.
          // This is the original (uncompressed) length — it must not survive.
          "content-length": String(original.length),
        },
        body: base64(original),
      },
      { bodyOverride: encoded, contentEncoding: "gzip" },
    );

    const headText = responseString.slice(
      0,
      responseString.indexOf("\r\n\r\n"),
    );
    const contentLengthLines = headText
      .split("\r\n")
      .filter((line) => line.toLowerCase().startsWith("content-length:"));
    expect(contentLengthLines).toEqual([`content-length: ${encoded.length}`]);
    // The stale uncompressed length must not appear anywhere in the head.
    expect(headText).not.toContain(`content-length: ${original.length}`);
  });
});

describe("startPsLiteRelayClient resilience", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  function startWithSockets(extra: Partial<PsLiteRelayClientOptions> = {}) {
    const sockets: FakeRelayWebSocket[] = [];
    const client = startPsLiteRelayClient({
      sessionId: "s1",
      runtime: createTestRuntime(),
      controlUrl: "wss://relay.example",
      tls: false,
      reconnectInitialDelayMs: 1_000,
      reconnectMaxDelayMs: 5_000,
      heartbeatIntervalMs: 1_000,
      heartbeatTimeoutMs: 2_500,
      webSocketFactory() {
        const socket = new FakeRelayWebSocket();
        sockets.push(socket);
        return socket;
      },
      ...extra,
    });
    return { sockets, client };
  }

  function pingCount(socket: FakeRelayWebSocket): number {
    return socket.sent.filter(
      (message): message is string =>
        typeof message === "string" &&
        (JSON.parse(message) as { type?: string }).type === "ping",
    ).length;
  }

  it("reconnects with backoff after an unexpected socket close", () => {
    vi.useFakeTimers();
    const { sockets } = startWithSockets();
    sockets[0].onopen?.();
    expect(sockets).toHaveLength(1);

    // Relay drops the connection (NOT an intentional client.close()).
    sockets[0].close();
    expect(sockets).toHaveLength(1); // reconnect is scheduled, not immediate

    vi.advanceTimersByTime(1_000); // reconnectInitialDelayMs elapses
    expect(sockets).toHaveLength(2); // reconnected
  });

  it("force-reconnects a half-open socket when pongs stop (heartbeat timeout)", () => {
    vi.useFakeTimers();
    const { sockets } = startWithSockets();
    sockets[0].onopen?.();

    vi.advanceTimersByTime(1_000); // first heartbeat tick → ping
    expect(pingCount(sockets[0])).toBeGreaterThanOrEqual(1);

    // No frame ever arrives → the timeout window (measured from the first
    // unanswered ping) expires on a later on-schedule tick, which force-closes
    // the stale socket and schedules a reconnect.
    vi.advanceTimersByTime(3_000);
    vi.advanceTimersByTime(1_000); // reconnect backoff elapses
    expect(sockets.length).toBeGreaterThanOrEqual(2);
  });

  it("closes 4000 heartbeat_timeout and reconnects when a sent ping draws no frames for the full window (BUI-665 regression guard)", () => {
    vi.useFakeTimers();
    const { sockets } = startWithSockets();
    sockets[0].onopen?.();
    const closeSpy = vi.spyOn(sockets[0], "close");

    vi.advanceTimersByTime(1_000); // tick 1 → ping goes out, never answered
    expect(pingCount(sockets[0])).toBe(1);

    // On-schedule ticks at 2s/3s stay inside the 2.5s window; the 4s tick sees
    // the ping unanswered for 3s of wall clock → genuinely dead.
    vi.advanceTimersByTime(3_000);
    expect(closeSpy).toHaveBeenCalledWith(4000, "heartbeat_timeout");

    vi.advanceTimersByTime(1_000); // reconnect backoff elapses
    expect(sockets).toHaveLength(2);
  });

  it("does not close a healthy socket when the throttled timer fires late but frames arrived (BUI-665)", () => {
    vi.useFakeTimers();
    const { sockets } = startWithSockets();
    sockets[0].onopen?.();

    vi.advanceTimersByTime(1_000); // tick 1 → ping
    sockets[0].receive(JSON.stringify({ type: "pong" }));

    // Chrome throttles background-tab timers to >= 1/min: the clock jumps 60s
    // with no ticks, then a single late tick fires. The elapsed time is far
    // past heartbeatTimeoutMs, but the last ping WAS answered — the old
    // cadence-based check killed this healthy socket (727/763 disconnects).
    vi.setSystemTime(Date.now() + 60_000);
    vi.advanceTimersByTime(1_000);

    expect(sockets).toHaveLength(1); // no reconnect churn
    expect(sockets[0].readyState).toBe(1); // still OPEN
  });

  it("treats any relay frame as liveness — data frames without pongs keep the socket open (BUI-665)", () => {
    vi.useFakeTimers();
    const { sockets } = startWithSockets();
    sockets[0].onopen?.();

    vi.advanceTimersByTime(1_000); // tick 1 → ping
    // Only relay traffic arrives — never a pong. Ticks fire off-schedule
    // (throttled), so elapsed-since-last-pong is huge on every check.
    sockets[0].receive(encodeDataFrame(1, new Uint8Array([1, 2, 3])));
    vi.setSystemTime(Date.now() + 60_000);
    sockets[0].receive(encodeDataFrame(1, new Uint8Array([4, 5, 6])));
    vi.advanceTimersByTime(1_000); // late tick finds recent frames → alive

    expect(sockets).toHaveLength(1);
    expect(sockets[0].readyState).toBe(1);
  });

  it("gives a late tick with an expired window one grace ping, then closes if the tunnel stays silent (BUI-665)", () => {
    vi.useFakeTimers();
    const { sockets } = startWithSockets();
    sockets[0].onopen?.();
    const closeSpy = vi.spyOn(sockets[0], "close");

    vi.advanceTimersByTime(1_000); // tick 1 → ping, never answered
    const pingsAfterFirstTick = pingCount(sockets[0]);

    // Late tick with the window long expired: throttling, not deadness. The
    // client probes with a fresh ping instead of closing.
    vi.setSystemTime(Date.now() + 60_000);
    vi.advanceTimersByTime(1_000);
    expect(sockets[0].readyState).toBe(1);
    expect(pingCount(sockets[0])).toBe(pingsAfterFirstTick + 1);
    expect(closeSpy).not.toHaveBeenCalled();

    // The fresh ping also draws no frame for another full wall-clock window →
    // the tunnel really is dead, even from a throttled tab.
    vi.setSystemTime(Date.now() + 60_000);
    vi.advanceTimersByTime(1_000);
    expect(closeSpy).toHaveBeenCalledWith(4000, "heartbeat_timeout");
  });

  it("stops for good when the relay replaces the session (close 1012)", () => {
    vi.useFakeTimers();
    const statuses: string[] = [];
    const { sockets } = startWithSockets({
      onStatus: (status) => statuses.push(status),
    });
    sockets[0].onopen?.();

    // Another tab claimed the same sessionId; the relay evicts this side.
    sockets[0].close(1012, "session replaced");
    vi.advanceTimersByTime(60_000);
    expect(sockets).toHaveLength(1); // no reconnect — ever
    expect(statuses).toContain("replaced");
    expect(statuses).not.toContain("disconnected");
  });

  it("cancels an already-scheduled reconnect when a 1012 lands mid-backoff", () => {
    vi.useFakeTimers();
    const statuses: string[] = [];
    const { sockets } = startWithSockets({
      onStatus: (status) => statuses.push(status),
    });
    sockets[0].onopen?.();

    // First an ordinary drop schedules a reconnect...
    sockets[0].close();
    // ...then, before the backoff elapses, a 1012 takeover arrives.
    sockets[0].close(1012, "session replaced");
    vi.advanceTimersByTime(60_000);

    // The pending reconnect timer must have been cancelled: no new socket.
    expect(sockets).toHaveLength(1);
    expect(statuses).toContain("replaced");
  });

  it("does not reconnect after an intentional close()", () => {
    vi.useFakeTimers();
    const statuses: string[] = [];
    const { sockets, client } = startWithSockets({
      onStatus: (status) => statuses.push(status),
    });
    sockets[0].onopen?.();

    client.close();
    vi.advanceTimersByTime(10_000);
    expect(sockets).toHaveLength(1);
    expect(statuses).toContain("closed");
  });

  it("forwards the WebSocket close code to onStatus", () => {
    vi.useFakeTimers();
    const events: { status: string; code?: number }[] = [];
    const { sockets } = startWithSockets({
      onStatus: (status, detail) => events.push({ status, code: detail?.code }),
    });
    sockets[0].onopen?.();

    // An abnormal drop carries its close code through to consumers...
    sockets[0].close(1006, "abnormal");
    expect(events).toContainEqual({ status: "disconnected", code: 1006 });

    // ...and a takeover forwards 1012 on the terminal "replaced".
    vi.advanceTimersByTime(60_000);
    const reconnected = sockets.at(-1);
    reconnected?.onopen?.();
    reconnected?.close(1012, "session replaced");
    expect(events).toContainEqual({ status: "replaced", code: 1012 });
  });
});

describe("whenDrained + drain-gated read fulfillment", () => {
  function startClient() {
    const sockets: FakeRelayWebSocket[] = [];
    const client = startPsLiteRelayClient({
      sessionId: "drain1",
      runtime: createTestRuntime(),
      controlUrl: "wss://relay.example",
      tls: false,
      webSocketFactory() {
        const socket = new FakeRelayWebSocket();
        sockets.push(socket);
        return socket;
      },
    });
    return { client, socket: sockets[0] };
  }

  const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

  it("resolves immediately when nothing is in flight", async () => {
    const { client } = startClient();
    await client.whenDrained({ pollIntervalMs: 5, timeoutMs: 100 });
    client.close();
  });

  it("waits for open streams and the socket send buffer to drain", async () => {
    const { client, socket } = startClient();
    socket.receive(JSON.stringify({ type: "session.ready" }));
    socket.receive(JSON.stringify({ type: "stream.open", streamId: 7 }));
    await flushRelayTasks();

    let drained = false;
    const wait = client.whenDrained({ pollIntervalMs: 5 }).then(() => {
      drained = true;
    });

    await sleep(25);
    expect(drained).toBe(false); // stream in flight

    // Stream closes but the socket still holds unflushed response bytes.
    socket.bufferedAmount = 4096;
    socket.receive(JSON.stringify({ type: "stream.close", streamId: 7 }));
    await sleep(25);
    expect(drained).toBe(false); // buffer still flushing

    socket.bufferedAmount = 0;
    await wait;
    expect(drained).toBe(true);
    client.close();
  });

  it("resolves after timeoutMs even when never drained (no deadlock)", async () => {
    const { client, socket } = startClient();
    socket.receive(JSON.stringify({ type: "session.ready" }));
    socket.receive(JSON.stringify({ type: "stream.open", streamId: 9 }));
    await flushRelayTasks();
    await client.whenDrained({ pollIntervalMs: 5, timeoutMs: 50 });
    client.close();
  });

  it("drain-gated reporter defers the report until the relay is drained", async () => {
    const events: unknown[] = [];
    const reporter = {
      report: async (event: never) => {
        events.push(event);
      },
    };

    // Without a relay client the report passes straight through.
    const passthrough = createRelayDrainGatedReadFulfillmentReporter(
      reporter,
      () => undefined,
    );
    await passthrough.report({ grantId: "g0" } as never);
    expect(events).toHaveLength(1);

    // With a relay mid-delivery, the report lands only after drain.
    const { client, socket } = startClient();
    socket.receive(JSON.stringify({ type: "session.ready" }));
    socket.receive(JSON.stringify({ type: "stream.open", streamId: 3 }));
    await flushRelayTasks();

    const gated = createRelayDrainGatedReadFulfillmentReporter(
      reporter,
      () => client,
    );
    const pending = gated.report({ grantId: "g1" } as never);
    await sleep(25);
    expect(events).toHaveLength(1); // still deferred: stream open

    socket.receive(JSON.stringify({ type: "stream.close", streamId: 3 }));
    await pending;
    expect(events).toHaveLength(2); // delivered -> reported
    client.close();
  });
});

describe("buildHttpResponse framing", () => {
  // The relay sends the whole body it buffered, framed by content-length.
  // Transfer-Encoding belongs to the hop between the runtime and the relay:
  // copied onward, it would make the client parse the body as chunks.
  it("drops an upstream transfer-encoding", () => {
    const json = '{"records":[]}';
    const wire = buildHttpResponse({
      status: 200,
      headers: {
        "content-type": "application/json",
        "Transfer-Encoding": "chunked",
      },
      body: Buffer.from(json).toString("base64"),
    });
    const head = wire.slice(0, wire.indexOf("\r\n\r\n")).toLowerCase();
    expect(head).not.toContain("transfer-encoding");
    expect(head).toContain(`content-length: ${json.length}`);
    expect(wire.slice(wire.indexOf("\r\n\r\n") + 4)).toBe(json);
  });
});

describe("read-reliability events", () => {
  afterEach(() => vi.unstubAllGlobals());

  type FetchFn = (request: Request) => Promise<Response>;

  function startEventClient(
    fetch: FetchFn,
    extra: Partial<PsLiteRelayClientOptions> = {},
  ) {
    const sockets: FakeRelayWebSocket[] = [];
    const urls: string[] = [];
    const events: PsLiteReadEvent[] = [];
    const client = startPsLiteRelayClient({
      sessionId: "evt1",
      runtime: { fetch } as unknown as ReturnType<typeof createTestRuntime>,
      controlUrl: "wss://relay.example",
      tls: false,
      reconnectInitialDelayMs: 1_000,
      onReadEvent: (event) => events.push(event),
      webSocketFactory(url) {
        urls.push(url);
        const socket = new FakeRelayWebSocket();
        sockets.push(socket);
        return socket;
      },
      ...extra,
    });
    sockets[0].receive(JSON.stringify({ type: "session.ready" }));
    return { client, sockets, urls, events };
  }

  async function sendRequest(
    socket: FakeRelayWebSocket,
    target: string,
    {
      method = "GET",
      headers = {},
      streamId = 1,
      streamRef,
    }: {
      method?: string;
      headers?: Record<string, string>;
      streamId?: number;
      streamRef?: unknown;
    } = {},
  ) {
    socket.receive(
      JSON.stringify({
        type: "stream.open",
        streamId,
        ...(streamRef !== undefined ? { streamRef } : {}),
      }),
    );
    socket.receive(
      encodeDataFrame(streamId, httpRequest(method, target, headers)),
    );
    // Wait for the response to finish (gzip takes several macrotasks under
    // load); requests that stay pending give up after a bounded wait.
    const closedThisStream = () =>
      socket.sent.some(
        (message) =>
          typeof message === "string" &&
          JSON.parse(message).type === "stream.close" &&
          JSON.parse(message).streamId === streamId,
      );
    for (let tick = 0; tick < 200 && !closedThisStream(); tick += 1) {
      await flushRelayTasks();
    }
    await flushEvents();
  }

  // Read events are dispatched in later macrotasks, one per event.
  async function flushEvents() {
    for (let tick = 0; tick < 8; tick += 1) await flushRelayTasks();
  }

  function wireText(socket: FakeRelayWebSocket, streamId = 1): string {
    return new TextDecoder().decode(
      concatBytes(
        sentDataFrames(socket)
          .filter((frame) => frame.streamId === streamId)
          .map((frame) => frame.payload),
      ),
    );
  }

  const json = (body: unknown, status = 200, headers = {}) =>
    new Response(JSON.stringify(body), {
      status,
      headers: { "content-type": "application/json", ...headers },
    });

  it("sends a fresh 16-hex ?tag= per connection and reports it in onStatus", () => {
    vi.useFakeTimers();
    try {
      const statuses: Array<{ status: string; connTag?: string }> = [];
      const { sockets, urls } = startEventClient(async () => json({}), {
        onStatus: (status, detail) =>
          statuses.push({ status, connTag: detail?.connTag }),
      });
      sockets[0].onopen?.();
      sockets[0].close(1006, "abnormal");
      vi.advanceTimersByTime(1_000);
      expect(urls).toHaveLength(2);
      const tags = urls.map((url) =>
        new URL(url.replace(/^wss:/, "https:")).searchParams.get("tag"),
      );
      for (const [index, url] of urls.entries()) {
        expect(url.startsWith("wss://relay.example/browser/evt1?tag=")).toBe(
          true,
        );
        expect(tags[index]).toMatch(/^[0-9a-f]{16}$/);
      }
      expect(tags[0]).not.toBe(tags[1]);
      expect(statuses[0]).toEqual({ status: "connecting", connTag: tags[0] });
      expect(statuses).toContainEqual({
        status: "disconnected",
        connTag: tags[0],
      });
      expect(statuses.at(-1)).toEqual({
        status: "connecting",
        connTag: tags[1],
      });
    } finally {
      vi.useRealTimers();
    }
  });

  it("keeps psLiteRelayControlUrl compatible and appends an optional tag", () => {
    expect(psLiteRelayControlUrl("abc", "wss://r.example/")).toBe(
      "wss://r.example/browser/abc",
    );
    expect(psLiteRelayControlUrl("abc", "wss://r.example", "00ff")).toBe(
      "wss://r.example/browser/abc?tag=00ff",
    );
  });

  it("emits received + finished once for a data read, keyed on the relay streamRef", async () => {
    const { sockets, urls, events } = startEventClient(async () =>
      json({ data: { username: "a" } }),
    );
    const streamRef = "3f2b8c1e-0000-4000-8000-000000000001";
    await sendRequest(sockets[0], "/v1/data/instagram.profile?grantId=g-1", {
      streamRef,
    });
    const connTag = new URL(
      urls[0].replace(/^wss:/, "https:"),
    ).searchParams.get("tag");
    expect(events.map((event) => event.type)).toEqual([
      "ps_read_received",
      "ps_read_finished",
    ]);
    expect(events[0]).toEqual({
      type: "ps_read_received",
      at: expect.any(Number),
      readRef: `${streamRef}:0`,
      streamRef,
      connTag,
      scope: "instagram.profile",
      method: "GET",
      appVisibility: "unknown",
    });
    const finished = events[1];
    expect(finished).toMatchObject({
      type: "ps_read_finished",
      readRef: `${streamRef}:0`,
      streamRef,
      connTag,
      scope: "instagram.profile",
      method: "GET",
      status: 200,
      outcome: "ok",
      gzip: false,
    });
    // No document here: the visibility source never knew, so no hiddenDuring
    // rather than a false "visible throughout".
    expect("hiddenDuring" in finished).toBe(false);
    if (finished.type !== "ps_read_finished") throw new Error("unreachable");
    expect(finished.bytesOut).toBe(
      new TextEncoder().encode(wireText(sockets[0])).length,
    );
    expect(finished.durationMs).toBeGreaterThanOrEqual(0);
    // `at` is when the fact happened, not when the deferred hook ran.
    expect(finished.at).toBeGreaterThanOrEqual(events[0].at);
    expect(finished.at - events[0].at).toBe(finished.durationMs);
    expect(JSON.stringify(events)).not.toContain("g-1");
  });

  it("stamps `at` when the fact happens, not when the deferred hook runs", async () => {
    let now = 1_762_770_000_000;
    const clock = vi.spyOn(Date, "now").mockImplementation(() => now);
    try {
      let release!: (response: Response) => void;
      const { sockets, events } = startEventClient(
        () =>
          new Promise<Response>((resolve) => {
            release = resolve;
          }),
      );
      await sendRequest(sockets[0], "/v1/data/a.b");
      expect(events[0].at).toBe(1_762_770_000_000);
      now = 1_762_770_000_750;
      release(json({ data: 1 }));
      // Let the response be written (finishRead runs there) ...
      const closed = () =>
        sockets[0].sent.some(
          (message) =>
            typeof message === "string" &&
            JSON.parse(message).type === "stream.close",
        );
      for (let tick = 0; tick < 200 && !closed(); tick += 1) {
        await flushRelayTasks();
      }
      // ... then move the clock before the deferred hook runs: the event must
      // keep the finish time, not the dispatch time.
      now = 1_762_770_009_000;
      await flushEvents();
      expect(events[1]).toMatchObject({
        at: 1_762_770_000_750,
        durationMs: 750,
      });
    } finally {
      clock.mockRestore();
    }
  });

  it("uses the host's visibility source and omits hiddenDuring while it is unknown", async () => {
    // A document is present but is not the app (headless WebView): the host
    // says so and the document is ignored.
    const listeners = new Set<() => void>();
    vi.stubGlobal("document", {
      visibilityState: "visible",
      addEventListener: (_: string, listener: () => void) =>
        listeners.add(listener),
      removeEventListener: (_: string, listener: () => void) =>
        listeners.delete(listener),
    });
    let visibility: "visible" | "hidden" | "unknown" = "unknown";
    const { sockets, events } = startEventClient(
      async () => json({ data: 1 }),
      { appVisibility: () => visibility },
    );
    expect(listeners.size).toBe(0);
    await sendRequest(sockets[0], "/v1/data/a.b");
    expect(events[0]).toMatchObject({ appVisibility: "unknown" });
    expect("hiddenDuring" in events[1]).toBe(false);

    visibility = "hidden";
    await sendRequest(sockets[0], "/v1/data/a.b", { streamId: 2 });
    expect(events[2]).toMatchObject({ appVisibility: "hidden" });
    expect(events[3]).toMatchObject({ hiddenDuring: true });
  });

  it("falls back to a local uuid read ref when the relay sends no (or a bad) streamRef", async () => {
    const { sockets, events } = startEventClient(async () => json({ data: 1 }));
    await sendRequest(sockets[0], "/v1/data/a.b", { streamRef: { bad: 1 } });
    expect(events[0].readRef).toMatch(/^[0-9a-f-]{36}:0$/);
    expect("streamRef" in events[0]).toBe(false);
    expect(events[1].readRef).toBe(events[0].readRef);
  });

  it.each([
    ["ok", 200, { data: { items: [1] } }],
    ["empty", 200, { data: [] }],
    ["empty", 200, { data: { sleep: [], readiness: [] } }],
    ["empty", 200, []],
    ["denied", 403, { error: "forbidden" }],
    ["denied", 401, { error: "unauthorized" }],
    ["payment_required", 402, { accepts: [] }],
    ["not_found", 404, { error: "missing" }],
    ["error", 500, { error: "boom" }],
  ] as const)("classifies %s for status %i", async (outcome, status, body) => {
    const { sockets, events } = startEventClient(async () =>
      json(body, status),
    );
    await sendRequest(sockets[0], "/v1/data/oura.sleep");
    expect(events).toHaveLength(2);
    expect(events[1]).toMatchObject({ outcome, status });
  });

  it("treats a non-JSON 2xx body as ok", async () => {
    const { sockets, events } = startEventClient(
      async () =>
        new Response(new Uint8Array([0x7b, 0x7d]), {
          headers: { "content-type": "application/octet-stream" },
        }),
    );
    await sendRequest(sockets[0], "/v1/data/files.doc?content=raw");
    expect(events[1]).toMatchObject({ outcome: "ok", scope: "files.doc" });
  });

  it("reports handler_error once when the runtime throws", async () => {
    const { sockets, events } = startEventClient(async () => {
      throw new Error("runtime exploded");
    });
    await sendRequest(sockets[0], "/v1/data/a.b");
    expect(events.map((event) => event.type)).toEqual([
      "ps_read_received",
      "ps_read_finished",
    ]);
    expect(events[1]).toMatchObject({ outcome: "handler_error", bytesOut: 0 });
    expect("status" in events[1]).toBe(false);
  });

  it("reports stream_closed when the relay closes the stream mid-read", async () => {
    let release!: (response: Response) => void;
    const { sockets, events } = startEventClient(
      () =>
        new Promise<Response>((resolve) => {
          release = resolve;
        }),
    );
    await sendRequest(sockets[0], "/v1/data/a.b");
    sockets[0].receive(JSON.stringify({ type: "stream.close", streamId: 1 }));
    await flushEvents();
    expect(events[1]).toMatchObject({ outcome: "stream_closed", bytesOut: 0 });
    release(json({ data: 1 }));
    await flushEvents();
    expect(events).toHaveLength(2);
    expect(sentDataFrames(sockets[0])).toHaveLength(0);
  });

  it("marks hiddenDuring when the page goes hidden mid-read", async () => {
    const listeners = new Set<() => void>();
    const fakeDocument = {
      visibilityState: "visible",
      addEventListener: (_: string, listener: () => void) =>
        listeners.add(listener),
      removeEventListener: (_: string, listener: () => void) =>
        listeners.delete(listener),
    };
    vi.stubGlobal("document", fakeDocument);
    let release!: (response: Response) => void;
    const { client, sockets, events } = startEventClient(
      () =>
        new Promise<Response>((resolve) => {
          release = resolve;
        }),
    );
    await sendRequest(sockets[0], "/v1/data/a.b");
    expect(events[0]).toMatchObject({ appVisibility: "visible" });
    fakeDocument.visibilityState = "hidden";
    for (const listener of listeners) listener();
    fakeDocument.visibilityState = "visible";
    for (const listener of listeners) listener();
    release(json({ data: 1 }));
    await flushEvents();
    expect(events[1]).toMatchObject({ outcome: "ok", hiddenDuring: true });
    client.close();
    expect(listeners.size).toBe(0);
  });

  it("reports gzip and the compressed wire size for large accepted-gzip reads", async () => {
    const big = { data: { text: "x".repeat(10_000) } };
    const { sockets, events } = startEventClient(async () => json(big));
    await sendRequest(sockets[0], "/v1/data/a.b", {
      headers: { "accept-encoding": "gzip" },
    });
    const wireBytes = concatBytes(
      sentDataFrames(sockets[0]).map((frame) => frame.payload),
    );
    expect(events[1]).toMatchObject({
      outcome: "ok",
      gzip: true,
      bytesOut: wireBytes.length,
    });
    expect(wireBytes.length).toBeLessThan(10_000);
  });

  const GRANTEE_OBSERVER = Symbol.for(
    "@opendatalabs/personal-server-ts-core/read-grantee-observer",
  );
  const granteeObserverOf = (request: Request) =>
    (request as unknown as Record<symbol, unknown>)[GRANTEE_OBSERVER] as
      ((ref: Promise<string | undefined>) => void) | undefined;

  it("takes the grantee ref in-process, never from headers", async () => {
    const { sockets, events } = startEventClient(async (request) => {
      granteeObserverOf(request)?.(Promise.resolve("0123456789ab"));
      return json({ data: { a: 1 } }, 200, {
        "x-ps-grantee-ref": "fedcba987654",
      });
    });
    await sendRequest(sockets[0], "/v1/data/a.b", {
      headers: { "x-ps-grantee-ref": "fedcba987654" },
    });
    expect(events[1]).toMatchObject({ granteeRef: "0123456789ab" });
  });

  it("drops a grantee ref that is not owner or 12 lowercase hex", async () => {
    const { sockets, events } = startEventClient(async (request) => {
      granteeObserverOf(request)?.(Promise.resolve("0xDEADBEEF-leak"));
      return json({ data: 1 });
    });
    await sendRequest(sockets[0], "/v1/data/a.b");
    expect(events[1]).toMatchObject({ outcome: "ok" });
    expect("granteeRef" in events[1]).toBe(false);
  });

  it("only attaches the grantee observer to reads", async () => {
    const observed: boolean[] = [];
    const { sockets, events } = startEventClient(async (request) => {
      observed.push(Boolean(granteeObserverOf(request)));
      return json({ ok: true });
    });
    await sendRequest(sockets[0], "/health");
    await sendRequest(sockets[0], "/v1/data", { streamId: 2 });
    await sendRequest(sockets[0], "/v1/data/a.b", {
      method: "POST",
      streamId: 3,
    });
    await sendRequest(sockets[0], "/v1/data/a.b/versions", { streamId: 5 });
    await sendRequest(sockets[0], "/v1/data/a.b/lineage/3", { streamId: 6 });
    await sendRequest(sockets[0], "/v1/data/a.b", {
      method: "HEAD",
      streamId: 7,
    });
    await sendRequest(sockets[0], "/v1/data/a.b?grantId=g1", { streamId: 4 });
    expect(observed).toEqual([false, false, false, false, false, false, true]);
    expect(events.map((event) => event.type)).toEqual([
      "ps_read_received",
      "ps_read_finished",
    ]);
  });

  it.each([
    ["/v1/data/" + "a".repeat(129)],
    ["/v1/data/%E0%A4%A"],
    ["/v1/data/not%20a%20scope"],
    ["/v1/data/<script>"],
  ])("reports scope invalid for %s", async (target) => {
    const { sockets, events } = startEventClient(async () =>
      json({ error: "bad" }, 400),
    );
    await sendRequest(sockets[0], target);
    expect(events[0]).toMatchObject({ scope: "invalid" });
    expect(events[1]).toMatchObject({ scope: "invalid", outcome: "error" });
  });

  it("dispatches events only after the response is written and the stream closed", async () => {
    const closedWhenHookRan: boolean[] = [];
    const holder: { socket?: FakeRelayWebSocket } = {};
    const started = startEventClient(async () => json({ data: 1 }), {
      onReadEvent: () => {
        closedWhenHookRan.push(
          (holder.socket?.sent ?? []).some(
            (message) =>
              typeof message === "string" &&
              JSON.parse(message).type === "stream.close",
          ),
        );
      },
    });
    holder.socket = started.sockets[0];
    await sendRequest(holder.socket, "/v1/data/a.b");
    expect(closedWhenHookRan).toEqual([true, true]);
  });

  it("keeps serving and dispatching when the hook never settles or rejects", async () => {
    const logs: string[] = [];
    const seen: string[] = [];
    let calls = 0;
    const { sockets } = startEventClient(async () => json({ data: 1 }), {
      onReadEvent: (event) => {
        seen.push(event.type);
        calls += 1;
        return (calls === 1
          ? new Promise<void>(() => {})
          : Promise.reject(
              new Error("async analytics down"),
            )) as unknown as void;
      },
      logger: (line) => logs.push(line),
    });
    await sendRequest(sockets[0], "/v1/data/a.b");
    await sendRequest(sockets[0], "/v1/data/a.b", { streamId: 2 });
    expect(wireText(sockets[0], 1)).toContain("HTTP/1.1 200 OK");
    expect(wireText(sockets[0], 2)).toContain("HTTP/1.1 200 OK");
    expect(seen).toHaveLength(4);
    expect(logs.some((line) => line.includes("async analytics down"))).toBe(
      true,
    );
  });

  it("caps the event queue, dropping the oldest and logging the drop count", async () => {
    const logs: string[] = [];
    const { sockets, events } = startEventClient(
      () => new Promise<Response>(() => {}),
      { logger: (line) => logs.push(line) },
    );
    // All requests arrive before any macrotask, so nothing flushes between.
    for (let streamId = 1; streamId <= 250; streamId += 1) {
      sockets[0].receive(JSON.stringify({ type: "stream.open", streamId }));
      sockets[0].receive(
        encodeDataFrame(streamId, httpRequest("GET", "/v1/data/a.b", {})),
      );
    }
    await flushEvents();
    expect(events).toHaveLength(200);
    expect(events.every((event) => event.type === "ps_read_received")).toBe(
      true,
    );
    expect(logs).toContain("relay read events dropped (queue full): 50");
  });

  it("does not let one slow grantee lookup hold back later events", async () => {
    let calls = 0;
    const { sockets, events } = startEventClient(async (request) => {
      calls += 1;
      granteeObserverOf(request)?.(
        calls === 1
          ? new Promise<string | undefined>(() => {})
          : Promise.resolve("0123456789ab"),
      );
      return json({ data: 1 });
    });
    await sendRequest(sockets[0], "/v1/data/a.b", { streamRef: "first" });
    await sendRequest(sockets[0], "/v1/data/a.b", {
      streamId: 2,
      streamRef: "second",
    });
    const finished = events.filter(
      (event) => event.type === "ps_read_finished",
    );
    expect(finished.map((event) => event.readRef)).toEqual(["second:0"]);
    expect(finished[0]).toMatchObject({ granteeRef: "0123456789ab" });
  });

  it("dispatches nothing once the client is closed", async () => {
    const { client, sockets, events } = startEventClient(
      () => new Promise<Response>(() => {}),
    );
    sockets[0].receive(JSON.stringify({ type: "stream.open", streamId: 1 }));
    sockets[0].receive(
      encodeDataFrame(1, httpRequest("GET", "/v1/data/a.b", {})),
    );
    client.close();
    await flushEvents();
    expect(events).toEqual([]);
  });

  it("drops an in-flight event whose grantee lookup resolves after close", async () => {
    let resolveGrantee: (value: string | undefined) => void = () => {};
    const { client, sockets, events } = startEventClient(async (request) => {
      granteeObserverOf(request)?.(
        new Promise<string | undefined>((resolve) => {
          resolveGrantee = resolve;
        }),
      );
      return json({ data: 1 });
    });
    await sendRequest(sockets[0], "/v1/data/a.b");
    // The finished event is already flushed and waiting on the lookup.
    expect(events.map((event) => event.type)).toEqual(["ps_read_received"]);
    client.close();
    resolveGrantee("0123456789ab");
    await flushEvents();
    expect(events.map((event) => event.type)).toEqual(["ps_read_received"]);
  });

  it("keeps serving when the read hook throws", async () => {
    const logs: string[] = [];
    const { sockets } = startEventClient(async () => json({ data: 1 }), {
      onReadEvent: () => {
        throw new Error("analytics down");
      },
      logger: (line) => logs.push(line),
    });
    await sendRequest(sockets[0], "/v1/data/a.b");
    expect(wireText(sockets[0])).toContain("HTTP/1.1 200 OK");
    expect(logs.some((line) => line.includes("analytics down"))).toBe(true);
  });
});
