import { afterEach, describe, expect, it, vi } from "vitest";
import { privateKeyToAccount } from "viem/accounts";
import {
  keyBoundRelaySessionId,
  relayOwnershipProofMessage,
} from "./relay-ownership.js";
import {
  startPsLiteRelayClient,
  type PsLiteRelayClientOptions,
  type PsLiteRelayWebSocket,
} from "./relay.js";
import type { PsLiteRuntime } from "./runtime.js";

// The relay pins the same values (src/ownership-proof.test.ts in
// personal-server-relay), so the two sides cannot drift apart unnoticed.
const account = privateKeyToAccount(`0x${"11".repeat(32)}`);
const SESSION_ID = "k1fcc01fb50d164ef1aa6a480bf8bb35698c5ff458";
const NONCE = "ab".repeat(32);
const SIGNATURE =
  "0xeca581c7e7250458745fc01054003a083bea7e106b1a53ef2e4aaf255cf7061956d9cf98a7d5c1325d8cc319c2601b56770b921b2011897eb1c4e9b0db897b691c";

const proofSigner = {
  signMessage: (message: string) => account.signMessage({ message }),
};

function start(extra: Partial<PsLiteRelayClientOptions> = {}) {
  const sockets: Array<PsLiteRelayWebSocket & { sent: string[] }> = [];
  const client = startPsLiteRelayClient({
    sessionId: SESSION_ID,
    publicSuffix: "relay.vana.com",
    controlUrl: "wss://relay.example",
    runtime: {} as PsLiteRuntime,
    tls: false,
    proofSigner,
    reconnectInitialDelayMs: 1_000,
    webSocketFactory() {
      const socket = {
        binaryType: "arraybuffer",
        readyState: 1,
        OPEN: 1,
        CONNECTING: 0,
        onopen: null,
        onmessage: null,
        onclose: null,
        onerror: null,
        sent: [] as string[],
        send(data: string | Uint8Array) {
          this.sent.push(String(data));
        },
        close() {
          this.readyState = 3;
        },
      };
      sockets.push(socket);
      return socket;
    },
    ...extra,
  });
  const receive = (index: number, message: unknown) =>
    sockets[index].onmessage?.({ data: JSON.stringify(message) });
  return { client, sockets, receive };
}

describe("relay ownership proof", () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it("derives the session id from the server key", async () => {
    expect(await keyBoundRelaySessionId(account.address)).toBe(SESSION_ID);
    expect(await keyBoundRelaySessionId(account.address.toLowerCase())).toBe(
      SESSION_ID,
    );
  });

  it("answers a challenge with a signature over its own host", async () => {
    const { client, sockets, receive } = start();
    sockets[0].onopen?.();
    receive(0, {
      type: "session.challenge",
      nonce: NONCE,
      host: "elsewhere.example",
    });
    await vi.waitFor(() => expect(sockets[0].sent).toHaveLength(1));
    expect(JSON.parse(sockets[0].sent[0])).toEqual({
      type: "session.proof",
      signature: SIGNATURE,
    });
    client.close();
  });

  it("signs only a nonce of the relay's shape", () => {
    for (const nonce of [
      undefined,
      1,
      "",
      "ab",
      `${NONCE}\nhost: other`,
      NONCE.toUpperCase(),
    ]) {
      expect(relayOwnershipProofMessage("host", nonce)).toBeNull();
    }
  });

  it("sends no proof to a later connection than the one that asked", async () => {
    vi.useFakeTimers();
    let sign!: (signature: string) => void;
    const { client, sockets, receive } = start({
      proofSigner: {
        signMessage: () => new Promise((resolve) => (sign = resolve)),
      },
    });
    sockets[0].onopen?.();
    receive(0, { type: "session.challenge", nonce: NONCE });
    sockets[0].onclose?.({ code: 1006 });
    await vi.advanceTimersByTimeAsync(1_000);
    sockets[1].onopen?.();
    sign(SIGNATURE);
    await vi.advanceTimersByTimeAsync(0);
    expect(sockets[1].sent).toEqual([]);
    client.close();
  });

  it("keeps backing off while the relay refuses it", async () => {
    vi.useFakeTimers();
    const { client, sockets, receive } = start();
    const refuse = (index: number) => {
      sockets[index].onopen?.();
      receive(index, { type: "session.challenge", nonce: NONCE });
      sockets[index].onclose?.({ code: 4401 });
    };
    refuse(0);
    await vi.advanceTimersByTimeAsync(1_000);
    expect(sockets).toHaveLength(2);
    refuse(1);
    await vi.advanceTimersByTimeAsync(1_000);
    expect(sockets).toHaveLength(2);
    await vi.advanceTimersByTimeAsync(1_000);
    expect(sockets).toHaveLength(3);

    // Accepted: the next drop starts from the first delay again.
    sockets[2].onopen?.();
    receive(2, { type: "session.challenge", nonce: NONCE });
    receive(2, { type: "session.ready", issueToken: "token" });
    sockets[2].onclose?.({ code: 1006 });
    await vi.advanceTimersByTimeAsync(1_000);
    expect(sockets).toHaveLength(4);
    client.close();
  });
});
