import { request, type IncomingMessage } from "node:http";
import { z } from "zod";
import type { HostControl } from "../contracts/index.js";
import { HOST_ERRORS, HostError, type HostErrorCode } from "../host/errors.js";

const id = z.uuidv4();
const slot = z.strictObject({
  slotId: id,
  address: z.string().refine((s) => {
    const place = Number(s.split(".")[2]);
    return (
      Number.isInteger(place) &&
      place >= 2 &&
      place <= 254 &&
      s === `10.9.${place}.2`
    );
  }),
  state: z.enum(["starting", "ready", "dead"]),
});
const listing = z
  .strictObject({
    capacity: z.int().min(1).max(253),
    slots: z.array(slot).max(253),
  })
  .refine(
    ({ capacity, slots }) =>
      slots.length <= capacity &&
      new Set(slots.map((s) => s.slotId)).size === slots.length &&
      new Set(slots.map((s) => s.address)).size === slots.length &&
      slots.every((s) => Number(s.address.split(".")[2]) <= capacity + 1),
  );
const event = z.union([
  z.strictObject({ type: z.enum(["ready", "dead"]), slotId: id }),
  z.strictObject({
    type: z.literal("drain"),
    deadlineMs: z
      .int()
      .min(0)
      .max(2 ** 31 - 1),
  }),
]);

// No shared connections, automatic redirects, cookies or decompression.
export function createHostClient(origin: string): HostControl {
  // The launcher flushes headers after subscribing. A list sent any sooner
  // could miss a death between the snapshot and subscription.
  let subscribing: Promise<IncomingMessage> | undefined;
  async function open(
    method: string,
    path: string,
    status: number,
    body?: unknown,
    abort?: AbortSignal,
  ) {
    const timeout = AbortSignal.timeout(
      path === "events" ? 60_000 : status === 201 ? 35_000 : 5000,
    );
    const signal = abort ? AbortSignal.any([abort, timeout]) : timeout;
    const response = await new Promise<IncomingMessage>((resolve, reject) => {
      const call = request(
        origin + "/v1/" + path,
        {
          method,
          signal,
          agent: false,
          maxHeaderSize: 8192,
          headers: body ? { "content-type": "application/json" } : {},
        },
        resolve,
      )
        .once("error", reject)
        .end(JSON.stringify(body));
      if (path === "events") {
        const timer = setTimeout(
          () => call.destroy(new Error("Subscription timed out")),
          5000,
        );
        call.once("response", () => clearTimeout(timer));
        call.once("close", () => clearTimeout(timer));
      }
    });
    if (response.statusCode !== status) {
      const { error } = z
        .strictObject({ error: z.string() })
        .parse(JSON.parse(await read(response)));
      const code = error as HostErrorCode;
      if (
        Object.hasOwn(HOST_ERRORS, code) &&
        HOST_ERRORS[code] === response.statusCode
      )
        throw new HostError(code);
      throw new Error("Unexpected launcher status");
    }
    return response;
  }
  async function empty(method: string, path: string, body?: unknown) {
    if (await read(await open(method, path, 204, body)))
      throw new Error("Unexpected body");
  }
  return {
    async start(signal) {
      const text = await read(
        await open("POST", "sandboxes", 201, undefined, signal),
      );
      return slot.extend({ state: z.literal("ready") }).parse(JSON.parse(text));
    },
    stop: (slotId) => empty("DELETE", "sandboxes/" + id.parse(slotId)),
    async list() {
      await subscribing?.catch(() => undefined);
      return listing.parse(
        JSON.parse(await read(await open("GET", "sandboxes", 200))),
      );
    },
    // The pool reopens this stream and reconciles its list on EOF or failure.
    async *events(signal) {
      const pendingHeaders = open("GET", "events", 200, undefined, signal);
      subscribing = pendingHeaders;
      const response = await pendingHeaders.finally(() => {
        if (subscribing === pendingHeaders) subscribing = undefined;
      });
      let pending = "";
      for await (const chunk of bounded(response)) {
        pending += chunk;
        let end;
        while ((end = pending.indexOf("\n")) >= 0) {
          yield event.parse(JSON.parse(pending.slice(0, end)));
          pending = pending.slice(end + 1);
        }
      }
      if (pending) throw new Error("Incomplete event");
    },
    drained: () => empty("POST", "drained"),
    publishCsr: (bundle) => empty("POST", "tls-csr", bundle),
    tlsChain: async () => read(await open("GET", "tls-chain", 200)),
    metrics: (values) => empty("POST", "metrics", values),
    async kmsDecrypt(input) {
      const text = await read(await open("POST", "kms/decrypt", 200, input));
      return z
        .strictObject({ ciphertextForRecipient: z.base64().min(4) })
        .parse(JSON.parse(text));
    },
  };
}

async function* bounded(response: IncomingMessage) {
  let bytes = 0;
  const decoder = new TextDecoder("utf-8", { fatal: true });
  for await (const chunk of response) {
    bytes += chunk.length;
    if (bytes > 65536) throw new Error("Launcher response too large");
    yield decoder.decode(chunk, { stream: true });
  }
  decoder.decode();
}
async function read(response: IncomingMessage) {
  let text = "";
  for await (const chunk of bounded(response)) text += chunk;
  return text;
}
