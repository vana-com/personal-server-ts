import { randomUUID } from "node:crypto";
import { createHostedReadAccess } from "@opendatalabs/personal-server-ts-core/hosted-read-access";
import type { McpConnectionRecord } from "@opendatalabs/personal-server-ts-core/mcp";
import type { SealedEnvelope } from "../keys/index.js";
import { KeeperRefused, type ActivityResult } from "../contracts/index.js";
import type { Positions } from "../state/positions.js";
import { createCallbacks, type Callbacks } from "./callbacks.js";
import type { Envelopes } from "./envelope.js";
import type { Clock } from "./clock.js";
import type { CheckedGrants } from "./grants.js";
import type { Identity } from "./identity.js";
import { failure } from "./mcp-answers.js";
import {
  connectPerson,
  PersonRequestTooLarge,
  type PersonLink,
} from "./person-link.js";
import {
  createPool,
  PoolBusy,
  PersonHeld,
  SandboxLost,
  type Pool,
} from "./pool.js";
import { ReadDeadline, type Read } from "./reads.js";
import type { Report } from "./report.js";
import type { FrontPorts, FrontSettings } from "./service.js";

interface Assigned extends PersonLink {
  callbacks: Callbacks;
}
type Sandboxes = Pool<Identity, Assigned>;

export function personPool(
  settings: FrontSettings,
  ports: FrontPorts & { positions: Positions },
  envelopes: Envelopes,
  clock: Clock,
  report: Report,
): Sandboxes {
  const { host, keeper } = ports;
  return createPool<Identity, SealedEnvelope, Assigned>({
    host,
    clock,
    report,
    spare: settings.spare,
    prepare: envelopes.get,
    async assign(person, slot, sealed, signal) {
      const secret = await envelopes.handoff(person, sealed);
      signal.throwIfAborted();
      const session = await keeper
        .assign({ slot, secret })
        .catch((error: unknown) => {
          const refusal =
            error instanceof KeeperRefused ? error.reason : "failed";
          report("handoff-refused", { refusal });
          if (refusal === "failed") throw new SandboxLost();
          throw error;
        });
      if (signal.aborted) {
        await keeper.release(session.sessionId);
        throw signal.reason;
      }
      const key = `${person.id}:${person.epoch}`;
      let usedPositions = false;
      const callbacks = createCallbacks({
        listPositions: (cursor, signal) =>
          ports.positions.list(key, cursor, signal),
        loadPosition(source, signal) {
          usedPositions = true;
          return ports.positions.load(key, source, signal);
        },
        savePosition: (position, signal) =>
          ports.positions.save(key, position, signal),
        person,
        keys: keeper,
        storageUrl: settings.storageUrl,
        gatewayUrl: settings.gatewayUrl,
        report,
      });
      const link = connectPerson({
        session,
        clock,
        onCallback: callbacks.handle,
      });
      void link.closed
        .then(() => keeper.release(session.sessionId))
        .catch(() => report("handoff-refused"));
      return {
        ...link,
        callbacks,
        flush: (ms) => (usedPositions ? link.flushPositions(ms) : undefined),
      };
    },
  });
}

// A completed stream can leave its activity write running after lease release.
// Hand a freed slot directly to the oldest call still within its deadline.
export function createActivitySlots() {
  let available = 200;
  const waiting = new Set<() => void>();
  function release() {
    const next = waiting.values().next().value;
    if (next) next();
    else available++;
  }
  return async (signal: AbortSignal) => {
    if (signal.aborted) return;
    if (available) {
      available--;
      return release;
    }
    return new Promise<typeof release | undefined>((resolve) => {
      const admit = () => {
        waiting.delete(admit);
        signal.removeEventListener("abort", cancel);
        resolve(release);
      };
      const cancel = () => {
        waiting.delete(admit);
        resolve(undefined);
      };
      waiting.add(admit);
      signal.addEventListener("abort", cancel, { once: true });
    });
  };
}

export interface CheckedRequest {
  person: Identity;
  grants: CheckedGrants;
}

export async function dispatch(options: {
  pool: Sandboxes;
  clock: Clock;
  report: Report;
  read: Read;
  connection: McpConnectionRecord;
  message: unknown;
  beginWork(): () => void;
  record(result: ActivityResult): Promise<void>;
}): Promise<Response> {
  const { pool, clock, report, connection, message, read } = options;
  const { signal, deadline } = read;
  const {
    person,
    grants: { live },
  } = read.checked!;
  const access = createHostedReadAccess({ ...person, grants: live });
  const { id, granteeAddress, granteePublicKey } = connection;
  const requestId = randomUUID();
  const lease = await pool.acquire(person, signal);
  const active = AbortSignal.any([signal, lease.ended]);
  let finish = () => {};
  const release = () => {
    active.removeEventListener("abort", release);
    finish();
    lease.release();
  };
  active.addEventListener("abort", release, { once: true });
  try {
    active.throwIfAborted();
    const answer = await lease.link.send({
      requestId,
      deadlineMs: deadline - clock.now(),
      signal: active,
      onStream(stream) {
        finish = lease.link.callbacks.begin(requestId, access, () =>
          read.mayContinue(stream),
        );
      },
      body: {
        message,
        connection: { id, granteeAddress, granteePublicKey, grants: live },
      },
    });
    active.throwIfAborted();
    report("mcp-answer", { requestId, status: answer.status });
    type StreamEnd = "complete" | "failed" | "cancelled";
    const settle = async (end: StreamEnd) => {
      // JSON-RPC client errors also have outcome "failed". Only explicit
      // service failures qualify for a refund.
      const { activity, status } = answer;
      if (
        end === "failed" ||
        (end === "complete" &&
          (status >= 500 ||
            (activity?.outcome === "failed" &&
              (activity.reason === "gateway_down" ||
                activity.reason === "source_loading"))))
      )
        await read.refund?.();
      if (answer.activity)
        await options.record(
          end === "complete"
            ? answer.activity
            : { ...answer.activity, outcome: "failed", count: null },
        );
    };
    const settled = options.beginWork();
    // Transfer the handler's reservation to the stream and its final write.
    const releaseActivity = read.releaseActivity;
    read.releaseActivity = undefined;
    const finishInBackground = (end: StreamEnd) => {
      void settle(end).finally(() => {
        releaseActivity?.();
        settled();
      });
    };
    if (!answer.body) {
      release();
      finishInBackground("complete");
      return new Response(null, { status: answer.status });
    }
    const reader = answer.body.getReader();
    read.streaming = true;
    let finished = false;
    // EOF, reset and lease loss can race. End callback authority synchronously
    // and let only the first event decide the charge and the activity record.
    const done = (end: StreamEnd) => {
      if (finished) return;
      finished = true;
      active.removeEventListener("abort", aborted);
      release();
      read.done();
      finishInBackground(end);
    };
    let controller: ReadableStreamDefaultController<Uint8Array>;
    const aborted = () => {
      done(
        active.reason instanceof SandboxLost ||
          active.reason instanceof ReadDeadline
          ? "failed"
          : "cancelled",
      );
      controller.error(active.reason);
      void reader.cancel().catch(() => undefined);
    };
    const stream = new ReadableStream<Uint8Array>(
      {
        start(c) {
          controller = c;
          active.addEventListener("abort", aborted, { once: true });
        },
        async pull(c) {
          try {
            const chunk = await reader.read();
            if (active.aborted || !read.mayContinue()) return;
            if (chunk.done) {
              done("complete");
              c.close();
            } else c.enqueue(chunk.value);
          } catch (error) {
            if (finished) return;
            done("failed");
            report("mcp-failed", { requestId });
            c.error(error);
          }
        },
        cancel() {
          done("cancelled");
          return reader.cancel();
        },
      },
      { highWaterMark: 0 },
    );
    return new Response(stream, {
      status: answer.status,
      headers: { "content-type": answer.contentType },
    });
  } catch (error) {
    release();
    active.throwIfAborted();
    if (error instanceof SandboxLost) lease.link.close();
    throw error;
  }
}

export function placementFailure(
  message: unknown,
  error: unknown,
  report: Report,
): Response | undefined {
  if (error instanceof PersonRequestTooLarge)
    return failure(message, "This request is too large. Ask for fewer scopes.");
  if (error instanceof PoolBusy) {
    report("mcp-busy");
    return failure(message, "Busy, try again in 15 seconds.");
  }
  if (error instanceof PersonHeld || error instanceof SandboxLost) {
    report("mcp-failed");
    return failure(message, "Your server stopped. Try again in 60 seconds.");
  }
  return undefined;
}
