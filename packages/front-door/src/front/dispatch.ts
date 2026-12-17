import { randomUUID } from "node:crypto";
import { createHostedReadAccess } from "@opendatalabs/personal-server-ts-core/hosted-read-access";
import type { McpConnectionRecord } from "@opendatalabs/personal-server-ts-core/mcp";
import type { SealedEnvelope } from "../keys/index.js";
import { KeeperRefused, type ActivityResult } from "../contracts/index.js";
import { createCallbacks, type Callbacks } from "./callbacks.js";
import type { Envelopes } from "./envelope.js";
import type { Clock } from "./clock.js";
import type { CheckedGrants } from "./grants.js";
import type { Identity } from "./identity.js";
import { failure, revokedScopes, revokedScopesAnswer } from "./mcp-answers.js";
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
import { createPositions } from "./positions.js";
import type { Read } from "./reads.js";
import type { Report } from "./report.js";
import type { FrontPorts, FrontSettings } from "./service.js";

interface Assigned extends PersonLink {
  callbacks: Callbacks;
}
type Sandboxes = Pool<Identity, Assigned>;
const keyOf = ({ id, epoch }: Identity) => `${id}:${epoch}`;

export function personPool(
  settings: FrontSettings,
  ports: FrontPorts,
  envelopes: Envelopes,
  clock: Clock,
  report: Report,
): Sandboxes {
  const { host, keeper } = ports;
  const positions = ports.positions ?? createPositions();
  return createPool<Identity, SealedEnvelope, Assigned>({
    host,
    clock,
    report,
    spare: settings.spare,
    prepare: envelopes.get,
    async assign(person, slot, sealed, signal) {
      const secret = await envelopes.handoff(
        person,
        await positions.of(keyOf(person)),
        sealed,
      );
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
      const callbacks = createCallbacks({
        person,
        keys: keeper,
        storageUrl: settings.storageUrl,
        gatewayUrl: settings.gatewayUrl,
        report,
        savePosition: (position) => positions.save(keyOf(person), position),
      });
      const link = connectPerson({
        session,
        clock,
        onCallback: callbacks.handle,
      });
      void link.closed
        .then(() => keeper.release(session.sessionId))
        .catch(() => report("handoff-refused"));
      return { ...link, callbacks };
    },
  });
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
  record(result: ActivityResult): Promise<void>;
}): Promise<Response> {
  const { pool, clock, report, connection, message, read } = options;
  const { signal, deadline } = read;
  const {
    person,
    grants: { live, dead },
  } = read.checked!;
  const revoked = revokedScopes(message, live, dead);
  if (revoked.length) return revokedScopesAnswer(message, revoked);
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
    if (answer.status >= 500 || answer.activity?.outcome === "failed")
      await read.refund?.();
    if (answer.activity) await options.record(answer.activity);
    active.throwIfAborted();
    report("mcp-answer", { requestId, status: answer.status });
    if (!answer.body) {
      release();
      return new Response(null, { status: answer.status });
    }
    // Revoke synchronously before resetting HTTP/2. Waiting for pipeTo or
    // iterator.return() can otherwise wait behind an indefinitely slow read.
    const reader = answer.body.getReader();
    read.streaming = true;
    const done = () => {
      active.removeEventListener("abort", aborted);
      release();
      read.done();
    };
    let controller: ReadableStreamDefaultController<Uint8Array>;
    const aborted = () => {
      done();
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
              done();
              c.close();
            } else c.enqueue(chunk.value);
          } catch (error) {
            done();
            await read.refund?.();
            report("mcp-failed", { requestId });
            c.error(error);
          }
        },
        cancel() {
          done();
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
