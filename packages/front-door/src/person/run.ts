/** One life of a person sandbox: wait, become one person's server, end. */
import { connect, type Socket } from "node:net";
import { controlScope } from "@opendatalabs/personal-server-ts-stream-sync";
import { secp256k1 } from "@noble/curves/secp256k1";
import { FIRST_EPOCH, MAX_EPOCH } from "../keys/identity/paths.js";
import {
  createPublicOnlyAccount,
  isOwnerMasterKeySignature,
} from "@opendatalabs/personal-server-ts-core/keys";
import { hexToBytes, isAddress, isHex } from "viem";
import type { OwnerHandoff, PersonKeeper } from "../contracts/index.js";
import { createCallbacks } from "./callbacks.js";
import { createLiveRequests } from "./live-requests.js";
import { createCountingLogger, type Log } from "./log.js";
import { createPersonServer, type PersonServer } from "./person-server.js";
import { createReadOnlyFetch } from "./read-only-fetch.js";
import { serveRequests } from "./requests-server.js";
import type { PersonSettings } from "./settings.js";

function validPosition(value: OwnerHandoff["positions"][number]): boolean {
  if (!value || typeof value !== "object") return false;
  const {
    connector,
    namespace,
    controlVersion,
    logPosition,
    logHash,
    ...extra
  } = value;
  if (typeof connector !== "string" || typeof namespace !== "string")
    return false;
  // The reader uses this same builder. A thrown invalid name refuses the handoff.
  controlScope(connector, namespace);
  return (
    Object.keys(extra).length === 0 &&
    Number.isSafeInteger(controlVersion) &&
    controlVersion >= 0 &&
    Number.isSafeInteger(logPosition) &&
    logPosition >= 0 &&
    (logHash === undefined ||
      (typeof logHash === "string" && /^0x[0-9a-f]{64}$/.test(logHash)))
  );
}

/**
 * Whether the secret is this owner's, on this network. Version 2 is refused: its
 * secret is a random key that names no owner, so nothing here could tell that it
 * was swapped on its way.
 */
async function isSecretOf(
  secret: OwnerHandoff,
  settings: PersonSettings,
): Promise<boolean> {
  const {
    v,
    secretVersion,
    chainId,
    owner,
    serverAddress,
    serverPublicKey,
    epoch,
    positions,
    secret: signature,
    ...extra
  } = secret;
  if (
    Object.keys(extra).length ||
    v !== 1 ||
    secretVersion !== 1 ||
    chainId !== settings.gateway.chainId ||
    !Number.isSafeInteger(epoch) ||
    epoch < FIRST_EPOCH ||
    epoch > MAX_EPOCH ||
    !isAddress(owner, { strict: false }) ||
    !isAddress(serverAddress, { strict: false }) ||
    !isHex(serverPublicKey) ||
    !/^0x04[0-9a-fA-F]{128}$/.test(serverPublicKey) ||
    !isHex(signature) ||
    signature.length !== 132 ||
    !Array.isArray(positions) ||
    !positions.every(validPosition)
  )
    return false;
  // Validate the point as well as the address derived from it.
  secp256k1.ProjectivePoint.fromHex(hexToBytes(serverPublicKey));
  createPublicOnlyAccount({
    address: serverAddress,
    publicKey: serverPublicKey,
  });
  return isOwnerMasterKeySignature(hexToBytes(signature), owner);
}

function dial(path: string): Promise<Socket> {
  return new Promise((resolve, reject) => {
    const socket = connect(path, () => {
      socket.off("error", reject);
      resolve(socket);
    });
    socket.once("error", reject);
  });
}

/**
 * Resolves when the one session of this process is over. Nothing is kept for
 * another person, so the process must end then.
 */
export async function runPerson(options: {
  readonly keeper: PersonKeeper;
  readonly settings: PersonSettings;
  readonly log: Log;
  /** Replaced for the whole process by one that only reads. */
  readonly fetch: typeof fetch;
}): Promise<void> {
  const { keeper, settings, log } = options;
  const { session, secret } = await keeper.assignment();
  const startedAt = performance.now();
  if (!(await isSecretOf(secret, settings).catch(() => false))) {
    log("refused");
    await keeper.refuse(session.sessionId, "bad-secret");
    return;
  }

  const requests = createLiveRequests();
  const logger = createCountingLogger();
  const open: { close(): unknown }[] = [];
  try {
    const readOnlyFetch = createReadOnlyFetch({
      fetch: options.fetch,
      gatewayUrl: settings.gateway.url,
      storageUrl: settings.storageUrl,
      requests,
    });
    // Also for code that takes no fetch, such as the SDK's Gateway client.
    globalThis.fetch = readOnlyFetch;
    let server: PersonServer;
    try {
      const callbacks = createCallbacks(
        await dial(session.callbacksSocket),
        log,
      );
      open.push(callbacks);
      server = createPersonServer({
        settings,
        secret,
        callbacks,
        requests,
        fetch: readOnlyFetch,
        logger,
      });
      open.push(server);
      open.push(
        serveRequests({
          socket: await dial(session.requestsSocket),
          requests,
          answer: server.answer,
          drainPositions: server.drainPositions,
          log,
          warnings: logger.taken,
        }),
      );
    } catch {
      log("refused");
      await keeper.refuse(session.sessionId, "failed");
      return;
    }
    await keeper.ready(session.sessionId);
    log("assigned", { ms: Math.round(performance.now() - startedAt) });
    await session.closed;
    log("session-ended");
  } finally {
    requests.close();
    for (const one of open.reverse()) await one.close();
  }
}
