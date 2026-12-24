import {
  AdditionsBudget,
  AdditionsBudgetExceeded,
  createDurableAdditions,
  createVersionInventoryClient,
  findCheckpointRegistration,
  type ByteBudget,
} from "@opendatalabs/personal-server-ts-core/additions";
import {
  createDataFileEnvelope,
  DataFileEnvelopeSchema,
  encryptWithPassword,
} from "@opendatalabs/vana-sdk/browser";
import { NeedsFencedPublicationError } from "@opendatalabs/personal-server-ts-core/publication";
import { keccak256, stringToHex } from "viem";
import { decryptBoundedAdditions } from "./additions-crypto.js";
import { additionsTransfers } from "./additions-protocol.js";
import {
  openpgpReadKey,
  openpgpWriteKey,
} from "@opendatalabs/personal-server-ts-core/keys";
import { assertWriterKeyring, keyringFromFields } from "./owner-keyring.js";
import type {
  AdditionsWorkerInit,
  HostMessage,
  HostMethod,
  WorkerMessage,
} from "./additions-protocol.js";
import type { PsLiteAdditionsTransport } from "./additions-transport.js";

const worker = globalThis as unknown as {
  postMessage(message: HostMessage, transfer?: Transferable[]): void;
  onmessage: ((event: MessageEvent<WorkerMessage>) => void) | null;
};
let sequence = 0;
const pending = new Map<
  number,
  {
    resolve(value: unknown): void;
    reject(error: Error): void;
    budget?: ByteBudget;
    reservation?: ReturnType<AdditionsBudget["reserve"]>;
  }
>();
let hostWork = Promise.resolve();
function rpc(
  method: HostMethod,
  args: unknown[],
  budget?: ByteBudget,
): Promise<unknown> {
  // Small inventory bodies can overlap only after their full host allowances
  // are held in the shared budget. Other host work stays serial and sees the
  // reduced allowance, never bytes already promised to an in-flight response.
  const exchange = (
    reservation?: ReturnType<AdditionsBudget["reserve"]>,
    allowance?: number,
  ) => {
    try {
      budget?.charge();
    } catch (error) {
      reservation?.settle(0);
      return Promise.reject(error);
    }
    return new Promise((resolve, reject) => {
      const id = ++sequence;
      pending.set(id, { resolve, reject, budget, reservation });
      try {
        worker.postMessage(
          {
            kind: "request",
            id,
            method,
            args,
            remaining: allowance ?? budget?.remaining ?? 0,
            remainingMilliseconds: budget?.remainingMilliseconds,
          },
          additionsTransfers(args),
        );
      } catch (error) {
        pending.delete(id);
        reservation?.settle(0);
        reject(error);
      }
    });
  };
  if (method === "signRequest") return exchange();
  if (method === "fetch" && budget instanceof AdditionsBudget) {
    // Version pages contain at most 100 rows in this lane. Keep per-response
    // work finite as well as aggregate work; leave room for JSON validation.
    const allowance = Math.min(1024 * 1024, Math.floor(budget.remaining / 4));
    if (allowance < 1)
      return Promise.reject(
        new AdditionsBudgetExceeded("No inventory allowance"),
      );
    return exchange(budget.reserve(allowance), allowance);
  }
  const result = hostWork.then(() => exchange());
  hostWork = result.then(
    () => {},
    () => {},
  );
  return result;
}
function createService(init: AdditionsWorkerInit) {
  const keyring = keyringFromFields(init.keyring);
  const drkActive = init.drkActive;
  assertWriterKeyring(keyring, drkActive);
  // Responses are trusted messages from our own host module; all network JSON is
  // still decoded and schema-validated by the inventory client in this worker.
  const transport = async <K extends HostMethod>(
    method: K,
    args: unknown[],
    budget?: ByteBudget,
  ): Promise<Awaited<ReturnType<PsLiteAdditionsTransport[K]>>> =>
    (await rpc(method, args, budget)) as Awaited<
      ReturnType<PsLiteAdditionsTransport[K]>
    >;
  const inventoryFor = (budget?: ByteBudget) =>
    createVersionInventoryClient({
      gatewayUrl: init.gatewayUrl,
      ownerAddress: init.ownerAddress,
      ownerSigner: {
        signRequest: (params) => transport("signRequest", [params], budget),
      },
      boundedOwnerSigner: (params) =>
        transport("signRequest", [params], budget),
      fetch: async (input, request) => {
        const url =
          typeof input === "string"
            ? input
            : input instanceof URL
              ? input.href
              : input.url;
        const response = await transport(
          "fetch",
          [
            {
              url,
              method: request?.method,
              headers: [...new Headers(request?.headers)],
            },
          ],
          budget,
        );
        return new Response(new Uint8Array(response.body), {
          status: response.status,
          headers: response.headers,
        });
      },
    });
  const reconciledScopes = new Set<string>();
  async function reconcilePending(scope: string, budget: ByteBudget) {
    if (reconciledScopes.has(scope)) return null;
    const pending = await transport("readPending", [scope], budget);
    if (!pending) {
      reconciledScopes.add(scope);
      return null;
    }
    let prior = pending;
    let snapshot = await inventoryFor(budget).list(scope, {
      budget,
      signal: budget.signal,
    });

    let slot = snapshot.versions.find(
      (row) => row.expectedVersion === prior.expectedVersion,
    );
    const replaced =
      slot &&
      (slot.dataHash !== prior.dataHash ||
        slot.metadataHash !== prior.metadataHash);
    if (slot && replaced && !["confirmed", "finalized"].includes(slot.status))
      throw new Error("Pending checkpoint replacement is not settled");
    if (!slot) {
      // The owner retries the exact bytes and resolves the current registry head.
      const published = await transport("publish", [prior], budget);
      prior = { ...prior, expectedVersion: published.expectedVersion };
      snapshot = await inventoryFor(budget).list(scope, {
        budget,
        signal: budget.signal,
      });
      slot = snapshot.versions.find(
        (row) => row.expectedVersion === prior.expectedVersion,
      );
    }
    if (
      !slot ||
      (!replaced &&
        !findCheckpointRegistration(snapshot, prior.expectedVersion, prior))
    )
      throw new Error("Interrupted checkpoint registration remains ambiguous");
    const proof = replaced ? slot : prior;
    let data: unknown;
    // The inventory parser verifies canonical tombstone hashes. A settled
    // deletion has no ciphertext; its second observation below is the proof.
    if (!replaced || !slot.isTombstone) {
      const ciphertext = await transport(
        "download",
        [`${scope}/${proof.expectedVersion}`],
        budget,
      );
      // Reader rule: the frame names the key; the bounded decrypt sees the
      // inner OpenPGP message only.
      const { inner, password } = openpgpReadKey(keyring, scope, ciphertext);
      const plaintext = await decryptBoundedAdditions(inner, password, budget);
      budget.charge(plaintext.byteLength * 4);
      const envelope = DataFileEnvelopeSchema.parse(
        JSON.parse(new TextDecoder().decode(plaintext)),
      );
      const metadataHash = keccak256(
        stringToHex(
          JSON.stringify({
            scope,
            collectedAt: envelope.collectedAt,
            sizeBytes: ciphertext.byteLength,
          }),
        ),
      );
      if (
        envelope.scope !== scope ||
        keccak256(plaintext) !== proof.dataHash ||
        metadataHash !== proof.metadataHash
      )
        throw new Error("Interrupted checkpoint commitment mismatch");
      data = envelope.data;
    }
    // Other devices do not share our Web Lock. Recheck registration visibility
    // after authenticating bytes, including an unchanged but now failed intent.
    const latest = await inventoryFor(budget).list(scope, {
      budget,
      signal: budget.signal,
    });
    const visible = slot.isTombstone
      ? latest.head &&
        BigInt(proof.expectedVersion) <= BigInt(latest.head.expectedVersion) &&
        latest.versions.find(
          (row) =>
            row.expectedVersion === proof.expectedVersion &&
            row.dataHash === proof.dataHash &&
            row.metadataHash === proof.metadataHash &&
            row.isTombstone,
        )
      : findCheckpointRegistration(latest, proof.expectedVersion, proof);
    if (
      !visible ||
      (replaced && !["confirmed", "finalized"].includes(visible.status))
    )
      throw new Error(
        "Interrupted checkpoint registration changed during verification",
      );
    await transport("clearPending", [scope], budget);
    reconciledScopes.add(scope);
    return replaced ? null : { proof: prior, data };
  }
  // Budget objects never cross structured clone; each RPC receives the current
  // remaining allowance and the host's session-wide cancellation signal.
  const boundedInventory: ReturnType<typeof createVersionInventoryClient> = {
    page: async (scope, options) => {
      return inventoryFor(options?.budget).page(scope, options);
    },
    list: async (scope, options) => {
      if (scope.startsWith("vana.system.") && options?.budget)
        await reconcilePending(scope, options.budget);
      return inventoryFor(options?.budget).list(scope, options);
    },
    listScopes: async (options) => {
      return inventoryFor(options?.budget).listScopes(options);
    },
    head: (scope, signal) => {
      return inventoryFor().head(scope, signal);
    },
    signedHead: (scope, signal) => {
      return inventoryFor().signedHead(scope, signal);
    },
  };
  const reported = new Set<string>();
  const { keyring: _fields, ...settings } = init;
  return createDurableAdditions({
    ...settings,
    keyring,
    drkActive,
    onRecoveryDiagnostic: init.diagnostics
      ? (event) => {
          const key = JSON.stringify(event);
          if (reported.size >= 32 || reported.has(key)) return;
          reported.add(key);
          worker.postMessage({ kind: "diagnostic", event });
        }
      : undefined,
    inventory: boundedInventory,
    storageAdapter: {
      urlForKey: (key) => key,
      download: async () => {
        throw new Error("Unbounded download unavailable");
      },
      downloadBounded: async (key, budget) => {
        const bytes = await transport("download", [key], budget);
        budget.charge(bytes.byteLength * 2);
        return bytes;
      },
      upload: async () => {
        throw new Error("Unbounded upload unavailable");
      },
      delete: async () => false,
      exists: async () => false,
    },
    signer: {
      signAddData: async () => {
        throw new Error("Unbounded signing unavailable");
      },
    },
    gateway: {
      registerDataPoint: async () => {
        throw new Error("Unbounded publication unavailable");
      },
    },
    boundedWork: {
      async confirmed(scope, budget) {
        await transport("clearPending", [scope], budget);
      },
      decrypt: decryptBoundedAdditions,
      async publish(scope, data, budget) {
        const prior = await reconcilePending(scope, budget);
        if (prior && JSON.stringify(prior.data) === JSON.stringify(data))
          return prior.proof;
        const snapshot = await inventoryFor(budget).list(scope, {
          budget,
          signal: budget.signal,
        });
        const expectedVersion = String(
          BigInt(snapshot.versions.at(-1)?.expectedVersion ?? "0") + 1n,
        );
        const envelope = createDataFileEnvelope(
          scope,
          new Date().toISOString(),
          data,
        );
        const plaintext = new TextEncoder().encode(JSON.stringify(envelope));
        budget.charge(plaintext.byteLength * 8);
        // Writer rule: framed under the DRK while active, else legacy bytes.
        const writeKey = openpgpWriteKey(keyring, scope, drkActive);
        const encrypted = writeKey.store(
          await encryptWithPassword(plaintext, writeKey.password),
        );
        budget.charge(encrypted.byteLength * 2);
        const prepared = {
          scope,
          expectedVersion,
          encrypted,
          dataHash: keccak256(plaintext),
          metadataHash: keccak256(
            stringToHex(
              JSON.stringify({
                scope,
                collectedAt: envelope.collectedAt,
                sizeBytes: encrypted.byteLength,
              }),
            ),
          ),
        };
        return transport("publish", [prepared], budget);
      },
    },
  });
}
worker.onmessage = (event) => {
  const message = event.data;
  if (message.kind === "response") {
    const request = pending.get(message.id);
    pending.delete(message.id);
    try {
      if (request?.reservation) request.reservation.settle(message.spent);
      else request?.budget?.recordSpent(message.spent);
      request?.budget?.charge();
      if (message.error)
        request?.reject(
          message.budgetExceeded
            ? new AdditionsBudgetExceeded(message.error)
            : message.publicationBlocked
              ? new NeedsFencedPublicationError(
                  message.publicationBlocked.scope,
                  message.publicationBlocked.reason,
                  false,
                )
              : new Error(message.error),
        );
      else request?.resolve(message.result);
    } catch (error) {
      const failure = error instanceof Error ? error : new Error(String(error));
      request?.reject(
        message.budgetExceeded || request?.budget?.signal?.aborted
          ? new AdditionsBudgetExceeded(failure.message)
          : failure,
      );
    }
    return;
  }
  void (async () => {
    try {
      const service = createService(message.init);
      const operation = message.operation;
      let result: unknown;
      switch (operation.method) {
        case "summarize":
          result = await service.summarize(...operation.args);
          break;
        case "recordUpload":
          result = await service.recordUpload({ scope: operation.scope });
          break;
      }
      worker.postMessage({ kind: "result", result });
    } catch (error) {
      worker.postMessage({
        kind: "error",
        error: error instanceof Error ? error.message : String(error),
      });
    }
  })();
};
