import type { SourceDeleteAdmission } from "../localdb/source-delete-admission.js";
import {
  AdditionsBudget,
  AdditionsBudgetExceeded as BudgetExceeded,
  type ByteBudget,
} from "./budget.js";
import { z } from "zod";
import { keccak256, stringToHex } from "viem";
import {
  createDataFileEnvelope,
  DataFileEnvelopeSchema,
  decryptWithPassword,
  type GatewayClient,
  type Keyring,
} from "@opendatalabs/vana-sdk/browser";
import {
  assertDrkWriter,
  openpgpReadKey,
  type DrkActive,
} from "../keys/owner-keyring.js";
import { isKeyUnavailableError } from "../sync/issues.js";
import type { StorageAdapter } from "../storage/adapters/interface.js";
import {
  publishVersion,
  type FencedPublicationPort,
  NeedsFencedPublicationError,
} from "../publication/publish.js";
import { computeDataPointId } from "../sync/data-point-id.js";
import type { ServerSigner } from "../signing/signer.js";
import {
  foldVersion,
  extractRecordKeys,
  readScopeFirstSeenLedger,
  type ScopeFirstSeenLedger,
  type VersionToFold,
} from "./first-added.js";
import {
  summarizeAdditions,
  ADDITIONS_SUMMARY_MAX_BYTES,
  type AdditionsCoverage,
  type AdditionsSummary,
} from "./summary.js";
import {
  fingerprintVersionInventory,
  type VersionInventory,
  type VersionInventoryClient,
  type InventoryVersion,
} from "./version-inventory.js";
import { isSystemScope } from "../policy/reserved-scopes.js";

export const ADDITIONS_SUMMARY_SCOPE = "vana.system.additions";
const decimal = z.string().regex(/^(0|[1-9]\d*)$/);
const slotSchema = z.object({
  expectedVersion: decimal,
  dataHash: z.string(),
  metadataHash: z.string(),
  status: z.string(),
  addedAt: z.string(),
  isTombstone: z.boolean(),
});
const documentSchema = z.object({
  version: z.literal(1),
  owner: z.string(),
  network: z.string(),
  scope: z.string(),
  through: decimal,
  currentTotal: z.number().int().nonnegative(),
  slots: z.array(slotSchema),
  ledger: z.unknown(),
});
type LedgerDocument = Omit<z.infer<typeof documentSchema>, "ledger"> & {
  ledger: ScopeFirstSeenLedger | null;
};
type RetainedCheckpoint = {
  document: LedgerDocument;
  publicationVersion: string;
  repairHead: boolean;
};

/** The separate hash namespace cannot collide with a literal source suffix. */
export function additionsLedgerScope(scope: string): string {
  const literal = `${ADDITIONS_SUMMARY_SCOPE}.${scope}`;
  return new TextEncoder().encode(literal).byteLength <= 256
    ? literal
    : `vana.system.additions-hash.${keccak256(stringToHex(scope)).slice(2)}`;
}

export type AdditionsRecoveryCode =
  | "compressed_packet"
  | "decrypt_failed"
  | "data_hash_mismatch"
  | "metadata_hash_mismatch"
  | "invalid_envelope"
  | "unsupported_source_data"
  | "replay_failed"
  | "checkpoint_search_exhausted"
  | "publication_blocked"
  | "budget_exceeded"
  | "cancelled";
export interface AdditionsRecoveryDiagnostic {
  scope: string;
  version: string;
  code: AdditionsRecoveryCode;
}
/** Fixed operator codes only: never retain payloads or raw exception text. */
export class AdditionsRecoveryError extends Error {
  constructor(
    readonly code: AdditionsRecoveryCode,
    message: string = code,
  ) {
    super(message);
    this.name = "AdditionsRecoveryError";
  }
}

export interface DurableAdditionsOptions {
  readonly sourceAdmission?: SourceDeleteAdmission;
  /** Transient operator observation; never persisted in ledgers or summaries. */
  onRecoveryDiagnostic?: (event: AdditionsRecoveryDiagnostic) => void;
  ownerAddress: string;
  /** Include chain and Gateway origin. A service instance belongs to one owner/network. */
  network: string;
  inventory: VersionInventoryClient;
  storageAdapter: StorageAdapter;
  /** The owner's keys; every read follows the blob-marker reader rule. */
  keyring: Keyring;
  /**
   * Publish ledgers and summaries under the DRK, framed. The host sets it
   * from its stanza or the enclave env. True with no `keyring.drk` throws
   * `DrkWriterConfigError` at construction (a function: at each write, where
   * it is read). Default false.
   */
  drkActive?: DrkActive;
  /** Answer reads and publish nothing, neither ledgers nor the summary. */
  readOnly?: boolean;
  signer: Pick<ServerSigner, "signAddData">;
  gateway: Pick<GatewayClient, "registerDataPoint">;
  fencedPublication?: FencedPublicationPort;
  /** Summaries remain behind; hosts can expose the retryable recovery reason. */
  onPublicationBlocked?: (error: NeedsFencedPublicationError) => void;
  /** Full PS source replay defaults remain unlimited; checkpoint discovery is capped.
   * Bounded hosts must also supply boundedWork. */
  byteBudget?: number;
  /** Host operations must cancel and settle all work before returning on abort.
   * Crypto must enforce a plaintext limit before decompression/allocation.
   * No SDK whole-object fallback is allowed under a finite budget.
   */
  boundedWork?: {
    /** Clear an interrupted-publication intent only after commitment verification. */
    confirmed?(scope: string, budget: ByteBudget): Promise<void>;
    /**
     * Receives the OpenPGP message only: a DRK frame is already stripped and
     * `password` is the hex scope key of the key the object names.
     */
    decrypt(
      encrypted: Uint8Array,
      password: string,
      budget: ByteBudget,
    ): Promise<Uint8Array>;
    publish(
      scope: string,
      data: Record<string, unknown>,
      budget: ByteBudget,
    ): Promise<{
      expectedVersion: string;
      dataHash: string;
      metadataHash: string;
    }>;
  };
  timeBudgetMs?: number;
  /** Session driver cancellation. All bounded operations share this signal. */
  signal?: AbortSignal;
  /** Existing durable delete pipeline, including exact-key cleanup/retry. */
  deleteSystemScope?: (scope: string) => Promise<void>;
}

export interface DurableAdditionsService {
  summarize(input: {
    timezone: string;
    days: number;
    now: Date;
  }): Promise<AdditionsSummary>;
  recordUpload(
    version: VersionToFold | Pick<VersionToFold, "scope">,
    proof?: { envelope: unknown; encryptedSize: number },
  ): Promise<void>;
  /** Browser readers may request only bounded registry tombstones/journal clearing.
   * Physical blob cleanup remains the ordinary durable deletion pipeline. */
  deleteScope(
    scope: string,
    options?: { durableOnly: true; signal?: AbortSignal },
  ): Promise<void>;
}

class InaccessibleLedger extends Error {}
class CheckpointSearchExceeded extends BudgetExceeded {}
const CHECKPOINT_READ_LIMIT = 256;
const INVENTORY_CONCURRENCY = 16;
type CheckpointSearch = {
  reads: number;
  rejected: Map<string, "inaccessible" | "invalid">;
};
class BoundedWorkUnavailable extends Error {}
class ReadBudget extends AdditionsBudget {
  readonly limited: boolean;
  readonly checkpoints: CheckpointSearch;
  constructor(
    options: Pick<
      DurableAdditionsOptions,
      "byteBudget" | "timeBudgetMs" | "signal"
    >,
    parent?: ReadBudget,
  ) {
    super(options.byteBudget, options.timeBudgetMs, options.signal, parent);
    this.checkpoints = parent?.checkpoints ?? { reads: 0, rejected: new Map() };
    this.limited =
      options.byteBudget !== undefined || options.timeBudgetMs !== undefined;
  }
  /** A failed source unit cannot spend the bytes held for its durable prefix. */
  excluding(reserved: number): ReadBudget {
    return new ReadBudget(
      {
        byteBudget: Math.max(0, this.remaining - reserved),
        timeBudgetMs: Number.isFinite(this.remainingMilliseconds)
          ? Math.max(0, Math.floor(this.remainingMilliseconds - 2000))
          : undefined,
        signal: this.signal,
      },
      this,
    );
  }
  check(bytes = 0) {
    this.charge(bytes);
  }
  get readOptions() {
    return { signal: this.signal, ...(this.limited ? { budget: this } : {}) };
  }
}

function sameCommitment(a: InventoryVersion, b: InventoryVersion): boolean {
  return (
    a.expectedVersion === b.expectedVersion &&
    a.dataHash.toLowerCase() === b.dataHash.toLowerCase() &&
    a.metadataHash.toLowerCase() === b.metadataHash.toLowerCase() &&
    a.isTombstone === b.isTombstone
  );
}
function sameSlot(a: InventoryVersion, b: InventoryVersion): boolean {
  return sameCommitment(a, b) && a.status === b.status;
}
function sameInventory(a: VersionInventory, b: VersionInventory): boolean {
  return (
    JSON.stringify(a.head) === JSON.stringify(b.head) &&
    a.versions.length === b.versions.length &&
    a.versions.every((slot, i) => sameSlot(slot, b.versions[i]!))
  );
}
function settled(slot: { status: string }): boolean {
  return slot.status === "confirmed" || slot.status === "finalized";
}
function eligible(slot: { status: string; isTombstone: boolean }): boolean {
  return (
    !slot.isTombstone &&
    ["confirmed", "finalized", "pending", "submitting"].includes(slot.status)
  );
}
function sourceWindow(snapshot: VersionInventory) {
  const end = BigInt(snapshot.head?.expectedVersion ?? "0");
  const rows = snapshot.versions.filter(
    (slot) => BigInt(slot.expectedVersion) <= end,
  );
  const after = BigInt(
    rows.filter((slot) => slot.isTombstone && settled(slot)).at(-1)
      ?.expectedVersion ?? "0",
  );
  return {
    end,
    after,
    relevant: rows.filter((slot) => BigInt(slot.expectedVersion) > after),
  };
}

/** Reuse only a commitment still visible after the current registry deletion boundary. */
export function findCheckpointRegistration(
  snapshot: VersionInventory,
  version: string,
  commitment: { dataHash: string; metadataHash: string },
) {
  if (!snapshot.head || snapshot.head.deletedAt !== null) return undefined;
  const { end, after } = sourceWindow(snapshot);
  if (BigInt(version) > end || BigInt(version) <= after) return undefined;
  return snapshot.versions.find(
    (row) =>
      row.expectedVersion === version &&
      eligible(row) &&
      row.dataHash.toLowerCase() === commitment.dataHash.toLowerCase() &&
      row.metadataHash.toLowerCase() === commitment.metadataHash.toLowerCase(),
  );
}
function sourceData(data: unknown): Record<string, unknown> | null {
  if (data === null || typeof data !== "object" || Array.isArray(data))
    return null;
  return Object.fromEntries(Object.entries(data));
}

/**
 * Revalidates commitments, rather than trusting a numeric watermark or a local
 * mutex. Persisted lost/lower-prefix writes are repaired from the next inventory.
 */
export function createDurableAdditions(
  options: DurableAdditionsOptions,
): DurableAdditionsService {
  assertDrkWriter(options.keyring, options.drkActive);
  const owner = options.ownerAddress.toLowerCase();
  const { inventory, storageAdapter } = options;

  async function readEnvelope(
    scope: string,
    slot: InventoryVersion,
    budget: ReadBudget,
  ) {
    budget.check();
    if (
      budget.limited &&
      (!storageAdapter.downloadBounded || !options.boundedWork)
    )
      throw new BoundedWorkUnavailable(
        "Abortable bounded crypto/storage capability unavailable",
      );
    const url = storageAdapter.urlForKey(`${scope}/${slot.expectedVersion}`);
    const encrypted =
      budget.limited && storageAdapter.downloadBounded
        ? await storageAdapter.downloadBounded(url, budget)
        : await storageAdapter.download(url);
    if (!budget.limited) budget.check(encrypted.byteLength);
    let plaintext: Uint8Array;
    try {
      // Frame → the DRK it names; unframed → the capsule signature.
      const { inner, password } = openpgpReadKey(
        options.keyring,
        scope,
        encrypted,
      );
      plaintext =
        budget.limited && options.boundedWork
          ? await options.boundedWork.decrypt(inner, password, budget)
          : await decryptWithPassword(inner, password);
    } catch (error) {
      // A missing key is not a bad object: it stays retryable as is.
      if (
        isKeyUnavailableError(error) ||
        error instanceof AdditionsRecoveryError ||
        error instanceof BudgetExceeded ||
        budget.signal?.aborted
      )
        throw error;
      throw new AdditionsRecoveryError("decrypt_failed");
    }
    budget.check(plaintext.byteLength);
    if (keccak256(plaintext).toLowerCase() !== slot.dataHash.toLowerCase())
      throw new AdditionsRecoveryError(
        "data_hash_mismatch",
        "Additions content commitment mismatch",
      );
    budget.check(plaintext.byteLength * 3);
    let envelope: ReturnType<typeof DataFileEnvelopeSchema.parse>;
    try {
      envelope = DataFileEnvelopeSchema.parse(
        JSON.parse(new TextDecoder().decode(plaintext)),
      );
    } catch {
      throw new AdditionsRecoveryError("invalid_envelope");
    }
    const metadataHash = keccak256(
      stringToHex(
        JSON.stringify({
          scope,
          collectedAt: envelope.collectedAt,
          sizeBytes: encrypted.byteLength,
        }),
      ),
    );
    if (
      envelope.scope !== scope ||
      !Number.isFinite(Date.parse(envelope.collectedAt)) ||
      metadataHash.toLowerCase() !== slot.metadataHash.toLowerCase()
    )
      throw new AdditionsRecoveryError(
        "metadata_hash_mismatch",
        "Additions metadata commitment mismatch",
      );
    budget.check();
    return envelope;
  }

  async function current(scope: string, budget: ReadBudget) {
    budget.check();
    const snapshot = await inventory.list(scope, budget.readOptions);
    budget.check();
    const head = snapshot.head;
    if (!head || head.deletedAt !== null) return null;
    const slot = findCheckpointRegistration(
      snapshot,
      head.expectedVersion,
      head,
    );
    if (!slot) throw new Error("Additions head missing from inventory");
    return { snapshot, envelope: await readEnvelope(scope, slot, budget) };
  }

  async function readDocument(
    scope: string,
    budget: ReadBudget,
    source: VersionInventory,
    search?: { before: string; longerThan: number },
    prefetched?: VersionInventory,
  ): Promise<RetainedCheckpoint | null> {
    const { relevant, after } = sourceWindow(source);
    const systemScope = additionsLedgerScope(scope);
    const snapshot =
      prefetched ?? (await inventory.list(systemScope, budget.readOptions));
    if (!snapshot.head || snapshot.head.deletedAt !== null) return null;
    // Same visibility as source recovery: only settled tombstones at or below the head delete history.
    const boundary =
      snapshot.versions
        .filter(
          (row) =>
            row.isTombstone &&
            settled(row) &&
            BigInt(row.expectedVersion) <=
              BigInt(snapshot.head!.expectedVersion),
        )
        .at(-1)?.expectedVersion ?? "0";
    let inaccessible = false;
    const sourceFingerprint = fingerprintVersionInventory(source);
    for (let index = snapshot.versions.length - 1; index >= 0; index--) {
      budget.check();
      const slot = snapshot.versions[index]!;
      if (
        BigInt(slot.expectedVersion) <= BigInt(boundary) ||
        BigInt(slot.expectedVersion) > BigInt(snapshot.head.expectedVersion) ||
        (search && BigInt(slot.expectedVersion) >= BigInt(search.before)) ||
        !eligible(slot)
      )
        continue;
      const identity = JSON.stringify([
        systemScope,
        slot.expectedVersion,
        slot.dataHash.toLowerCase(),
        slot.metadataHash.toLowerCase(),
        sourceFingerprint,
      ]);
      const rejected = budget.checkpoints.rejected.get(identity);
      if (rejected !== undefined) {
        inaccessible ||= rejected === "inaccessible";
        continue;
      }
      if (budget.checkpoints.reads >= CHECKPOINT_READ_LIMIT) {
        try {
          options.onRecoveryDiagnostic?.({
            scope,
            version: slot.expectedVersion,
            code: "checkpoint_search_exhausted",
          });
        } catch {
          /* Observation cannot alter recovery. */
        }
        throw new CheckpointSearchExceeded(
          "Retained checkpoint search exhausted",
        );
      }
      budget.check(identity.length * 2 + 64);
      budget.checkpoints.reads++;
      let envelope;
      try {
        envelope = await readEnvelope(systemScope, slot, budget);
      } catch (error) {
        if (error instanceof BudgetExceeded || budget.signal?.aborted)
          throw error;
        inaccessible = true;
        budget.checkpoints.rejected.set(identity, "inaccessible");
        continue;
      }
      const parsed = documentSchema.safeParse(envelope.data);
      if (
        !parsed.success ||
        parsed.data.owner !== owner ||
        parsed.data.network !== options.network ||
        parsed.data.scope !== scope
      ) {
        budget.checkpoints.rejected.set(identity, "invalid");
        continue;
      }
      const ledger =
        parsed.data.ledger === null
          ? null
          : readScopeFirstSeenLedger(parsed.data.ledger);
      if (parsed.data.ledger !== null && (!ledger || ledger.scope !== scope)) {
        budget.checkpoints.rejected.set(identity, "invalid");
        continue;
      }
      const candidate = { ...parsed.data, ledger };
      if (
        candidate.slots.length > relevant.length ||
        !candidate.slots.every(
          (row, i) =>
            eligible(relevant[i]!) && sameCommitment(row, relevant[i]!),
        ) ||
        candidate.through !==
          (candidate.slots.at(-1)?.expectedVersion ?? String(after))
      ) {
        budget.checkpoints.rejected.set(identity, "invalid");
        continue;
      }
      if (search && candidate.slots.length <= search.longerThan) continue;
      return {
        document: candidate,
        publicationVersion: slot.expectedVersion,
        repairHead: slot.expectedVersion !== snapshot.head.expectedVersion,
      };
    }
    if (inaccessible)
      throw new InaccessibleLedger(
        "No readable committed additions ledger version",
      );
    return null;
  }

  async function publish(
    scope: string,
    data: Record<string, unknown>,
    budget: ReadBudget,
  ): Promise<void> {
    if (options.readOnly) return;
    budget.check();
    if (budget.limited) {
      if (!options.boundedWork)
        throw new BoundedWorkUnavailable(
          "Bounded checkpoint publication unavailable",
        );
      const proof = await options.boundedWork.publish(scope, data, budget);
      budget.check();
      const check = await inventory.list(scope, budget.readOptions);
      const slot = findCheckpointRegistration(
        check,
        proof.expectedVersion,
        proof,
      );
      if (!slot)
        throw new Error("Bounded checkpoint registration was replaced");
      const envelope = await readEnvelope(scope, slot, budget);
      if (JSON.stringify(envelope.data) !== JSON.stringify(data))
        throw new Error("Bounded checkpoint content was replaced");
      budget.check();
      await options.boundedWork.confirmed?.(scope, budget);
      return;
    }
    const snapshot = await inventory.list(scope, budget.readOptions);
    const toHead = (state: VersionInventory) =>
      state.head
        ? {
            ...state.head,
            id: computeDataPointId(owner, scope),
          }
        : null;
    const proof = await publishVersion({
      ownerAddress: owner,
      envelope: createDataFileEnvelope(scope, new Date().toISOString(), data),
      preferredVersion:
        BigInt(snapshot.versions.at(-1)?.expectedVersion ?? "0") + 1n,
      keyring: options.keyring,
      drkActive: options.drkActive,
      storageAdapter,
      signer: options.signer,
      gateway: options.gateway,
      fencedPublication: options.fencedPublication,
      head: toHead(snapshot),
      readHead: async () =>
        toHead(await inventory.list(scope, budget.readOptions)),
      // Rebuilding an explicitly deleted system document is a deliberate re-add.
      acknowledgedDeletionVersion: snapshot.head?.deletedAt
        ? BigInt(snapshot.head.expectedVersion)
        : undefined,
    }).catch((error: unknown) => {
      if (error instanceof NeedsFencedPublicationError)
        options.onPublicationBlocked?.(error);
      throw error;
    });
    const check = await inventory.list(scope, budget.readOptions);
    const registered = findCheckpointRegistration(
      check,
      String(proof.version),
      proof,
    );
    if (!registered)
      throw new Error(
        "Concurrent additions publication replaced the registration",
      );
    await readEnvelope(scope, registered, budget);
  }

  async function recover(
    scope: string,
    budget: ReadBudget,
    uploaded?: {
      version: VersionToFold;
      proof?: { envelope: unknown; encryptedSize: number };
    },
    initial?: {
      source: VersionInventory;
      checkpoint?: PromiseSettledResult<VersionInventory>;
    },
    deferVerification?: (snapshot: VersionInventory) => void,
  ): Promise<{
    ledger: ScopeFirstSeenLedger | null;
    through: string;
    inventory: string;
    currentTotal: number;
    coverage: AdditionsCoverage;
  }> {
    budget.check();
    const snapshot =
      initial?.source ?? (await inventory.list(scope, budget.readOptions));
    budget.check();
    const head = snapshot.head;
    if (!head || head.deletedAt !== null) {
      const tombstone = head
        ? snapshot.versions.find(
            (slot) =>
              slot.expectedVersion === head.expectedVersion &&
              slot.dataHash === head.dataHash &&
              slot.metadataHash === head.metadataHash &&
              slot.isTombstone &&
              settled(slot),
          )
        : null;
      const check = deferVerification
        ? snapshot
        : await inventory.list(scope, budget.readOptions);
      deferVerification?.(snapshot);
      return {
        ledger: null,
        inventory: fingerprintVersionInventory(snapshot),
        currentTotal: 0,
        through: head?.expectedVersion ?? "0",
        coverage: !sameInventory(snapshot, check)
          ? "behind"
          : head
            ? settled(head) && tombstone
              ? "complete"
              : "partial"
            : snapshot.versions.length
              ? "partial"
              : "complete",
      };
    }
    const { end, after, relevant } = sourceWindow(snapshot);
    let checkpoint: RetainedCheckpoint | null = null;
    let inaccessibleExisting = false;
    try {
      if (initial?.checkpoint?.status === "rejected")
        throw initial.checkpoint.reason;
      checkpoint = await readDocument(
        scope,
        budget,
        snapshot,
        undefined,
        initial?.checkpoint?.status === "fulfilled"
          ? initial.checkpoint.value
          : undefined,
      );
    } catch (error) {
      if (error instanceof BudgetExceeded || budget.signal?.aborted)
        throw error;
      inaccessibleExisting = true;
    }
    let existing = checkpoint?.document ?? null;
    const prefixValid = existing !== null;
    let ledger = prefixValid ? existing!.ledger : null;
    const folded = prefixValid ? relevant.slice(0, existing!.slots.length) : [];
    let currentTotal = prefixValid ? existing!.currentTotal : 0;
    let through = folded.at(-1)?.expectedVersion ?? String(after);
    let expected = after + 1n;
    const headSlot = relevant.find(
      (slot) =>
        slot.expectedVersion === head.expectedVersion &&
        slot.dataHash === head.dataHash &&
        slot.metadataHash === head.metadataHash,
    );
    let coverage: AdditionsCoverage =
      headSlot && settled(head) ? "complete" : "partial";
    for (const slot of relevant) {
      if (BigInt(slot.expectedVersion) !== expected || !settled(slot))
        coverage = "partial";
      expected = BigInt(slot.expectedVersion) + 1n;
    }
    const sourceCoverage = coverage;
    const checkpointBytes = (
      candidate: ScopeFirstSeenLedger | null,
      count: number,
    ) =>
      128 * 1024 +
      128 *
        new TextEncoder().encode(
          JSON.stringify({
            ledger: candidate,
            slots: relevant.slice(0, count),
            owner,
            network: options.network,
            scope,
            through,
            currentTotal,
          }),
        ).byteLength;
    while (folded.length < relevant.length) {
      const slot = relevant[folded.length]!;
      let unitBudget = budget;
      try {
        // Keep publication capacity in the same owner-wide allowance. Exhaustion
        // of the child leaves the already-folded prefix publishable.
        unitBudget = budget.limited
          ? budget.excluding(checkpointBytes(ledger, folded.length))
          : budget;
        unitBudget.check();
        if (BigInt(slot.expectedVersion) !== BigInt(through) + 1n)
          coverage = "partial";
        // Mutable slots are provisional; failed/unknown slots cannot advance the prefix.
        if (!eligible(slot)) {
          coverage = "partial";
          break;
        }
        let version: VersionToFold;
        const proof = uploaded?.proof;
        const inMemory = proof
          ? DataFileEnvelopeSchema.safeParse(proof.envelope)
          : null;
        const bytes = proof
          ? new TextEncoder().encode(JSON.stringify(proof.envelope))
          : null;
        const metadata =
          inMemory?.success && proof
            ? keccak256(
                stringToHex(
                  JSON.stringify({
                    scope,
                    collectedAt: inMemory.data.collectedAt,
                    sizeBytes: proof.encryptedSize,
                  }),
                ),
              )
            : null;
        if (
          inMemory?.success &&
          bytes &&
          inMemory.data.scope === scope &&
          keccak256(bytes) === slot.dataHash &&
          metadata === slot.metadataHash
        ) {
          const data = sourceData(inMemory.data.data);
          if (!data)
            throw new AdditionsRecoveryError("unsupported_source_data");
          version = { scope, collectedAt: inMemory.data.collectedAt, data };
        } else {
          const envelope = await readEnvelope(scope, slot, unitBudget);
          const data = sourceData(envelope.data);
          if (!data)
            throw new AdditionsRecoveryError("unsupported_source_data");
          version = { scope, collectedAt: envelope.collectedAt, data };
        }
        const hadBaseline = ledger !== null && ledger.baseline !== null;
        const candidate = await foldVersion(ledger, version);
        unitBudget.check();
        if (
          budget.limited &&
          checkpointBytes(candidate, folded.length + 1) > budget.remaining
        )
          throw new BudgetExceeded(
            "Checkpoint cannot fit remaining recovery allowance",
          );
        ledger = candidate;
        currentTotal =
          (await extractRecordKeys(scope, version.data))?.total ?? 1;
        // Reimport baseline and incomplete starts have unknown arrivals.
        if (ledger && (after > 0n || relevant[0]?.expectedVersion !== "1")) {
          ledger.partial = true;
          if (!hadBaseline && ledger.baseline !== null)
            ledger.unknownArrivalKeys = Object.keys(ledger.records);
        }
        folded.push(slot);
        through = slot.expectedVersion;
      } catch (error) {
        // Normal advancement needs one checkpoint, not the complete publication
        // history. Search older evidence only when replay cannot advance, keeping
        // the bytes reserved for publishing our best verified source prefix.
        if (checkpoint && !budget.signal?.aborted) {
          const searchBudget = budget.limited
            ? budget.excluding(checkpointBytes(ledger, folded.length))
            : budget;
          try {
            const fallback = await readDocument(scope, searchBudget, snapshot, {
              before: checkpoint.publicationVersion,
              longerThan: folded.length,
            });
            if (fallback) {
              checkpoint = fallback;
              existing = fallback.document;
              ledger = existing.ledger;
              currentTotal = existing.currentTotal;
              through = existing.through;
              folded.splice(
                0,
                folded.length,
                ...relevant.slice(0, existing.slots.length),
              );
              coverage = sourceCoverage;
              continue;
            }
          } catch (failure) {
            // Keep the verified prefix and its publication reserve, but expose
            // a bounded search that could not finish as retryable coverage.
            if (failure instanceof BudgetExceeded) error = failure;
            else if (searchBudget.signal?.aborted)
              error = new BudgetExceeded(
                "Checkpoint fallback allowance exhausted",
              );
          }
        }
        try {
          options.onRecoveryDiagnostic?.({
            scope,
            version: slot.expectedVersion,
            code:
              error instanceof BudgetExceeded ||
              (unitBudget.signal?.aborted &&
                unitBudget.signal.reason instanceof DOMException &&
                unitBudget.signal.reason.name === "TimeoutError")
                ? "budget_exceeded"
                : budget.signal?.aborted
                  ? "cancelled"
                  : error instanceof AdditionsRecoveryError
                    ? error.code
                    : "replay_failed",
          });
        } catch {
          /* Observation cannot alter recovery. */
        }
        coverage =
          error instanceof BudgetExceeded ||
          budget.signal?.aborted ||
          unitBudget.signal?.aborted
            ? "behind"
            : "partial";
        break;
      }
    }
    if (BigInt(through) !== end && coverage === "complete")
      coverage = "partial";
    if (ledger?.incomplete || ledger?.skipped) coverage = "partial";
    const document: LedgerDocument = {
      version: 1,
      owner,
      network: options.network,
      scope,
      through,
      currentTotal,
      slots: folded,
      ledger,
    };
    // A matching retained document needs no publication. Delay only its final
    // observation so summaries can authenticate those independent inventories
    // together after all content reads. Never defer a changed prefix: it must
    // spend its reserved publication capacity before the next source unit.
    if (
      deferVerification &&
      !checkpoint?.repairHead &&
      JSON.stringify(document) === JSON.stringify(existing)
    ) {
      deferVerification(snapshot);
      return {
        ledger,
        through,
        currentTotal,
        coverage,
        inventory: fingerprintVersionInventory(snapshot),
      };
    }
    // The pages above are separate snapshots. Never certify against an old view.
    if (!budget.signal?.aborted) {
      const check = await inventory.list(scope, budget.readOptions);
      if (!sameInventory(snapshot, check))
        return {
          ledger: null,
          inventory: fingerprintVersionInventory(snapshot),
          through: "0",
          currentTotal: 0,
          coverage: "behind",
        };
    }
    // Never replace durable permanent evidence with a failed invalidation replay.
    if (
      ((!existing && !inaccessibleExisting) ||
        prefixValid ||
        coverage === "complete") &&
      (checkpoint?.repairHead ||
        JSON.stringify(document) !== JSON.stringify(existing))
    ) {
      // A write failure affects durability, never hides the verified in-memory result.
      try {
        await publish(additionsLedgerScope(scope), { ...document }, budget);
      } catch {
        coverage = coverage === "complete" ? "behind" : coverage;
      }
    }
    return {
      ledger,
      through,
      currentTotal,
      coverage,
      inventory: fingerprintVersionInventory(snapshot),
    };
  }

  const recoveries = {
    async summarize(
      input: Parameters<DurableAdditionsService["summarize"]>[0],
    ) {
      const budget = new ReadBudget(options);
      if (
        budget.limited &&
        (!options.boundedWork || !storageAdapter.downloadBounded)
      )
        return summarizeAdditions({
          ...input,
          ledgers: [],
          coverage: "unavailable",
        });
      const ledgers: ScopeFirstSeenLedger[] = [];
      const through: Record<string, string> = {};
      const provenance: Record<string, string> = {};
      let coverage: AdditionsCoverage = "complete";
      let scopes: string[] = [];
      try {
        scopes = (await inventory.listScopes(budget.readOptions))
          .filter((scope) => !isSystemScope(scope))
          .sort();
        // Overlap owner signing and small registry reads, not source replay or
        // checkpoint writes. Snapshots live only in this invocation and recovery
        // still observes each source again after reading its committed evidence.
        const snapshots = new Map<
          string,
          {
            source: VersionInventory;
            checkpoint?: PromiseSettledResult<VersionInventory>;
          }
        >();
        for (
          let offset = 0;
          offset < scopes.length;
          offset += INVENTORY_CONCURRENCY
        ) {
          const batch = await Promise.allSettled(
            scopes
              .slice(offset, offset + INVENTORY_CONCURRENCY)
              .map(async (scope) => {
                const source = await inventory.list(scope, budget.readOptions);
                const checkpoint =
                  source.head && source.head.deletedAt === null
                    ? await inventory
                        .list(additionsLedgerScope(scope), budget.readOptions)
                        .then(
                          (value): PromiseSettledResult<VersionInventory> => ({
                            status: "fulfilled",
                            value,
                          }),
                          (reason): PromiseSettledResult<VersionInventory> => ({
                            status: "rejected",
                            reason,
                          }),
                        )
                    : undefined;
                return { scope, source, checkpoint };
              }),
          );
          // Settle every admitted request before propagating cancellation/failure.
          for (const item of batch) {
            if (item.status === "rejected") throw item.reason;
            snapshots.set(item.value.scope, item.value);
          }
        }
        const deferred = new Map<string, VersionInventory>();
        for (const scope of scopes) {
          const result = await recover(
            scope,
            budget,
            undefined,
            snapshots.get(scope),
            (snapshot) => deferred.set(scope, snapshot),
          );
          if (result.ledger)
            ledgers.push({
              ...result.ledger,
              latest: { ...result.ledger.latest, total: result.currentTotal },
            });
          through[scope] = result.through;
          provenance[scope] = result.inventory;
          if (
            result.coverage === "behind" ||
            (result.coverage === "partial" && coverage === "complete")
          )
            coverage = result.coverage;
        }
        const pending = [...deferred];
        for (
          let offset = 0;
          offset < pending.length;
          offset += INVENTORY_CONCURRENCY
        ) {
          const batch = await Promise.allSettled(
            pending
              .slice(offset, offset + INVENTORY_CONCURRENCY)
              .map(async ([scope, snapshot]) => {
                const check = await inventory.list(scope, budget.readOptions);
                if (!sameInventory(snapshot, check)) coverage = "behind";
              }),
          );
          for (const item of batch)
            if (item.status === "rejected") throw item.reason;
        }
        const check = (await inventory.listScopes(budget.readOptions))
          .filter((scope) => !isSystemScope(scope))
          .sort();
        if (JSON.stringify(scopes) !== JSON.stringify(check))
          coverage = "behind";
      } catch (error) {
        coverage =
          error instanceof BudgetExceeded || budget.signal?.aborted
            ? "behind"
            : "unavailable";
      }
      const result = await summarizeAdditions({
        ...input,
        ledgers,
        coverage,
        through,
        inventory: provenance,
      });
      // Publish one portable UTC summary on reads, never on every source upload.
      if (
        !options.readOnly &&
        (coverage === "complete" || coverage === "partial")
      ) {
        try {
          const portable = await summarizeAdditions({
            ...input,
            timezone: "UTC",
            ledgers,
            coverage,
            through,
            inventory: provenance,
          });
          const serialized = JSON.stringify(portable);
          if (
            new TextEncoder().encode(serialized).byteLength >
            ADDITIONS_SUMMARY_MAX_BYTES
          )
            throw new Error(
              "Portable additions summary exceeds browser size limit",
            );
          budget.check(serialized.length * 2);
          let previous: Awaited<ReturnType<typeof current>> = null;
          try {
            previous = await current(ADDITIONS_SUMMARY_SCOPE, budget);
          } catch (error) {
            if (error instanceof BudgetExceeded || budget.signal?.aborted)
              throw error;
          }
          if (
            JSON.stringify(previous?.envelope.data) !== JSON.stringify(portable)
          ) {
            budget.check();
            await new Promise((resolve) =>
              setTimeout(
                resolve,
                Math.floor(crypto.getRandomValues(new Uint8Array(1))[0]! / 8),
              ),
            );
            await publish(ADDITIONS_SUMMARY_SCOPE, { ...portable }, budget);
          }
        } catch (error) {
          if (
            error instanceof NeedsFencedPublicationError &&
            error.scope === ADDITIONS_SUMMARY_SCOPE
          ) {
            // The current source/checkpoint observations still prove this read.
            // Do not cross the deletion fence merely to persist a derived cache.
            try {
              options.onRecoveryDiagnostic?.({
                scope: ADDITIONS_SUMMARY_SCOPE,
                version: "0",
                code: "publication_blocked",
              });
            } catch {
              /* Observation cannot alter recovery. */
            }
          } else result.coverage = "behind";
        }
      }
      try {
        budget.check();
      } catch {
        result.coverage = "behind";
      }
      return result;
    },
    async recordUpload(
      ...[version, proof]: Parameters<DurableAdditionsService["recordUpload"]>
    ) {
      if (options.readOnly || isSystemScope(version.scope)) return;
      // Optional optimization only. Correctness always comes from read recovery.
      try {
        const budget = new ReadBudget(options);
        // Bounded recovery reads committed bytes through the bounded transport;
        // never parse or serialize an unbounded caller-owned upload hint.
        if (budget.limited) proof = undefined;
        if (
          budget.limited &&
          (!options.boundedWork || !storageAdapter.downloadBounded)
        )
          return;
        const snapshot = await inventory.list(
          version.scope,
          budget.readOptions,
        );
        const head = snapshot.head;
        if (!head || head.deletedAt !== null) return;
        if (
          proof &&
          keccak256(
            new TextEncoder().encode(JSON.stringify(proof.envelope)),
          ) !== head.dataHash
        )
          return;
        const previous = (await readDocument(version.scope, budget, snapshot))
          ?.document;
        const { after } = sourceWindow(snapshot);
        const startsFresh = BigInt(head.expectedVersion) === after + 1n;
        if (
          !startsFresh &&
          (!previous ||
            BigInt(previous.through) + 1n !== BigInt(head.expectedVersion))
        )
          return;
        const uploaded =
          !budget.limited && "collectedAt" in version && "data" in version
            ? { version, proof }
            : undefined;
        await recover(version.scope, budget, uploaded);
      } catch {
        /* Next reader retries. */
      }
    },
  };
  return {
    summarize: (input) =>
      options.sourceAdmission?.write({ allSources: true }, () =>
        recoveries.summarize(input),
      ) ?? recoveries.summarize(input),
    recordUpload: (version, proof) =>
      options.sourceAdmission
        ?.write({ scope: version.scope }, () =>
          recoveries.recordUpload(version, proof),
        )
        .catch(() => undefined) ?? recoveries.recordUpload(version, proof),
    async deleteScope(scope, deletion) {
      deletion?.signal?.throwIfAborted();
      options.signal?.throwIfAborted();
      if (isSystemScope(scope)) return;
      if (options.readOnly) throw new Error("This server is read-only");
      // Lite owns a separate bounded registry/journal deleter. This core host
      // only has ordinary cleanup and must not silently use it for durableOnly.
      if (deletion?.durableOnly)
        throw new Error("Bounded additions deletion is unavailable");
      if (!options.deleteSystemScope)
        throw new Error("Durable additions deletion is unavailable");
      await options.deleteSystemScope(additionsLedgerScope(scope));
      // Invalidate the portable summary immediately. The next reader rebuilds
      // from authoritative source tombstones and cannot show deleted counts.
      await options.deleteSystemScope(ADDITIONS_SUMMARY_SCOPE);
    },
  };
}
