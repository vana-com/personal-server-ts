/**
 * What one request of an always-on server may read. Such a server keeps old
 * downloads, so its own index does not say what the account holds now. This
 * view answers only with the file that the request's own load matched with the
 * registry (`ScopeLoad.file`), and cannot write.
 */
import type { OwnedAccountStorageMode } from "../api/account-storage-mode.js";
import { ProtocolError } from "../errors/catalog.js";
import type { DataStoragePort } from "../ports/index.js";
import type { IndexEntry } from "../storage/index/types.js";
import { scopePatternCovers, type ScopeLoad } from "./scope-load.js";

function unavailable(scope: string): ProtocolError {
  return new ProtocolError(
    503,
    "DATA_LOAD_UNAVAILABLE",
    "This server could not load the latest data. Try again.",
    { scope, retryable: true },
  );
}

/**
 * Throws, retryably, unless the account reads files right now. Another request
 * may learn of the switch at any time.
 */
export function assertReadsFiles(
  mode: Pick<OwnedAccountStorageMode, "read">,
): void {
  const now = mode.read();
  if (now === "unswitched") return;
  throw new ProtocolError(
    503,
    now === "switched" ? "STREAM_READ_UNAVAILABLE" : "ACCOUNT_MODE_UNKNOWN",
    now === "switched"
      ? "The account reads streams now. Try again."
      : "The account's storage mode is not known yet. Try again shortly.",
    { retryable: true },
  );
}

function readOnly(): never {
  throw new ProtocolError(
    409,
    "READ_ONLY_SERVER",
    "This server is read-only. Make the change from the Vana app.",
  );
}

/**
 * The mode is read before a file is touched and again before its contents are
 * handed out.
 */
export function loadedScopesStorage(
  base: DataStoragePort,
  loads: readonly ScopeLoad[],
  mode: Pick<OwnedAccountStorageMode, "read">,
): DataStoragePort {
  const assertReadable = () => assertReadsFiles(mode);
  const files = new Map<string, IndexEntry>();
  for (const load of loads)
    if (load.state === "loaded" && load.file) files.set(load.scope, load.file);

  const fileOf = (scope: string): IndexEntry | undefined => {
    assertReadable();
    const file = files.get(scope);
    if (file) return file;
    const failed = loads.some(
      (load) =>
        load.state !== "absent" &&
        load.state !== "deleted" &&
        scopePatternCovers(load.scope, scope),
    );
    if (failed) throw unavailable(scope);
    return undefined;
  };
  const allFiles = () => {
    assertReadable();
    return [...files.values()].sort((x, y) => (x.scope < y.scope ? -1 : 1));
  };
  /** Another request may have replaced the file with a newer version. */
  const isStillThere = (file: IndexEntry) => {
    const entry = base.findEntry({ scope: file.scope, at: file.collectedAt });
    return entry?.id === file.id && entry.version === file.version;
  };

  async function read<T>(
    scope: string,
    collectedAt: string,
    from: () => Promise<T> | T,
  ): Promise<T> {
    const file = fileOf(scope);
    if (file?.collectedAt !== collectedAt) throw unavailable(scope);
    let value: T;
    try {
      value = await from();
    } catch (err) {
      assertReadable();
      if (!isStillThere(file)) throw unavailable(scope);
      throw err;
    }
    assertReadable();
    if (!isStillThere(file)) throw unavailable(scope);
    return value;
  }

  return {
    kind: base.kind,
    listScopes({ scopePrefix = "", limit, offset = 0 }) {
      const found = allFiles().filter(({ scope }) =>
        scope.startsWith(scopePrefix),
      );
      return {
        scopes: found
          .slice(offset, limit === undefined ? undefined : offset + limit)
          .map(({ scope, collectedAt, sizeBytes }) => ({
            scope,
            latestCollectedAt: collectedAt,
            versionCount: 1,
            sizeBytes,
          })),
        total: found.length,
      };
    },
    listVersions(scope, { limit, offset = 0 }) {
      const file = fileOf(scope);
      return (file ? [file] : []).slice(
        offset,
        limit === undefined ? undefined : offset + limit,
      );
    },
    countVersions: (scope) => (fileOf(scope) ? 1 : 0),
    // `at` selects the newest version collected by then, and there is one.
    findEntry({ scope, fileId, at }) {
      const file = fileOf(scope);
      if (fileId) return file?.fileId === fileId ? file : undefined;
      if (!file || at === undefined) return file;
      return Date.parse(file.collectedAt) <= Date.parse(at) ? file : undefined;
    },
    findByFileId: (fileId) => allFiles().find((file) => file.fileId === fileId),
    findByDataPointId: (id) =>
      allFiles().find((file) => file.dataPointId === id),
    findUnsynced: () => [],
    findLatestVersionByScope: (scope) => fileOf(scope)?.version ?? 0,

    readEnvelope: (scope, at) =>
      read(scope, at, () => base.readEnvelope(scope, at)),
    ...(base.readStoredEnvelope && {
      readStoredEnvelope: (scope: string, at: string) =>
        read(scope, at, () => base.readStoredEnvelope!(scope, at)),
    }),
    ...(base.readEnvelopeBytes && {
      readEnvelopeBytes: (scope: string, at: string) =>
        read(scope, at, () => base.readEnvelopeBytes!(scope, at)),
    }),
    ...(base.readEnvelopeStream && {
      readEnvelopeStream: async (scope: string, at: string) => {
        const stream = await read(scope, at, () =>
          base.readEnvelopeStream!(scope, at),
        );
        // The file may be opened on the first read, which is after this.
        const assertSame = () => {
          assertReadable();
          if (!isStillThere(fileOf(scope)!)) throw unavailable(scope);
        };
        return stream.pipeThrough(
          new TransformStream<Uint8Array, Uint8Array>({
            transform(chunk, controller) {
              assertSame();
              controller.enqueue(chunk);
            },
            flush: assertSame,
          }),
        );
      },
    }),
    ...(base.readEnvelopePreview && {
      readEnvelopePreview: (
        scope: string,
        at: string,
        options: { maxBytes: number },
      ) => read(scope, at, () => base.readEnvelopePreview!(scope, at, options)),
    }),
    ...(base.readScopeBlocks && {
      readScopeBlocks: (
        scope: string,
        at: string,
        options: Parameters<NonNullable<DataStoragePort["readScopeBlocks"]>>[2],
      ) => read(scope, at, () => base.readScopeBlocks!(scope, at, options)),
    }),
    ...(base.readBlockManifest && {
      readBlockManifest: (scope: string, at: string) =>
        read(scope, at, () => base.readBlockManifest!(scope, at)),
    }),
    ...(base.hasScopeBlocks && {
      hasScopeBlocks: (scope: string, at: string) =>
        read(scope, at, () => base.hasScopeBlocks!(scope, at)),
    }),
    ...(base.canReadScopeBlocks && {
      canReadScopeBlocks: (scope: string, at: string) =>
        read(scope, at, () => base.canReadScopeBlocks!(scope, at)),
    }),

    writeEnvelope: readOnly,
    insertEntry: readOnly,
    updateFileId: readOnly,
    updateDataPointId: readOnly,
    updateEntryVersion: readOnly,
    deleteScope: readOnly,
    deleteByFileId: readOnly,
    deleteVersion: readOnly,
  };
}
