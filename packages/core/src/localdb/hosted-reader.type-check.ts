// Compile-time proof that the ports of the hosted reader hold no write, and
// that it answers in the shapes a server consumes. `tsc --build` fails on an
// unused `@ts-expect-error`. Nothing calls these functions.
import type { StreamSyncReadPort } from "../api/index.js";
import type { LocalReadDeps } from "./deps.js";
import type {
  HostedGrantReader,
  HostedStreamReaderOptions,
} from "./hosted-reader.js";

export function thePortsHoldNoWrite(
  ports: HostedStreamReaderOptions | LocalReadDeps,
): void {
  // @ts-expect-error no registry write
  void ports.registry.post;
  // @ts-expect-error no registry write
  void ports.registry.postConditional;
  // @ts-expect-error no registry write
  void ports.registry.postBatch;
  // @ts-expect-error no storage write
  void ports.blobs.put;
  // @ts-expect-error no encryption
  void ports.keys.encrypt;
  // @ts-expect-error no encryption
  void ports.keys.encryptPart;
  // @ts-expect-error no signature
  void ports.signer;
}

export const theReaderIsAReadPort = (
  reader: HostedGrantReader,
): StreamSyncReadPort => reader;
